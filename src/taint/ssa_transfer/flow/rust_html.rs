//! Per-substitution judgement of Rust HTML templates (`cfg::rust_html_flow`).
//!
//! A substitution is safe when its value cannot carry what its markup
//! context needs neutralised. The characters a value can hold come from the
//! rewrite chains between its source and the template. Without such a chain
//! the `HTML_ESCAPE` capability decides, which proves safety only where
//! entity escaping does.
use crate::cfg::rust_html_flow::{
    EscapeFact, HoleOperand, HoleWrapper, HtmlTemplate, Need, RendererMacroScope,
};
use crate::cfg::rust_returned_text::ProjectRead;
use crate::taint::ssa_transfer::calls::resolve::resolve_callee;
use crate::taint::ssa_transfer::sinks::labels::defining_inst;
use crate::taint::ssa_transfer::*;
use smallvec::SmallVec;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::taint::ssa_transfer) enum Verdict {
    Safe,
    Unsafe,
    /// No proof either way: a value rebuilt in a loop, an unknown wrapper.
    Opaque,
}

#[derive(Clone, Copy)]
enum Fact {
    Known(EscapeFact),
    /// Escaped for HTML text and quoted attributes by a project method
    /// whose summary strips `HTML_ESCAPE` from every input it returns, or
    /// one of such values and values whose characters are known (the
    /// payload, `TOP` when there are none).
    Escaped(EscapeFact),
    /// No rewrite chain on the way: the capability decides.
    Unknown,
    Opaque,
}

fn meet(a: Fact, b: Fact) -> Fact {
    match (a, b) {
        (Fact::Opaque, _) | (_, Fact::Opaque) => Fact::Opaque,
        (Fact::Known(x), Fact::Known(y)) => Fact::Known(x.meet(y)),
        (Fact::Escaped(x), Fact::Escaped(y)) => Fact::Escaped(x.meet(y)),
        (Fact::Escaped(x), Fact::Known(f)) | (Fact::Known(f), Fact::Escaped(x))
            if f.has_no("<>\"'") =>
        {
            Fact::Escaped(x.meet(f))
        }
        _ => Fact::Unknown,
    }
}

/// Bounds the definitions one judgement visits.
const MAX_STEPS: usize = 64;

struct Walk<'a, 't> {
    cfg: &'a Cfg,
    transfer: &'a SsaTaintTransfer<'t>,
    caller: &'a str,
    ssa: &'a SsaBody,
    state: &'a SsaTaintState,
    path: SmallVec<[SsaValue; 8]>,
    steps: usize,
}

impl Walk<'_, '_> {
    fn tainted(&self, v: SsaValue) -> bool {
        self.state.get(v).is_some_and(|t| !t.caps.is_empty())
    }

    fn value(&mut self, v: SsaValue) -> Fact {
        if !self.tainted(v) {
            return clean(self.ssa, v);
        }
        if self.path.contains(&v) {
            // Text accumulated around a loop.
            return Fact::Opaque;
        }
        self.steps += 1;
        if self.steps > MAX_STEPS {
            return Fact::Opaque;
        }
        let Some(inst) = defining_inst(self.ssa, v) else {
            return Fact::Unknown;
        };
        self.path.push(v);
        // A local written in place after this definition (`push_str`, a
        // `&mut` borrow) can hold any text, whatever the definition proved;
        // the write need not show in its taint.
        let written = self.cfg[inst.cfg_node].rust_text_mutated;
        let fact = match &inst.op {
            SsaOp::Source => Fact::Known(EscapeFact::RAW),
            SsaOp::Assign(uses) if !uses.is_empty() => self.all(uses),
            SsaOp::Phi(ops) => {
                let values: SmallVec<[SsaValue; 4]> = ops.iter().map(|(_, v)| *v).collect();
                self.all(&values)
            }
            SsaOp::Call {
                callee,
                receiver,
                args,
                ..
            } => {
                let info = &self.cfg[inst.cfg_node];
                // A request read the project implements: its own returns
                // decide what the value can hold.
                let project = info.rust_source_accessor.as_deref().and_then(|accessor| {
                    crate::cfg::rust_returned_text::project_read(
                        accessor,
                        self.transfer.global_summaries,
                        self.transfer.namespace,
                    )
                });
                if let Some(read) = project {
                    match read {
                        ProjectRead::Constant => Fact::Known(EscapeFact::TOP),
                        ProjectRead::Escaped => Fact::Escaped(EscapeFact::TOP),
                    }
                } else if let Some(chain) = info.rust_escape_chain.as_deref() {
                    let input = inst.uses_iter().into_iter().find(|u| {
                        !chain.input.is_empty()
                            && self.ssa.def_of(*u).var_name.as_deref() == Some(&chain.input)
                    });
                    match input.map(|u| (u, self.value(u))) {
                        Some((_, Fact::Opaque)) => Fact::Opaque,
                        // Escaped input stays escaped unless the chain writes
                        // markup characters of its own (`<br>` for a newline);
                        // then the capability decides, as below.
                        Some((_, Fact::Escaped(f))) => {
                            if chain.hops.iter().any(|h| match h {
                                crate::cfg::rust_html_flow::Hop::Replace { new, .. } => {
                                    new.contains(['<', '>', '"', '\''])
                                }
                                crate::cfg::rust_html_flow::Hop::Map { .. } => true,
                            }) {
                                Fact::Unknown
                            } else {
                                Fact::Escaped(chain.hops.iter().fold(f, |f, h| f.apply(h)))
                            }
                        }
                        Some((_, Fact::Known(f))) => {
                            Fact::Known(chain.hops.iter().fold(f, |f, h| f.apply(h)))
                        }
                        // Input an earlier call already escaped for HTML: the
                        // characters the chain writes are markup of its own
                        // (`<br>` for a newline), so the capability decides.
                        Some((u, Fact::Unknown))
                            if self
                                .state
                                .get(u)
                                .is_some_and(|t| !t.caps.contains(Cap::HTML_ESCAPE)) =>
                        {
                            Fact::Unknown
                        }
                        _ => {
                            Fact::Known(chain.hops.iter().fold(EscapeFact::RAW, |f, h| f.apply(h)))
                        }
                    }
                } else if let Some(r) = receiver
                    && crate::cfg::rust_html_flow::callee_is_transparent(callee)
                {
                    self.value(*r)
                } else if receiver.is_none() && self.call_escapes(callee, args) {
                    Fact::Escaped(EscapeFact::TOP)
                } else {
                    Fact::Unknown
                }
            }
            _ => Fact::Unknown,
        };
        self.path.pop();
        match fact {
            Fact::Known(_) | Fact::Escaped(_) if written => Fact::Known(EscapeFact::RAW),
            fact => fact,
        }
    }

    /// Whether the free function `callee` returns every tainted argument of
    /// this call with HTML escaping applied, by its summary, and adds no
    /// HTML-capable source of its own.
    fn call_escapes(&self, callee: &str, args: &[SmallVec<[SsaValue; 2]>]) -> bool {
        let Some(r) = resolve_callee(self.transfer, callee, self.caller, 0) else {
            return false;
        };
        let stripped = |i: usize| {
            r.param_to_return_strip
                .iter()
                .any(|(p, caps)| *p == i && caps.contains(Cap::HTML_ESCAPE))
        };
        let mut escaped = false;
        for (i, group) in args.iter().enumerate() {
            if !group.iter().any(|v| self.tainted(*v)) {
                continue;
            }
            if r.param_container_to_return.contains(&i) {
                return false;
            }
            if !r.propagating_params.contains(&i) {
                continue;
            }
            if !stripped(i) {
                return false;
            }
            escaped = true;
        }
        escaped && !r.source_caps.contains(Cap::HTML_ESCAPE)
    }

    fn all(&mut self, values: &[SsaValue]) -> Fact {
        values.iter().fold(Fact::Known(EscapeFact::TOP), |acc, v| {
            meet(acc, self.value(*v))
        })
    }
}

/// An untainted value holds no input, unless it projects a field whose
/// taint the state keeps per field rather than on the value.
fn clean(ssa: &SsaBody, v: SsaValue) -> Fact {
    match defining_inst(ssa, v).map(|i| &i.op) {
        Some(SsaOp::FieldProj { .. }) => Fact::Opaque,
        _ => Fact::Known(EscapeFact::TOP),
    }
}

/// Whether `wrapper` returns its argument with HTML escaping applied:
/// `Some(true)` when it escapes, `Some(false)` when it passes the text on,
/// `None` when nothing is known about it.
fn wrapper_escapes(wrapper: &str, caller: &str, transfer: &SsaTaintTransfer) -> Option<bool> {
    if let Some(r) = resolve_callee(transfer, wrapper, caller, 0) {
        if r.sanitizer_caps.contains(Cap::HTML_ESCAPE)
            || r.param_to_return_strip
                .iter()
                .any(|(i, caps)| *i == 0 && caps.contains(Cap::HTML_ESCAPE))
        {
            return Some(true);
        }
        return (r.propagates_taint || !r.propagating_params.is_empty()).then_some(false);
    }
    crate::labels::classify_all(transfer.lang.as_str(), wrapper, transfer.extra_labels)
        .iter()
        .any(|l| matches!(l, DataLabel::Sanitizer(c) if c.contains(Cap::HTML_ESCAPE)))
        .then_some(true)
}

/// Judge every substitution of `template`, the template of the format call
/// `inst`.
pub(in crate::taint::ssa_transfer) fn template_verdict(
    inst: &SsaInst,
    template: &HtmlTemplate,
    cfg: &Cfg,
    ssa: &SsaBody,
    transfer: &SsaTaintTransfer,
    state: &SsaTaintState,
) -> Verdict {
    let caller = cfg[inst.cfg_node]
        .ast
        .enclosing_func
        .as_deref()
        .unwrap_or("");
    let uses = inst.uses_iter();
    let mut walk = Walk {
        cfg,
        transfer,
        caller,
        ssa,
        state,
        path: SmallVec::new(),
        steps: 0,
    };
    let mut verdict = Verdict::Safe;
    let mut clean_holes = 0usize;
    for hole in &template.holes {
        let (value, wrapper) = match &hole.operand {
            HoleOperand::Literal => continue,
            HoleOperand::Opaque => {
                verdict = Verdict::Opaque;
                continue;
            }
            HoleOperand::Value { root, wrapper } => {
                let value = uses.iter().copied().find(|u| {
                    ssa.def_of(*u).var_name.as_deref().is_some_and(|name| {
                        name == root
                            || name
                                .strip_prefix(root)
                                .is_some_and(|rest| rest.starts_with('.'))
                    })
                });
                (value, wrapper.as_ref())
            }
            HoleOperand::Argument(index) => {
                let value = match &inst.op {
                    SsaOp::Call { args, .. } => match args.get(*index).map(|a| a.as_slice()) {
                        Some([value]) => Some(*value),
                        _ => None,
                    },
                    _ => None,
                };
                (value, None)
            }
        };
        let Some(v) = value else {
            verdict = Verdict::Opaque;
            continue;
        };
        let Some(caps) = state.get(v).map(|t| t.caps).filter(|c| !c.is_empty()) else {
            if matches!(clean(ssa, v), Fact::Opaque) {
                verdict = Verdict::Opaque;
            } else {
                clean_holes += 1;
            }
            continue;
        };
        let html_bit = caps.contains(Cap::HTML_ESCAPE);
        let (fact, html_bit) = match wrapper {
            Some(HoleWrapper::HtmlTextEncoder) => (Fact::Known(EscapeFact::html_text()), html_bit),
            // Local closures and function pointers carry taint as unresolved calls.
            Some(HoleWrapper::Call(w)) if w.starts_with("(*") => (Fact::Unknown, html_bit),
            Some(HoleWrapper::Call(w)) => match wrapper_escapes(w, caller, transfer) {
                Some(true) => (Fact::Unknown, false),
                Some(false) => (walk.value(v), html_bit),
                None => {
                    verdict = Verdict::Opaque;
                    continue;
                }
            },
            None => (walk.value(v), html_bit),
        };
        let hole_verdict = match fact {
            Fact::Known(f) if f.meets(hole.need) => Verdict::Safe,
            Fact::Known(_) => Verdict::Unsafe,
            // A value joined in from elsewhere can fail where escaping
            // proves nothing, such as a URL.
            Fact::Escaped(f) if !f.meets(hole.need) => Verdict::Unsafe,
            Fact::Escaped(_) if hole.need.met_by_entity_escaping() => Verdict::Safe,
            Fact::Escaped(_) => Verdict::Opaque,
            Fact::Unknown if html_bit => Verdict::Unsafe,
            Fact::Unknown if hole.need.met_by_entity_escaping() => Verdict::Safe,
            Fact::Unknown | Fact::Opaque => Verdict::Opaque,
        };
        match hole_verdict {
            Verdict::Unsafe => return Verdict::Unsafe,
            Verdict::Opaque => verdict = Verdict::Opaque,
            Verdict::Safe => {}
        }
    }
    // Taint that no substitution accounts for came some other way.
    if clean_holes == template.holes.len()
        && state.get(inst.value).is_some_and(|t| !t.caps.is_empty())
    {
        return Verdict::Opaque;
    }
    verdict
}

/// After a Rust HTML `format!`: the result carries `HTML_ESCAPE` exactly
/// when some substitution is unsafe where it lands.
pub(in crate::taint::ssa_transfer) fn transfer_template(
    inst: &SsaInst,
    info: &NodeInfo,
    cfg: &Cfg,
    ssa: &SsaBody,
    transfer: &SsaTaintTransfer,
    state: &mut SsaTaintState,
) {
    // A sink can carry the template written inline as its argument; that
    // is judged where the sink is checked.
    let Some(template) = info
        .rust_html_template
        .as_deref()
        .filter(|_| info.call.callee.as_deref() == Some("format"))
    else {
        return;
    };
    let Some(mut taint) = state.get(inst.value).cloned() else {
        return;
    };
    match template_verdict(inst, template, cfg, ssa, transfer, state) {
        Verdict::Safe if taint.caps.contains(Cap::HTML_ESCAPE) => {
            taint.caps.remove(Cap::HTML_ESCAPE);
            if taint.caps.is_empty() {
                state.remove(inst.value);
            } else {
                state.set(inst.value, taint);
            }
        }
        Verdict::Unsafe if !taint.caps.contains(Cap::HTML_ESCAPE) => {
            taint.caps.insert(Cap::HTML_ESCAPE);
            state.set(inst.value, taint);
        }
        _ => {}
    }
}

/// The verdict on the template written inline as the argument of the sink
/// `inst`. `Safe` only when every tainted value the sink reads is a
/// substitution of that template.
pub(in crate::taint::ssa_transfer) fn inline_verdict(
    inst: &SsaInst,
    cfg: &Cfg,
    ssa: &SsaBody,
    transfer: &SsaTaintTransfer,
    state: &SsaTaintState,
) -> Option<Verdict> {
    let template = cfg[inst.cfg_node]
        .rust_html_template
        .as_deref()
        .filter(|template| !template.is_renderer_result)?;
    let verdict = template_verdict(inst, template, cfg, ssa, transfer, state);
    if verdict != Verdict::Safe {
        return Some(verdict);
    }
    let roots: SmallVec<[&str; 4]> = template
        .holes
        .iter()
        .filter_map(|h| match &h.operand {
            HoleOperand::Value { root, .. } => Some(root.as_str()),
            _ => None,
        })
        .collect();
    let accounted = inst.uses_iter().into_iter().all(|u| {
        state.get(u).is_none_or(|t| t.caps.is_empty())
            || ssa.def_of(u).var_name.as_deref().is_some_and(|name| {
                roots.iter().any(|root| {
                    name == *root
                        || name
                            .strip_prefix(root)
                            .is_some_and(|rest| rest.starts_with('.'))
                })
            })
    });
    Some(if accounted {
        Verdict::Safe
    } else {
        Verdict::Opaque
    })
}

/// The verdict on the HTML template a response constructor receives as
/// `payload`, through plain copies and text appended to it afterwards
/// (`page.push_str(..)`, `page += ..`). `None` when the payload is not one.
pub(in crate::taint::ssa_transfer) fn payload_verdict(
    payload: SsaValue,
    cfg: &Cfg,
    ssa: &SsaBody,
    transfer: &SsaTaintTransfer,
    state: &SsaTaintState,
) -> Option<Verdict> {
    let mut v = payload;
    // What the appended text allows, wherever the template left off.
    let mut appended = Verdict::Safe;
    let mut mutated = false;
    for _ in 0..8 {
        let inst = defining_inst(ssa, v)?;
        let info = &cfg[inst.cfg_node];
        mutated |= info.rust_text_mutated;
        match &inst.op {
            SsaOp::Assign(uses) if uses.len() == 1 => v = uses[0],
            SsaOp::Assign(uses)
                if uses.len() > 1
                    && inst.var_name.is_some()
                    && ssa.def_of(uses[0]).var_name == inst.var_name =>
            {
                for &u in &uses[1..] {
                    match append_verdict(u, cfg, ssa, transfer, state) {
                        Verdict::Unsafe => return Some(Verdict::Unsafe),
                        Verdict::Opaque => appended = Verdict::Opaque,
                        Verdict::Safe => {}
                    }
                }
                v = uses[0];
            }
            SsaOp::Call { .. } => {
                let template = info.rust_html_template.as_deref()?;
                if template.is_renderer_result
                    && (mutated || transfer.context_depth != 0 || !RendererMacroScope::proven())
                {
                    return None;
                }
                return Some(
                    match template_verdict(inst, template, cfg, ssa, transfer, state) {
                        Verdict::Safe => appended,
                        verdict => verdict,
                    },
                );
            }
            _ => return None,
        }
    }
    None
}

/// The verdict on text `u` appended to an HTML body after its template,
/// where the markup context is not known: input that can carry both `<`
/// and quotes breaks out of element text and of any quoted attribute.
fn append_verdict(
    u: SsaValue,
    cfg: &Cfg,
    ssa: &SsaBody,
    transfer: &SsaTaintTransfer,
    state: &SsaTaintState,
) -> Verdict {
    let Some(caps) = state.get(u).map(|t| t.caps).filter(|c| !c.is_empty()) else {
        return match clean(ssa, u) {
            Fact::Opaque => Verdict::Opaque,
            _ => Verdict::Safe,
        };
    };
    let caller = cfg[ssa.def_of(u).cfg_node]
        .ast
        .enclosing_func
        .as_deref()
        .unwrap_or("");
    let mut walk = Walk {
        cfg,
        transfer,
        caller,
        ssa,
        state,
        path: SmallVec::new(),
        steps: 0,
    };
    let breaks_out = |f: EscapeFact| !f.meets(Need::Lt) && !f.meets(Need::Quote(b'"'));
    match walk.value(u) {
        Fact::Known(f) if breaks_out(f) => Verdict::Unsafe,
        Fact::Escaped(f) if breaks_out(f) => Verdict::Unsafe,
        Fact::Unknown if caps.contains(Cap::HTML_ESCAPE) => Verdict::Unsafe,
        _ => Verdict::Opaque,
    }
}
