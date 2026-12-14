//! Demand-driven return projections. One plan per caller and selector,
//! scoped to a transfer run (including its event replay). No evolving
//! taint or caller-specific code is ever written to GlobalSummaries.
mod proofs;

use super::*;
use crate::summary::{adaptive::Iteration, selector::Selector, selector_code::Codebook};
use proofs::{Proofs, Shape};

type Positions = SmallVec<[usize; 2]>;

#[derive(Default)]
pub(super) struct Plans {
    entries: HashMap<String, Plan>,
}

struct Plan {
    selector: Selector,
    questions: HashMap<SsaValue, u8>,
    answers: HashMap<u8, Positions>,
}

/// Each parameter is represented by a conservative cover of its support.
/// Inside an SCC only closed covers are allowed. A stable reader can use a
/// non-closed cover, and can keep exact support for an edge when its cover
/// would still conflate two of the actual caller's answers.
fn compile(selector: &Selector, questions: &[u8], iterating: bool) -> HashMap<u8, Positions> {
    static PUBLISHED: Proofs = Proofs::new();
    let Some(shape) = Shape::checked(selector) else {
        return HashMap::new();
    };
    // Fit against the full workload, including duplicates. Only evaluate
    // each distinct question once per formal. A fully certified workload
    // needs no synthesis, including after edits to unrelated valuations.
    let mut seen = [false; 256];
    let distinct: SmallVec<[u8; 8]> = questions
        .iter()
        .copied()
        .filter(|&q| !std::mem::replace(&mut seen[q as usize], true))
        .collect();
    let mut book = None;
    let mut answers = HashMap::<u8, Positions>::new();
    let mut escapes = 0;
    let mut projections = 0;
    for &(param, truth) in &selector.returns {
        let mut cover = None;
        let mut spill = false;
        for &q in &distinct {
            let mut project = || {
                projections += 1;
                let projected = *cover.get_or_insert_with(|| {
                    book.get_or_insert_with(|| Codebook::synthesize(questions, iterating))
                        .project(truth)
                });
                // A publishing reader can reconstruct a lost distinction
                // from exact support. In a cycle keep the closed cover.
                if projected & q != 0 && truth & q == 0 {
                    spill = true;
                    return iterating;
                }
                projected & q != 0
            };
            let possible = if iterating {
                project()
            } else {
                PUBLISHED.answer(shape, param, q, truth, project)
            };
            if possible {
                answers.entry(q).or_default().push(param);
            }
        }
        if spill {
            if iterating {
                Iteration::request_publication();
            } else {
                escapes += 1;
            }
        }
    }
    let reused = distinct.len() * selector.returns.len() - projections;
    tracing::debug!(target: "nyx::adaptive", iterating, calls=questions.len(),
        distinct=answers.len(), collisions=selector.returns.iter()
            .map(|&(_, truth)| questions.iter().filter(|&&q| truth & q == 0).count())
            .sum::<usize>(), escapes, reused, ?book, "compiled selector");
    answers
}

impl Plan {
    fn build(
        transfer: &SsaTaintTransfer,
        caller: &SsaBody,
        cfg: &Cfg,
        name: &str,
        selector: &Selector,
    ) -> Self {
        let mut questions = HashMap::new();
        let mut workload = Vec::new();
        if unique_target(transfer, caller, cfg, name, selector) {
            for inst in caller.blocks.iter().flat_map(|b| &b.body) {
                let SsaOp::Call {
                    callee,
                    args,
                    receiver: None,
                    callee_text: None,
                } = &inst.op
                else {
                    continue;
                };
                if callee != name {
                    continue;
                }
                let Some(info) = cfg.node_weight(inst.cfg_node) else {
                    continue;
                };
                if info.call.arg_bool_literals.len() != selector.arity
                    || info.call.callee_nesting != CalleeNesting::Own
                    || info.call.outer_callee.is_some()
                    || !info.taint.labels.is_empty()
                {
                    continue;
                }
                let q = if matches!(transfer.lang, Lang::C | Lang::Go) {
                    // C macros and Go names can shadow Boolean spellings.
                    selector.question_literals_only(caller, args, info)
                } else if matches!(transfer.lang, Lang::Python | Lang::Cpp | Lang::Ruby) {
                    // Python and C++ can run user-defined conversions.
                    // A bare Ruby name can also denote a method invocation.
                    selector.question_without_equality(caller, args, info)
                } else {
                    selector.question(caller, args, info)
                };
                if let Some(q) = q {
                    questions.insert(inst.value, q);
                    workload.push(q);
                }
            }
        }
        // Skip synthesis when the ordinary union already answers every
        // question exactly, including the all-unknown case.
        let needs_split = selector
            .returns
            .iter()
            .any(|&(_, truth)| workload.iter().any(|&q| truth & q == 0));
        let answers = if !needs_split {
            HashMap::new()
        } else {
            compile(
                selector,
                &workload,
                transfer.recording_summary || Iteration::active(),
            )
        };
        Self {
            selector: selector.clone(),
            questions,
            answers,
        }
    }
}

// A bare identifier can be shadowed by a parameter, local definition,
// callback or another function with the same name. Decline these cases.
fn unique_target(
    transfer: &SsaTaintTransfer,
    caller: &SsaBody,
    cfg: &Cfg,
    name: &str,
    selector: &Selector,
) -> bool {
    use crate::symbol::FuncKind;

    if callee_leaf_name(name) != name
        || (transfer.lang == Lang::Php && name.starts_with('$'))
        || transfer
            .callback_bindings
            .is_some_and(|m| m.contains_key(name))
        || caller.value_defs.iter().enumerate().any(|(i, def)| {
            def.var_name.as_deref() == Some(name)
                && !caller.synthetic_externals.contains(&SsaValue(i as u32))
        })
    {
        return false;
    }
    // Unscoped Python callers may have no Param instructions for their
    // formals. Check the declaration before trusting a bare function name.
    if transfer.lang == Lang::Python
        && let Some(owner) = cfg
            .node_weights()
            .find_map(|n| n.ast.enclosing_func.as_deref())
        && transfer
            .local_summaries
            .iter()
            .any(|(k, s)| k.name == owner && s.param_names.iter().any(|p| p == name))
    {
        return false;
    }
    let mut local = transfer.local_summaries.keys().filter(|k| k.name == name);
    if let Some(key) = local.next() {
        if local.next().is_some()
            || key.lang != transfer.lang
            || key.arity != Some(selector.arity)
            || key.variadic_min_arity.is_some()
        {
            return false;
        }
        if transfer.lang == Lang::Java {
            // Extraction accepts only static Java methods. Restrict bare
            // calls to the declaring class, without inherited dispatch.
            return key.kind == FuncKind::Method
                && !key.container.is_empty()
                && cfg
                    .node_weights()
                    .find_map(|node| node.ast.enclosing_func.as_deref())
                    .and_then(|owner| calls::local_names::caller_container_for(transfer, owner))
                    .as_deref()
                    == Some(key.container.as_str());
        }
        return key.kind == FuncKind::Function && key.container.is_empty();
    }
    if transfer.recording_summary || transfer.lang == Lang::Java {
        return false;
    }
    let Some(gs) = transfer.global_summaries else {
        return false;
    };
    let key = transfer
        .cross_package_imports
        .and_then(|m| m.get(name))
        .cloned()
        .or_else(|| {
            gs.resolve_callee_key_unique(
                name,
                transfer.lang,
                transfer.namespace,
                Some(selector.arity),
            )
        });
    key.is_some_and(|key| {
        key.lang == transfer.lang
            && key.kind == FuncKind::Function
            && key.container.is_empty()
            && key.variadic_min_arity.is_none()
            && key.arity == Some(selector.arity)
            && gs.get_ssa(&key).and_then(|s| s.selector.as_deref()) == Some(selector)
    })
}

pub(super) fn positions(
    transfer: &SsaTaintTransfer,
    caller: &SsaBody,
    cfg: &Cfg,
    inst: &SsaInst,
    name: &str,
    summary: &ResolvedSummary,
) -> Option<Positions> {
    let selector = summary.selector.as_deref()?;
    // During the first extraction pass the local SSA map is incomplete.
    // A global lookup could then substitute a selector from the *previous*
    // SCC round. Dropping an initially coarse effect in just one member of
    // a cycle can cause that effect to circulate indefinitely. Only refine
    // probes against an immutable, complete in-file snapshot.
    if transfer.recording_summary && transfer.ssa_summaries.is_none() {
        return None;
    }
    if !crate::utils::analysis_options::adaptive_summaries()
        || !summary.source_caps.is_empty()
        || !summary.sanitizer_caps.is_empty()
        || !summary.sink_caps.is_empty()
        || !summary.param_to_return_strip.is_empty()
        || !summary.propagates_taint
        || selector.returns.len() < 2
        || selector.returns.len() != summary.propagating_params.len()
        || !selector
            .returns
            .iter()
            .all(|(p, _)| summary.propagating_params.contains(p))
    {
        return None;
    }
    calls::resolve::with_plans(transfer, |plans| {
        if !plans.entries.contains_key(name) {
            plans.entries.insert(
                name.to_owned(),
                Plan::build(transfer, caller, cfg, name, selector),
            );
        }
        let plan = plans.entries.get(name)?;
        if plan.selector != *selector {
            return None;
        }
        let q = plan.questions.get(&inst.value)?;
        // An empty slice has the special meaning "union every argument"
        // in ordinary transfer. A complete selector always returns a formal.
        plan.answers.get(q).filter(|p| !p.is_empty()).cloned()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn closed_iteration_defers_lossy_answers_until_publication() {
        let selector = Selector {
            arity: 4,
            guards: vec![0, 1],
            returns: vec![(2, 0x3c), (3, 0xc3)],
        };
        let queries = [0x03, 0x0c, 0x30, 0xc0];
        let closed = {
            let stage = Iteration::enter();
            assert!(Iteration::active());
            let answers = compile(&selector, &queries, true);
            assert!(stage.needs_publication());
            {
                let nested = Iteration::enter();
                assert!(!nested.needs_publication());
            }
            assert!(stage.needs_publication());
            answers
        };
        assert!(!Iteration::active());
        let published = compile(&selector, &queries, false);
        assert_ne!(closed, published);
        // Prior publication must never leak back into the closed stage.
        let stage = Iteration::enter();
        assert_eq!(compile(&selector, &queries, true), closed);
        assert!(stage.needs_publication());
        for q in queries {
            let wanted = if q & 0x3c != 0 { 2 } else { 3 };
            assert!(closed[&q].contains(&wanted));
            assert_eq!(published[&q].as_slice(), &[wanted]);
        }
    }

    #[test]
    fn same_shape_helpers_recheck_each_formal_against_current_support() {
        let mut selector = Selector {
            arity: 4,
            guards: vec![0, 1],
            returns: vec![(2, 0x3c), (3, 0xc3)],
        };
        let questions = [0x03, 0x0c, 0x30, 0xc0, 0xff];
        for truth in [0x3c, 0xc3, 0xcc, 0x3c] {
            selector.returns = vec![(2, truth), (3, !truth)];
            let answers = compile(&selector, &questions, false);
            for q in questions {
                let expected: Vec<_> = selector
                    .returns
                    .iter()
                    .filter_map(|&(p, mask)| (mask & q != 0).then_some(p))
                    .collect();
                assert_eq!(answers[&q].as_slice(), expected);
            }
        }
        selector.returns = vec![(2, 0x0c), (3, 0xc3)];
        assert!(compile(&selector, &questions, false).is_empty());
    }

    #[test]
    fn identical_questions_share_one_answer_and_need_no_second_pass() {
        let selector = Selector {
            arity: 3,
            guards: vec![0],
            returns: vec![(1, 0xf0), (2, 0x0f)],
        };
        let stage = Iteration::enter();
        let answers = compile(&selector, &[0x0f; 32], true);
        assert!(!stage.needs_publication());
        assert_eq!(answers.len(), 1);
        assert_eq!(answers[&0x0f].as_slice(), &[2]);
    }
}
