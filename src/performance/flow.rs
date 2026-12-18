//! Temporary indexes over the scanner's existing, optimized SSA. Only source
//! facts escape this module, never block numbers or executor limits.

use std::cmp::Reverse;
use std::collections::{HashMap, HashSet};

use petgraph::graph::NodeIndex;
use rustc_hash::{FxHashMap, FxHashSet};

use crate::cfg::{BodyCfg, EdgeKind, StmtKind};
use crate::cfg_analysis::dominators::reachable_set;
use crate::ssa::const_prop::{ConstLattice, ConstValues};
use crate::ssa::{BlockId, OptimizeResult, SsaBody, SsaInst, SsaValue, Terminator};
use crate::symbol::Lang;
use crate::symex::loops::analyse_loops;
use crate::taint::ssa_transfer::CalleeSsaBody;

type Span = (usize, usize);

struct Site {
    span: Span,
    node: NodeIndex,
    live: bool,
    // Enclosing statement. A binary search followed by these links avoids
    // scanning every statement for each operation in a large function.
    parent: Option<usize>,
}

#[derive(Clone, Copy)]
struct Binding {
    since: usize,
    root: SsaValue,
}

pub(super) struct Flow<'a> {
    body: &'a BodyCfg,
    ssa: &'a SsaBody,
    constants: &'a ConstValues,
    bindings: FxHashMap<&'a str, Option<Binding>>,
    sites: Vec<Site>,
    instructions: Vec<Option<&'a SsaInst>>,
    live: Vec<bool>,
    loops: HashMap<BlockId, HashSet<BlockId>>,
}

impl<'a> Flow<'a> {
    pub(super) fn new(body: &'a BodyCfg, lowered: &'a CalleeSsaBody, source: &[u8]) -> Self {
        Self::from_parts(body, &lowered.ssa, &lowered.opt, source)
    }

    fn from_parts(
        body: &'a BodyCfg,
        ssa: &'a SsaBody,
        opt: &'a OptimizeResult,
        source: &[u8],
    ) -> Self {
        let bindings = bindings(body, ssa, opt, source);
        let mut instructions = vec![None; ssa.num_values()];
        for block in &ssa.blocks {
            for inst in block.phis.iter().chain(&block.body) {
                instructions[inst.value.0 as usize] = Some(inst);
            }
        }
        let mut flow = Self {
            body,
            ssa,
            constants: &opt.const_values,
            bindings,
            sites: Vec::new(),
            instructions,
            live: vec![false; ssa.blocks.len()],
            loops: HashMap::new(),
        };
        flow.mark_reachable();
        flow.sites = flow.index_sites();
        // The natural-loop pass builds a dominator tree. Skip it for acyclic
        // bodies, including loops where every path breaks or returns.
        if !ssa.blocks.is_empty() && body.graph.edge_weights().any(|e| *e == EdgeKind::Back) {
            let mut loops = analyse_loops(ssa);
            // A known boolean may leave a live header whose *only* path
            // back to it is dead, as in `if True: break`.
            loops.loop_heads.clear();
            for (latch, head) in loops.back_edges {
                if flow.live[latch.0 as usize] && flow.live[head.0 as usize] {
                    loops.loop_heads.insert(head);
                }
            }
            loops
                .loop_bodies
                .retain(|head, _| loops.loop_heads.contains(head));
            flow.loops = loops.loop_bodies;
        }
        flow
    }

    fn mark_reachable(&mut self) {
        // Exception edges are separate from SSA successors. Keep handlers
        // possible even if an optimizer discarded their incoming edge.
        let mut work = vec![self.ssa.entry];
        work.extend(self.ssa.exception_edges.iter().map(|&(_, target)| target));
        while let Some(id) = work.pop() {
            let Some(live) = self.live.get_mut(id.0 as usize) else {
                continue;
            };
            if *live {
                continue;
            }
            *live = true;
            let block = self.ssa.block(id);
            // The optimizer has already removed folded arithmetic branches.
            // Plain boolean tests often lower to a Nop at the condition site.
            if let Terminator::Branch {
                cond,
                true_blk,
                false_blk,
                ..
            } = &block.terminator
                && true_blk != false_blk
                && block.succs.len() == 2
                && let Some(test) = self.boolean_test(*cond)
            {
                work.push(if test { *true_blk } else { *false_blk });
            } else {
                work.extend(block.succs.iter().copied());
            }
        }
    }

    fn boolean_test(&self, cond: NodeIndex) -> Option<bool> {
        let info = self.body.graph.node_weight(cond)?;
        let text = info.condition_text.as_deref()?.trim();
        match (self.body.meta.func_key.as_ref()?.lang, text) {
            (Lang::Rust, "true") | (Lang::Python, "True") => Some(true),
            (Lang::Rust, "false") | (Lang::Python, "False") => Some(false),
            _ => {
                let [name] = info.condition_vars.as_slice() else {
                    return None;
                };
                if text != name {
                    return None;
                }
                match self.constant(name, info.ast.span.0)? {
                    ConstLattice::Bool(test) => Some(*test),
                    _ => None,
                }
            }
        }
    }

    fn index_sites(&self) -> Vec<Site> {
        let cfg = &self.body.graph;
        let cfg_live = std::cell::OnceCell::new();
        let mut sites = Vec::with_capacity(cfg.node_count());
        for node in cfg.node_indices() {
            let span = cfg[node].ast.span;
            if span.0 < span.1 && !matches!(cfg[node].kind, StmtKind::Entry | StmtKind::Exit) {
                // SSA omits nodes already disconnected in the original CFG.
                let live = match self.block(node) {
                    Some(block) => self.live[block.0 as usize],
                    None => cfg_live
                        .get_or_init(|| reachable_set(cfg, self.body.entry))
                        .contains(&node),
                };
                sites.push(Site {
                    span,
                    node,
                    live,
                    parent: None,
                });
            }
        }
        // A return containing a call can have two nodes. Duplicate finally
        // bodies can even have different reachability for the same span.
        sites.sort_unstable_by_key(|site| {
            (
                site.span.0,
                Reverse(site.span.1),
                !site.live,
                cfg[site.node].kind != StmtKind::Call,
                site.node,
            )
        });
        sites.dedup_by_key(|s| s.span);
        for i in 1..sites.len() {
            let mut parent = Some(i - 1);
            while let Some(p) = parent {
                if sites[p].span.1 >= sites[i].span.1 {
                    break;
                }
                parent = sites[p].parent;
            }
            sites[i].parent = parent;
        }
        sites
    }

    fn site(&self, span: Span) -> Option<&Site> {
        let pos = self.sites.partition_point(|s| s.span.0 <= span.0);
        let mut site = self.sites.get(pos.checked_sub(1)?)?;
        while site.span.1 < span.1 {
            site = &self.sites[site.parent?];
        }
        Some(site)
    }

    fn block(&self, node: NodeIndex) -> Option<BlockId> {
        let value = self.ssa.cfg_node_map.get(&node)?;
        Some(self.ssa.def_of(*value).block)
    }

    pub(super) fn reachable(&self, span: Span) -> bool {
        self.site(span).is_none_or(|site| site.live)
    }

    pub(super) fn natural_loop_count(&self) -> usize {
        self.loops.len()
    }

    /// Membership is specific to this loop. Work on an exit-only path can
    /// be inside the syntax of a loop without a path back to its header.
    pub(super) fn repeats(&self, loop_span: Span, operation_span: Span) -> Option<bool> {
        let header = self.site(loop_span)?;
        if header.span != loop_span || self.body.graph[header.node].kind != StmtKind::Loop {
            return None; // comprehension, iterator adapter, or unmodeled syntax
        }
        let head = self.block(header.node)?;
        let op = self.block(self.site(operation_span)?.node)?;
        if !self.live[head.0 as usize] || !self.live[op.0 as usize] {
            return Some(false);
        }
        if let Some(members) = self.loops.get(&head) {
            return Some(members.contains(&op));
        }
        // A back edge that did not survive block formation is inconclusive.
        use petgraph::visit::EdgeRef;
        let mut incoming = self
            .body
            .graph
            .edges_directed(header.node, petgraph::Incoming);
        (!incoming.any(|edge| {
            *edge.weight() == EdgeKind::Back
                && self
                    .block(edge.source())
                    .is_none_or(|id| self.live[id.0 as usize])
        }))
        .then_some(false)
    }

    fn root(&self, name: &str, offset: usize) -> Option<SsaValue> {
        let binding = self.bindings.get(name)?.as_ref()?;
        (binding.since <= offset).then_some(binding.root)
    }

    pub(super) fn constant(&self, name: &str, offset: usize) -> Option<&ConstLattice> {
        let value = self.constants.get(&self.root(name, offset)?)?;
        match value {
            ConstLattice::Top | ConstLattice::Varying => None,
            _ => Some(value),
        }
    }

    fn formal(&self, value: SsaValue) -> Option<usize> {
        let def = self.ssa.def_of(value);
        if def.cfg_node != self.body.entry || self.ssa.synthetic_externals.contains(&value) {
            return None;
        }
        let name = def.var_name.as_deref()?;
        self.body.meta.params.iter().position(|p| p == name)
    }

    pub(super) fn parameter(&self, name: &str, offset: usize) -> Option<usize> {
        self.formal(self.root(name, offset)?)
    }

    /// Data dependencies may cross computations. Unlike parameter(), this
    /// does not imply that an operand is the same collection as the input.
    /// None means the dependency walk exceeded its budget.
    pub(super) fn dependencies(&self, span: Span) -> Option<Vec<usize>> {
        const MAX_USES: usize = 1024;
        let Some(site) = self.site(span).filter(|s| s.live) else {
            return Some(Vec::new());
        };
        let Some(&value) = self.ssa.cfg_node_map.get(&site.node) else {
            return Some(Vec::new());
        };
        // Nested calls can share one SSA instruction. Select the operands
        // under this call so siblings do not inherit each other's inputs.
        let nested = &self.body.graph[site.node].call.nested_calls;
        if nested
            .as_ref()
            .is_some_and(|t| t.uses.len() > MAX_USES || t.calls.len() > MAX_USES)
        {
            return None;
        }
        let mut work = if let Some(tree) = nested
            && let Some(call) = tree.calls.iter().position(|c| c.span == span)
        {
            let operands = self.instructions[value.0 as usize]
                .map(SsaInst::uses_iter)
                .unwrap_or_default();
            tree.uses
                .iter()
                .filter_map(|usage| {
                    if !tree.call_within(usage.call?, call as u16) {
                        return None;
                    }
                    self.root(&usage.text, span.0).or_else(|| {
                        operands
                            .iter()
                            .copied()
                            .find(|&v| self.ssa.def_of(v).var_name.as_ref() == Some(&usage.text))
                    })
                })
                .collect()
        } else {
            vec![value]
        };
        let mut seen = FxHashSet::default();
        let mut params = Vec::new();
        let mut remaining = MAX_USES.checked_sub(work.len())?;
        while let Some(value) = work.pop() {
            if !seen.insert(value) || !self.live[self.ssa.def_of(value).block.0 as usize] {
                continue;
            }
            if let Some(index) = self.formal(value) {
                params.push(index);
            } else if let Some(inst) = self.instructions[value.0 as usize] {
                let uses = inst.uses_iter();
                remaining = remaining.checked_sub(uses.len())?;
                work.extend(uses);
            }
        }
        params.sort_unstable();
        params.dedup();
        Some(params)
    }
}

/// Keep unique literal/formal definitions and verified copies. value_defs
/// survives dead-code elimination, including copies no longer in block.body.
fn bindings<'a>(
    body: &BodyCfg,
    ssa: &'a SsaBody,
    opt: &OptimizeResult,
    source: &[u8],
) -> FxHashMap<&'a str, Option<Binding>> {
    let mut names: FxHashMap<&str, Option<Binding>> = FxHashMap::default();
    let mut copies = FxHashMap::default();
    for (i, def) in ssa.value_defs.iter().enumerate() {
        let Some(name) = def.var_name.as_deref() else {
            continue;
        };
        let value = SsaValue(i as u32);
        let info = &body.graph[def.cfg_node];
        let binding = if def.cfg_node == body.entry || info.taint.const_text.is_some() {
            if !opt.alias_result.is_empty() {
                for dst in opt.alias_result.copies_of(value) {
                    copies.insert(dst, value);
                }
            }
            let since = if def.cfg_node == body.entry {
                0
            } else {
                info.ast.span.1
            };
            Some(Binding { since, root: value })
        } else if let Some(&root) = copies.get(&value)
            && let [src] = info.taint.uses.as_slice()
            && let Some(Some(prev)) = names.get(src.as_str())
            && prev.root == root
            && prev.since <= info.ast.span.0
            && plain_copy(source, info.ast.span, name, src)
        {
            Some(Binding {
                since: info.ast.span.1,
                root,
            })
        } else {
            None
        };
        // A second definition or a phi invalidates name-based lookup. The
        // exact operands at a call remain available through dependencies().
        names
            .entry(name)
            .and_modify(|b| *b = None)
            .or_insert(binding);
    }
    names
}

// Copy propagation also forwards some one-operand expressions (e.g. an
// element read). Check each link, including intermediates of a copy chain.
fn plain_copy(source: &[u8], (start, end): Span, dst: &str, src: &str) -> bool {
    let Some(text) = source
        .get(start..end)
        .and_then(|s| std::str::from_utf8(s).ok())
    else {
        return false;
    };
    let Some((lhs, rhs)) = text.trim().trim_end_matches(';').split_once('=') else {
        return false;
    };
    let lhs = lhs.trim();
    let lhs = lhs.strip_prefix("let ").unwrap_or(lhs).trim();
    let lhs = lhs.strip_prefix("mut ").unwrap_or(lhs).trim();
    let rhs = rhs.trim();
    let rhs = rhs
        .strip_prefix("&mut ")
        .or_else(|| rhs.strip_prefix('&'))
        .unwrap_or(rhs);
    lhs == dst && rhs.trim() == src
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ssa::{lower_to_ssa_with_params, optimize_ssa};

    fn with_flow(code: &str, check: impl FnOnce(&Flow<'_>)) {
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_python::LANGUAGE.into())
            .unwrap();
        let tree = parser.parse(code, None).unwrap();
        let cfg = crate::cfg::build_cfg(&tree, code.as_bytes(), "python", "test.py", None);
        let body = cfg.first_body();
        let mut ssa = lower_to_ssa_with_params(
            &body.graph,
            body.entry,
            body.meta.name.as_deref(),
            false,
            &body.meta.params,
        )
        .unwrap();
        let opt = optimize_ssa(&mut ssa, &body.graph, Some(Lang::Python));
        check(&Flow::from_parts(body, &ssa, &opt, code.as_bytes()));
    }

    fn span(code: &str, phrase: &str) -> Span {
        let start = code.find(phrase).unwrap();
        (start, start + phrase.len())
    }

    #[test]
    fn copies_keep_identity_but_projections_and_rebindings_do_not() {
        let code = "def f(items, key):\n    a = items\n    b = a\n    x = items[0]\n    y = x\n    n = 3\n    m = n\n    k = items\n    k = key\n    check(b, key, m, external)\n";
        with_flow(code, |flow| {
            let call = span(code, "check(b, key, m, external)");
            assert_eq!(flow.parameter("b", call.0), Some(0));
            assert_eq!(flow.parameter("b", 0), None);
            assert_eq!(flow.parameter("y", call.0), None);
            assert_eq!(flow.parameter("k", call.0), None);
            assert_eq!(flow.constant("m", call.0), Some(&ConstLattice::Int(3)));
            assert_eq!(flow.dependencies(call).unwrap(), [0, 1]);
        });
    }

    #[test]
    fn nested_calls_keep_independent_inputs() {
        let code = "def f(rows, keys):\n    data = rows\n    combine(scan(data), lookup(keys))\n";
        with_flow(code, |flow| {
            assert_eq!(flow.dependencies(span(code, "scan(data)")).unwrap(), [0]);
            assert_eq!(flow.dependencies(span(code, "lookup(keys)")).unwrap(), [1]);
        });
    }

    #[test]
    fn exit_only_paths_do_not_repeat_and_dead_calls_are_unreachable() {
        let code = "def visit(items):\n    for item in items:\n        if item:\n            last(item)\n            break\n        tick(item)\n    if False:\n        never()\n    done()\n";
        with_flow(code, |flow| {
            let header = (code.find("for ").unwrap(), span(code, "tick(item)").1);
            assert_eq!(flow.natural_loop_count(), 1);
            assert_eq!(flow.repeats(header, span(code, "tick(item)")), Some(true));
            assert_eq!(flow.repeats(header, span(code, "last(item)")), Some(false));
            assert!(!flow.reachable(span(code, "never()")));
            assert!(flow.reachable(span(code, "done()")));
        });
    }
}
