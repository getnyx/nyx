//! Preserve simple conditions in the same-file AST review, including cycles
//! that cannot receive a project trace. Use the same argument semantics at
//! both analysis depths so an infeasible call cannot resurface in AST output.
use super::{Blocking, Call, Index, Origin, ScopeKind, Target, children, unwrap_parentheses};
use crate::performance::async_work::{Actual, Guard, Invocation};
use std::collections::VecDeque;
use tree_sitter::Node;

#[derive(Clone, Default)]
pub(super) struct Effects(Vec<(Blocking, Guard)>);

impl Effects {
    fn add(&mut self, category: Blocking, mut guard: Guard) -> Option<Guard> {
        if self.0.contains(&(category, Guard::default())) || self.0.contains(&(category, guard)) {
            return None;
        }
        // Bound recursive paths even when arguments are permuted on every
        // invocation. Widen this category to the original may-block summary.
        if self.0.len() >= 16 {
            guard = Guard::default();
        }
        if guard == Guard::default() {
            self.0.retain(|(kind, _)| *kind != category);
        }
        self.0.push((category, guard));
        Some(guard)
    }

    pub(super) fn categories(&self, call: &Invocation) -> Blocking {
        let mut result = Blocking::default();
        for &(category, guard) in &self.0 {
            if guard.rebind(call, 0).is_some() {
                result.0 |= category.0;
            }
        }
        result
    }
}

impl<'tree> Index<'_, 'tree> {
    fn actual(&self, scope: usize, arg: Node<'tree>) -> Actual {
        let arg = unwrap_parentheses(arg).unwrap_or(arg);
        let entry = &self.scopes[scope];
        if arg.kind() != "identifier" {
            return Actual::literal(arg, self.bytes);
        }
        let name = self.text(arg);
        // Calls in an eager comprehension are charged to its enclosing
        // function, but the comprehension can bind its own names.
        let lexical = std::iter::successors(arg.parent(), Node::parent)
            .find_map(|p| self.scope_ids.get(&p.id()).copied())
            .unwrap_or(scope);
        let Some((owner, binding)) = self.binding(lexical, name, arg.start_byte()) else {
            return Actual::Unknown;
        };
        if owner != scope || !matches!(binding.origin, Origin::Parameter(_)) {
            return Actual::Unknown;
        }
        let ScopeKind::Function { node, .. } = entry.kind else {
            return Actual::Unknown;
        };
        let Some(params) = node.child_by_field_name("parameters") else {
            return Actual::Unknown;
        };
        children(params)
            .filter(|p| !p.is_extra() && p.kind() != "positional_separator")
            .take(32)
            .map(|p| {
                p.child_by_field_name("name")
                    .or_else(|| {
                        (p.kind() == "typed_parameter")
                            .then(|| p.named_child(0))
                            .flatten()
                    })
                    .unwrap_or(p)
            })
            .take_while(|p| p.kind() == "identifier")
            .position(|p| self.text(p) == name)
            .map_or(Actual::Unknown, |i| Actual::Formal(i as u8))
    }

    pub(super) fn blocking_guard(&self, scope: usize, call: &Call<'tree>) -> Option<Guard> {
        let ScopeKind::Function { node, .. } = self.scopes[scope].kind else {
            return None;
        };
        let sleep = matches!(
            call.target,
            Some(Target::Blocking {
                category: Blocking::SLEEP,
                ..
            })
        );
        Guard::capture(node, call.site.parent()?, self.bytes, sleep, |arg| {
            self.actual(scope, arg)
        })
    }

    pub(super) fn invocation(&self, scope: usize, call: &Call<'tree>, guard: Guard) -> Invocation {
        let Some(args) = call
            .site
            .parent()
            .and_then(|n| n.child_by_field_name("arguments"))
        else {
            return Invocation {
                guard,
                args: vec![],
            };
        };
        Invocation::new(guard, args, |arg| self.actual(scope, arg))
    }

    pub(super) fn summarize(&self, calls: &[Vec<Call<'tree>>]) -> Vec<Effects> {
        let mut callers = vec![Vec::new(); calls.len()];
        let mut effects = vec![Effects::default(); calls.len()];
        let mut pending = VecDeque::new();
        for (scope, sites) in calls.iter().enumerate() {
            if !matches!(
                self.scopes[scope].kind,
                ScopeKind::Function {
                    is_async: false,
                    ..
                }
            ) {
                continue;
            }
            for site in sites {
                let Some(target) = site.target else { continue };
                let Some(guard) = self.blocking_guard(scope, site) else {
                    continue;
                };
                match target {
                    Target::Blocking { category, .. } => {
                        pending.push_back((scope, category, guard))
                    }
                    Target::Helper(callee) => {
                        callers[callee].push((scope, self.invocation(scope, site, guard)))
                    }
                }
            }
        }
        while let Some((callee, category, guard)) = pending.pop_front() {
            let Some(guard) = effects[callee].add(category, guard) else {
                continue;
            };
            for (caller, call) in &callers[callee] {
                if let Some(bound) = guard.rebind(call, 0) {
                    pending.push_back((*caller, category, bound));
                }
            }
        }
        effects
    }
}
