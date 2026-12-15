//! Reaching callback values in ordinary statement blocks and if/else joins.

use super::{FastKind, FunctionTarget, FunctionTargets, PointerUses, named};
use std::collections::BTreeMap;
use tree_sitter::Node;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Input<'a> {
    Function(&'a str),
    Pointer(&'a str),
}

#[derive(Clone, Copy)]
pub(super) struct Write<'a, 't> {
    pub(super) node: Node<'t>,
    pub(super) input: Input<'a>,
}

#[derive(Clone, Copy)]
enum Event<'a, 't> {
    Call(Node<'t>),
    Write(Write<'a, 't>),
}

/// Absence means that no single target is known on all incoming paths.
type State<'a> = BTreeMap<&'a str, &'a str>;

#[derive(Default)]
pub(super) struct Flow<'a, 't> {
    events: BTreeMap<usize, (&'a str, Event<'a, 't>)>,
}

pub(super) fn record_target(
    targets: &mut FunctionTargets,
    call: Node<'_>,
    name: &str,
    compound_scope: bool,
) {
    targets.insert(
        (call.start_byte(), call.end_byte()),
        FunctionTarget {
            name: name.to_owned(),
            compound_scope,
        },
    );
}

impl<'a, 't> Flow<'a, 't> {
    pub(super) fn add(&mut self, pointer: &'a str, uses: &PointerUses<'a, 't>) {
        for write in &uses.writes {
            self.events
                .insert(write.node.start_byte(), (pointer, Event::Write(*write)));
        }
        for &call in &uses.calls {
            self.events
                .insert(call.start_byte(), (pointer, Event::Call(call)));
        }
    }

    pub(super) fn resolve(&self, body: Node<'t>, targets: &mut FunctionTargets) {
        self.statement(body, &mut State::new(), targets, 0);
    }

    fn events(&self, node: Node<'t>) -> impl Iterator<Item = (&'a str, Event<'a, 't>)> + '_ {
        self.events
            .range(node.start_byte()..node.end_byte())
            .map(|(_, event)| *event)
    }

    fn forget_writes(&self, node: Node<'t>, state: &mut State<'a>) {
        for (pointer, event) in self.events(node) {
            if matches!(event, Event::Write(_)) {
                state.remove(pointer);
            }
        }
    }

    fn statement(
        &self,
        node: Node<'t>,
        state: &mut State<'a>,
        targets: &mut FunctionTargets,
        depth: usize,
    ) {
        if self.events(node).next().is_none() {
            return;
        }
        if depth >= 64 {
            self.forget_writes(node, state);
            return;
        }
        match node.fkind() {
            "compound_statement" | "else_clause" => {
                let mut cursor = node.walk();
                for child in node.named_children(&mut cursor).filter(|c| !c.is_extra()) {
                    self.statement(child, state, targets, depth + 1);
                }
            }
            "if_statement" => {
                if let Some(condition) = node.child_by_field_name("condition") {
                    self.expression(condition, state, targets);
                }
                let mut alternate = state.clone();
                if let Some(consequence) = node.child_by_field_name("consequence") {
                    self.statement(consequence, state, targets, depth + 1);
                }
                if let Some(alternative) = node.child_by_field_name("alternative") {
                    self.statement(alternative, &mut alternate, targets, depth + 1);
                }
                state.retain(|pointer, target| alternate.get(pointer) == Some(target));
            }
            "declaration" | "expression_statement" | "return_statement" => {
                self.expression(node, state, targets);
            }
            // A loop may execute a write zero or many times. Switches,
            // handlers and preprocessor branches likewise need their own
            // control-flow proof before we can apply a write within them.
            _ => self.forget_writes(node, state),
        }
    }

    fn expression(&self, node: Node<'t>, state: &mut State<'a>, targets: &mut FunctionTargets) {
        let direct = |write: Write<'a, 't>| match node.fkind() {
            "declaration" => {
                let mut cursor = node.walk();
                node.children_by_field_name("declarator", &mut cursor)
                    .any(|d| d.id() == write.node.id())
            }
            "expression_statement" => named(node)
                .next()
                .is_some_and(|n| n.id() == write.node.id()),
            _ => false,
        };
        let has_writes = self
            .events(node)
            .any(|(_, event)| matches!(event, Event::Write(_)));
        if has_writes {
            // Transfer only writes whose evaluation the statement guarantees.
            // If there is also a call in the expression, leave that call to
            // the whole-function proof since operand order can be unspecified.
            if self
                .events(node)
                .any(|(_, event)| matches!(event, Event::Write(write) if !direct(write)))
            {
                self.forget_writes(node, state);
                return;
            }
            for (pointer, event) in self.events(node) {
                if let Event::Write(write) = event {
                    let target = match write.input {
                        Input::Function(target) => Some(target),
                        Input::Pointer(source) => state.get(source).copied(),
                    };
                    if let Some(target) = target {
                        state.insert(pointer, target);
                    } else {
                        state.remove(pointer);
                    }
                }
            }
        } else {
            for (pointer, event) in self.events(node) {
                if let Event::Call(call) = event
                    && let Some(target) = state.get(pointer)
                {
                    record_target(targets, call, target, true);
                }
            }
        }
    }
}
