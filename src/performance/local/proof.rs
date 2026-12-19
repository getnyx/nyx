//! Conservative checks shared by the local rules. A binding with no direct
//! write can still be invalidated via a copy of the reference or a callback.
use super::*;
use std::collections::{HashMap, HashSet};

#[derive(Default)]
pub(in crate::performance) struct Bindings<'a> {
    types: HashMap<&'a str, &'a str>,
    pub(in crate::performance) writes: HashMap<&'a str, Vec<usize>>,
    pub(in crate::performance) patterns: HashSet<&'a str>,
    opaque: Vec<usize>,
    locals: HashSet<&'a str>,
    pub(in crate::performance) deferred: bool,
    pub(in crate::performance) external: bool,
}

impl<'a> Bindings<'a> {
    pub(in crate::performance) fn new(function: Node<'_>, bytes: &'a [u8]) -> Option<Self> {
        let mut result = Self::default();
        let params = function.child_by_field_name("parameters")?;
        for param in children(params) {
            let name = param
                .child_by_field_name("pattern")
                .or_else(|| param.child_by_field_name("name"))
                .or_else(|| param.named_child(0))
                .unwrap_or(param);
            let name = text(name, bytes);
            result.locals.insert(name);
            if let Some(ty) = param.child_by_field_name("type") {
                result.types.insert(name, text(ty, bytes));
            }
        }
        let mut pending = vec![function.child_by_field_name("body")?];
        let mut left = 16384usize;
        while let Some(node) = pending.pop() {
            left = left.checked_sub(1)?;
            let lhs = match node.kind() {
                "assignment"
                | "assignment_expression"
                | "augmented_assignment"
                | "compound_assignment_expr"
                | "for_statement"
                | "for_in_clause" => node.child_by_field_name("left"),
                "let_declaration" | "for_expression" | "let_condition" | "match_arm" => {
                    node.child_by_field_name("pattern")
                }
                "as_pattern_target" | "case_pattern" => Some(node),
                "named_expression" => node.child_by_field_name("name"),
                "function_item" | "function_definition" | "class_definition" => {
                    if let Some(name) = node.child_by_field_name("name") {
                        let name = text(name, bytes);
                        result.locals.insert(name);
                        if name == "self" {
                            result
                                .writes
                                .entry(name)
                                .or_default()
                                .push(node.start_byte());
                        }
                    }
                    continue;
                }
                "import_statement"
                | "import_from_statement"
                | "global_statement"
                | "nonlocal_statement" => {
                    result.external = true;
                    // Include aliases even when an import occurs after the
                    // use. Python resolves local names over the entire scope.
                    for item in children(node) {
                        let name = item.child_by_field_name("alias").unwrap_or(item);
                        result.locals.insert(text(name, bytes));
                    }
                    None
                }
                "use_declaration" => {
                    // Block-scoped Rust imports can shadow file-level paths.
                    result.external = true;
                    None
                }
                "await" | "await_expression" | "yield" | "yield_expression"
                | "delete_statement" | "macro_invocation" | "with_statement" | "except_clause"
                | "case_clause" => {
                    result.deferred |= matches!(node.kind(), "yield" | "yield_expression");
                    result.opaque.push(node.start_byte());
                    None
                }
                _ => None,
            };
            if let Some(target) = lhs {
                // Shared slice traversal often destructures a reference in
                // `for &item in values`. The item is still a plain local.
                let target = if node.kind() == "for_expression" {
                    peel(target)
                } else {
                    target
                };
                // A pattern can introduce a different value with the same
                // spelling even when the outer SSA value has no writes.
                if matches!(
                    node.kind(),
                    "let_condition"
                        | "match_arm"
                        | "for_statement"
                        | "for_in_clause"
                        | "for_expression"
                        | "as_pattern_target"
                        | "case_pattern"
                ) || matches!(
                    target.kind(),
                    "tuple_pattern"
                        | "pattern_list"
                        | "tuple_struct_pattern"
                        | "struct_pattern"
                        | "slice_pattern"
                        | "list_pattern"
                        | "reference_pattern"
                ) {
                    let mut names = vec![target];
                    let mut budget = 512usize;
                    while let Some(n) = names.pop() {
                        budget = budget.checked_sub(1)?;
                        if matches!(n.kind(), "identifier" | "shorthand_field_identifier") {
                            let name = text(n, bytes).trim_start_matches("r#");
                            result.patterns.insert(name);
                            result.locals.insert(name);
                        } else {
                            if n.named_child_count().saturating_add(names.len()) > budget {
                                return None;
                            }
                            names.extend(children(n));
                        }
                    }
                }
                if target.kind() == "attribute" && text(target, bytes).starts_with("self.") {
                    result
                        .writes
                        .entry(text(target, bytes))
                        .or_default()
                        .push(target.start_byte());
                }
                if target.kind() == "identifier" {
                    let name = text(target, bytes);
                    result.locals.insert(name);
                    if !matches!(
                        node.kind(),
                        "for_in_clause" | "for_statement" | "for_expression"
                    ) {
                        result
                            .writes
                            .entry(name)
                            .or_default()
                            .push(target.start_byte());
                    }
                } else if !matches!(
                    target.kind(),
                    "attribute" | "subscript" | "field_expression" | "index_expression" | "_"
                ) {
                    result.opaque.push(node.start_byte());
                }
            }
            if node.named_child_count().saturating_add(pending.len()) > left {
                return None;
            }
            pending.extend(children(node));
        }
        Some(result)
    }

    pub(super) fn written(&self, name: &str) -> bool {
        self.writes.contains_key(name)
    }

    pub(super) fn ordinary_helper(&self, node: Node<'_>, bytes: &[u8]) -> bool {
        !self.external
            && (self.opaque.is_empty()
                || self.opaque == [node.start_byte()] && filled_size(node, bytes).is_some())
    }
}

impl<'a> Candidate<'a, '_> {
    pub(super) fn text(&self, node: Node<'_>) -> &'a str {
        text(node, self.bytes)
    }

    pub(super) fn builtin(&self, name: &str) -> bool {
        self.python
            && self.imports.unbound(name)
            && !self.bindings.locals.contains(name)
            && !std::iter::successors(self.function.parent(), Node::parent)
                .any(|n| matches!(n.kind(), "function_definition" | "lambda"))
    }

    pub(super) fn rust_std(&self, name: &str) -> bool {
        !self.python && (self.unshadowed)(self.node, name)
    }

    pub(super) fn param_name(&self, id: Value) -> Option<&'a str> {
        let Value::Param(i) = id else { return None };
        self.summary.param_names.get(i as usize).map(String::as_str)
    }

    pub(super) fn param_type(&self, id: Value) -> Option<&'a str> {
        let ty = *self.bindings.types.get(self.param_name(id)?)?;
        if self.python {
            python_base(ty)?;
        }
        Some(ty)
    }

    pub(super) fn direct_parameter(&self, value: Value, receiver: &str) -> bool {
        self.param_name(value) == Some(receiver)
            && !self.bindings.writes.contains_key(receiver)
            && !self
                .bindings
                .patterns
                .contains(receiver.trim_start_matches("r#"))
    }

    pub(super) fn small_input(&self, id: Value) -> bool {
        let Some(ty) = self.param_type(id) else {
            return false;
        };
        if self.python {
            return ty
                .strip_prefix("tuple[")
                .and_then(|t| t.strip_suffix(']'))
                .is_some_and(|items| {
                    !items.contains("...") && items.split(',').count() <= SMALL as usize
                });
        }
        let ty = ty.trim_start_matches('&').trim_start();
        ty.strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .and_then(|s| s.split_once(';'))
            .and_then(|(_, n)| n.trim().parse::<u64>().ok())
            .is_some_and(|n| n <= SMALL)
    }

    /// Include the output expression of Python comprehensions even though
    /// it precedes the syntactic for-in clause.
    fn region_range(&self) -> std::ops::Range<usize> {
        if self.enclosing.kind() == "for_in_clause" {
            self.enclosing
                .parent()
                .unwrap_or(self.enclosing)
                .byte_range()
        } else {
            self.enclosing.byte_range()
        }
    }

    pub(super) fn callable(&self, callee: Node<'_>) -> bool {
        let range = self.region_range();
        if self.bindings.deferred
            || self.bindings.external
            || self.bindings.opaque.iter().any(|p| range.contains(p))
        {
            return false;
        }
        self.bindings.unshadowed_target(callee, self.bytes)
    }

    pub(super) fn stable(&self, value: Value, receiver: &str) -> bool {
        self.unchanged(value, receiver, false)
    }

    /// The call graph checks surrounding calls for effects after resolution.
    pub(super) fn stable_argument(&self, value: Value, receiver: &str) -> bool {
        !matches!(
            self.param_type(value).map(collection),
            Some(Collection::Map | Collection::Set)
        ) && self.unchanged(value, receiver, true)
    }

    fn unchanged(&self, value: Value, receiver: &str, check_calls_later: bool) -> bool {
        let Some(name) = self.param_name(value) else {
            return false;
        };
        let range = self.region_range();
        if self.facts.mutated.contains(&value)
            || self.small_input(value)
            || self
                .bindings
                .patterns
                .contains(name.trim_start_matches("r#"))
            || self
                .bindings
                .patterns
                .contains(receiver.trim_start_matches("r#"))
            || self.bindings.opaque.iter().any(|p| {
                range.contains(p)
                    && (*p != self.node.start_byte()
                        || filled_size(self.node, self.bytes).is_none())
            })
        {
            return false;
        }
        // Reject a loop-carried reassignment even if it occurs *after* the
        // costly operation. Include local aliases used in the expression.
        let reassigned = |key: &str| {
            self.bindings.writes.get(key).is_some_and(|offsets| {
                offsets
                    .iter()
                    .any(|p| range.contains(p) && *p >= self.node.end_byte())
            })
        };
        if reassigned(name) || reassigned(receiver) {
            return false;
        }
        !self.facts.operations.iter().any(|other| {
            if other.span == self.op.span || !range.contains(&(other.span.start as usize)) {
                return false;
            }
            match other.kind {
                OperationKind::Call => !check_calls_later,
                OperationKind::Callback | OperationKind::Io | OperationKind::Blocking => true,
                OperationKind::Mutation => {
                    other.subject == value
                        || other.subject == Value::Unknown
                        || (self.python
                            && matches!(other.subject, Value::Param(_))
                            && (self.param_type(value).map(collection)
                                == Some(Collection::Sequence)
                                || check_calls_later && self.param_type(value).is_none())
                            && (other.collection == Collection::Sequence
                                || (other.collection == Collection::Unknown
                                    && !self.param_type(other.subject).is_some_and(|ty| {
                                        matches!(ty, "int" | "float" | "bool") && self.builtin(ty)
                                    }))))
                }
                _ => false,
            }
        })
    }

    /// A miss handler or a lazily initialized value already avoids doing
    /// the same work on every visit. Keep checks on the guard itself.
    pub(super) fn cached(&self) -> bool {
        let region = self.region_range();
        self.bindings
            .cached(self.node, self.function, self.bytes, region, self.helper())
    }
}

impl Bindings<'_> {
    pub(in crate::performance) fn unshadowed_target(&self, callee: Node<'_>, bytes: &[u8]) -> bool {
        let mut root = callee;
        loop {
            let next = match root.kind() {
                "identifier" => {
                    let name = text(root, bytes);
                    if name == "self" && callee.kind() == "attribute" {
                        return !self.written(name)
                            && !self.patterns.contains(name)
                            && !self.written(text(callee, bytes));
                    }
                    return !self.locals.contains(name);
                }
                "crate" | "self" | "super" => return true,
                "attribute" => root.child_by_field_name("object"),
                "field_expression" => root.child_by_field_name("value"),
                "scoped_identifier" => root.child_by_field_name("path"),
                _ => return false,
            };
            let Some(parent) = next else { return false };
            root = parent;
        }
    }

    pub(in crate::performance) fn cached(
        &self,
        node: Node<'_>,
        function: Node<'_>,
        bytes: &[u8],
        region: std::ops::Range<usize>,
        helper: bool,
    ) -> bool {
        let source = |n| text(n, bytes);
        for parent in std::iter::successors(Some(node), Node::parent) {
            if parent == function || !region.contains(&parent.start_byte()) {
                break;
            }
            // Comments and intervening work after a cache hit returns
            // must not hide the guard. Only inspect preceding statements
            // within the block that executes before this use.
            if parent.parent().is_some_and(|block| block.kind() == "block") {
                for previous in
                    std::iter::successors(parent.prev_named_sibling(), Node::prev_named_sibling)
                        .filter(|n| !n.is_extra())
                        .take(32)
                {
                    let guard = if previous.kind() == "expression_statement" {
                        previous.named_child(0).unwrap_or(previous)
                    } else {
                        previous
                    };
                    if !matches!(guard.kind(), "if_statement" | "if_expression") {
                        continue;
                    }
                    let body = source(guard);
                    if !body.contains("continue") && !(helper && body.contains("return")) {
                        continue;
                    }
                    let Some(test) = guard.child_by_field_name("condition") else {
                        continue;
                    };
                    let condition = source(test);
                    if [
                        " in ",
                        ".get(",
                        ".contains_key(",
                        ".is_some(",
                        ".is_none(",
                        "None",
                        "Some(",
                    ]
                    .iter()
                    .any(|s| condition.contains(s))
                        || self.writes.contains_key(
                            condition
                                .trim_start_matches("not ")
                                .trim_start_matches('!')
                                .trim(),
                        )
                    {
                        return true;
                    }
                }
            }
            if matches!(parent.kind(), "except_clause" | "match_arm") {
                return true;
            }
            if matches!(
                parent.kind(),
                "if_statement" | "if_expression" | "elif_clause" | "conditional_expression"
            ) && let Some(test) = parent.child_by_field_name("condition").or_else(|| {
                (parent.kind() == "conditional_expression")
                    .then(|| parent.named_child(1))
                    .flatten()
            }) && !test.byte_range().contains(&node.start_byte())
            {
                let predicate = source(test);
                if [
                    " in ",
                    "None",
                    ".get(",
                    ".contains_key(",
                    ".is_none(",
                    ".is_some(",
                    ".entry(",
                ]
                .iter()
                .any(|needle| predicate.contains(needle))
                {
                    return true;
                }
                if self
                    .writes
                    .get(
                        predicate
                            .trim_start_matches("not ")
                            .trim_start_matches('!')
                            .trim(),
                    )
                    .is_some_and(|writes| writes.iter().any(|p| region.contains(p)))
                {
                    return true;
                }
            }
        }
        false
    }
}

/// Check the sequence type and leave element eligibility to the operation.
/// Bare Python sequences have a known container but no declared element.
pub(super) fn element_type<'a>(c: &Candidate<'a, '_>, id: Value) -> Option<&'a str> {
    let ty = c.param_type(id)?;
    if c.python {
        let (head, args) = ty.split_once('[').unwrap_or((ty, ""));
        let tuple = match head.trim() {
            "list" if c.builtin("list") => false,
            "tuple" if c.builtin("tuple") => true,
            name @ ("List" | "Tuple" | "typing.List" | "typing.Tuple") => {
                match c.imports.resolve(name)?.as_str() {
                    "typing.List" => false,
                    "typing.Tuple" => true,
                    _ => return None,
                }
            }
            _ => return None,
        };
        if args.is_empty() {
            return Some("");
        }
        let args = args.strip_suffix(']')?.trim();
        if tuple {
            let (item, rest) = args.split_once(',')?;
            return (rest.trim() == "...").then_some(item.trim());
        }
        return Some(args);
    }
    let ty = ty.trim_start_matches('&').trim_start();
    if let Some(slice) = ty.strip_prefix('[') {
        return Some(slice.strip_suffix(']')?.trim());
    }
    let (name, element) = ty.strip_suffix('>')?.split_once('<')?;
    (matches!(name.trim(), "Vec" | "std::vec::Vec" | "alloc::vec::Vec")
        && c.rust_std(name.split("::").next()?.trim()))
    .then_some(element.trim())
}
