//! Language-specific syntax for structural costs.
mod memory;
use super::Collection;
pub(super) use memory::{filled_size, full_slice, rebuild};
use std::collections::{HashMap, HashSet};
use tree_sitter::Node;

pub(super) fn children(node: Node<'_>) -> impl Iterator<Item = Node<'_>> {
    let mut cursor = node.walk();
    let mut more = cursor.goto_first_child();
    std::iter::from_fn(move || {
        while more {
            let child = cursor.node();
            more = cursor.goto_next_sibling();
            if child.is_named() && !child.is_extra() {
                return Some(child);
            }
        }
        None
    })
}
pub(super) fn text<'a>(node: Node<'_>, bytes: &'a [u8]) -> &'a str {
    node.utf8_text(bytes).unwrap_or("")
}
pub(super) fn span(node: Node<'_>) -> (usize, usize) {
    (node.start_byte(), node.end_byte())
}
pub(super) fn peel(mut node: Node<'_>) -> Node<'_> {
    while matches!(
        node.kind(),
        "parenthesized_expression" | "reference_expression" | "reference_pattern" | "ref_pattern"
    ) {
        let Some(inner) = node
            .child_by_field_name("value")
            .or_else(|| children(node).last())
        else {
            break;
        };
        node = inner;
    }
    node
}
pub(super) fn candidate(bytes: &[u8], calls: bool) -> bool {
    if calls {
        return true;
    }
    let Ok(s) = std::str::from_utf8(bytes) else {
        return false;
    };
    [
        "for", "while", "loop", " in ", "[", "vec!", ".", "::", "+=", "-=", "*=", "/=", "return {",
        "return{", "= {", "={",
    ]
    .iter()
    .any(|part| s.contains(part))
}

/// An empty block or a single scalar literal has no modeled work or input
/// alias. An implicit Rust return can otherwise inherit the last SSA value
/// (including an unused formal) when there is no instruction for the literal.
pub(super) fn trivial_body(function: Node<'_>) -> bool {
    let Some(body) = function.child_by_field_name("body") else {
        return false;
    };
    if body.kind() != "block" {
        return false;
    }
    let mut statements = children(body);
    let Some(mut result) = statements.next() else {
        return true;
    };
    if statements.next().is_some() {
        return false;
    }
    if result.kind() == "expression_statement" {
        result = result.named_child(0).unwrap_or(result);
    }
    if matches!(result.kind(), "return_statement" | "return_expression") {
        let Some(value) = result.named_child(0) else {
            return true;
        };
        result = value;
    }
    matches!(
        result.kind(),
        "integer"
            | "integer_literal"
            | "float"
            | "float_literal"
            | "true"
            | "false"
            | "boolean_literal"
            | "none"
            | "pass_statement"
    )
}

pub(super) fn rust_constructor(path: &str) -> bool {
    let Some((ty, "with_capacity" | "new")) = path.rsplit_once("::") else {
        return false;
    };
    let base = ty.split_once("::<").map_or(ty, |(name, _)| name);
    matches!(
        base,
        "Vec"
            | "std::vec::Vec"
            | "alloc::vec::Vec"
            | "String"
            | "std::string::String"
            | "alloc::string::String"
    )
}

/// An annotation such as list[int] | range is not evidence of a list.
/// Keep nested type arguments while requiring one complete outer type.
pub(super) fn python_base(ty: &str) -> Option<&str> {
    let ty = ty.trim();
    let Some((name, args)) = ty.split_once('[') else {
        return (!ty.contains('|')).then_some(ty);
    };
    let mut depth = 0usize;
    for b in args.strip_suffix(']')?.bytes() {
        match b {
            b'[' => depth += 1,
            b']' => depth = depth.checked_sub(1)?,
            _ => {}
        }
    }
    (depth == 0 && !name.contains('|')).then_some(name.trim())
}

pub(super) fn collection(ty: &str) -> Collection {
    let ty = ty.trim().trim_start_matches('&').trim_start();
    let ty = ty.strip_prefix("mut ").unwrap_or(ty);
    if ty.starts_with('[') {
        return Collection::Sequence;
    }
    match ty
        .split(['[', '<'])
        .next()
        .unwrap_or("")
        .trim()
        .trim_end_matches("::")
    {
        "bytearray" | "list" | "List" | "typing.List" | "tuple" | "Tuple" | "typing.Tuple"
        | "Vec" | "std::vec::Vec" | "alloc::vec::Vec" => Collection::Sequence,
        "dict"
        | "Dict"
        | "typing.Dict"
        | "HashMap"
        | "BTreeMap"
        | "std::collections::HashMap"
        | "std::collections::BTreeMap" => Collection::Map,
        "set"
        | "Set"
        | "typing.Set"
        | "frozenset"
        | "HashSet"
        | "BTreeSet"
        | "std::collections::HashSet"
        | "std::collections::BTreeSet" => Collection::Set,
        "String" | "str" | "std::string::String" | "alloc::string::String" | "bytes" => {
            Collection::Text
        }
        "Iterator" | "typing.Iterator" => Collection::Iterator,
        _ => Collection::Unknown,
    }
}

pub(super) struct Call<'a, 'tree> {
    pub function: Node<'tree>,
    pub receiver: Option<Node<'tree>>,
    pub leaf: &'a str,
    pub args: Node<'tree>,
}

pub(super) fn call<'a, 'tree>(node: Node<'tree>, bytes: &'a [u8]) -> Option<Call<'a, 'tree>> {
    if matches!(
        node.kind(),
        "method_invocation" | "member_call_expression" | "scoped_call_expression"
    ) {
        let function = node.child_by_field_name("name")?;
        return Some(Call {
            function,
            receiver: node
                .child_by_field_name("object")
                .or_else(|| node.child_by_field_name("scope")),
            leaf: text(function, bytes),
            args: node.child_by_field_name("arguments")?,
        });
    }
    if node.kind() == "call"
        && let Some(method) = node.child_by_field_name("method")
    {
        return Some(Call {
            function: method,
            receiver: node.child_by_field_name("receiver"),
            leaf: text(method, bytes),
            args: node.child_by_field_name("arguments")?,
        });
    }
    let mut function = node.child_by_field_name("function")?;
    if function.kind() == "generic_function" {
        function = function.child_by_field_name("function")?;
    }
    let (receiver, name) = match function.kind() {
        "selector_expression" => (
            function.child_by_field_name("operand"),
            function.child_by_field_name("field")?,
        ),
        "member_expression" => (
            function.child_by_field_name("object"),
            function.child_by_field_name("property")?,
        ),
        "attribute" => (
            function.child_by_field_name("object"),
            function.child_by_field_name("attribute")?,
        ),
        "field_expression" => (
            function
                .child_by_field_name("value")
                .or_else(|| function.child_by_field_name("argument")),
            function.child_by_field_name("field")?,
        ),
        "scoped_identifier" => (None, function.child_by_field_name("name")?),
        _ => (None, function),
    };
    Some(Call {
        function,
        receiver,
        leaf: text(name, bytes),
        args: node.child_by_field_name("arguments")?,
    })
}

/// Number of items in a half-open range, including descending steps.
pub(super) fn range_len(start: i64, end: i64, step: i64) -> Option<u64> {
    if step == 0 {
        return None;
    }
    let distance = if step > 0 {
        i128::from(end) - i128::from(start)
    } else {
        i128::from(start) - i128::from(end)
    };
    let stride = i128::from(step).abs();
    u64::try_from((distance.max(0) + stride - 1) / stride).ok()
}

enum Binding {
    Import(String),
    Package,
    Function,
    Other,
}

/// Visit binding positions only. A class name, a dictionary key and a
/// dotted value pattern all refer to existing objects.
pub(crate) fn python_captures<'t>(
    node: Node<'t>,
    remaining: usize,
    visit: &mut impl FnMut(Node<'t>),
) -> bool {
    let Some(next) = remaining.checked_sub(1) else {
        return false;
    };
    match node.kind() {
        "identifier" => visit(node),
        "dotted_name" if node.named_child_count() != 1 => (),
        "class_pattern" | "keyword_pattern" => {
            return children(node)
                .skip(1)
                .all(|n| python_captures(n, next, visit));
        }
        "dict_pattern" => {
            let mut cursor = node.walk();
            return node
                .children_by_field_name("value", &mut cursor)
                .chain(children(node).filter(|child| child.kind() == "splat_pattern"))
                .all(|n| python_captures(n, next, visit));
        }
        _ => return children(node).all(|n| python_captures(n, next, visit)),
    }
    true
}

#[derive(Default)]
pub(super) struct Imports<'a> {
    pub(super) rust_modules: std::cell::OnceCell<HashMap<String, bool>>,
    pub(super) cpp_project: std::cell::OnceCell<super::project::CppBindings>,
    pub(super) c_project: std::cell::OnceCell<super::project::CBindings>,
    pub(super) ruby_project: std::cell::OnceCell<super::project::RubyBindings>,
    pub(super) php: std::cell::OnceCell<super::project::PhpNames>,
    pub(super) java_project: std::cell::OnceCell<super::project::JavaClasses>,
    pub(super) java: std::cell::OnceCell<super::java::Names>,
    pub(super) go: std::cell::OnceCell<super::project::GoBindings>,
    pub(super) ecma: std::cell::OnceCell<super::project::EcmaBindings>,
    pub(in crate::performance) django_reads:
        std::cell::OnceCell<crate::advisory::query_loops::ReadSites>,
    names: HashMap<&'a str, Binding>,
    method_writes: std::cell::RefCell<HashMap<usize, HashSet<String>>>,
    wildcard: bool,
}

impl<'a> Imports<'a> {
    pub fn new(root: Node<'_>, bytes: &'a [u8]) -> Self {
        let mut result = Self::default();
        if root.kind() != "module" {
            return result;
        }
        // Even a nested function can rebind a module helper through global.
        // Avoid traversing function bodies in files without this declaration.
        if text(root, bytes).contains("global") {
            let mut cursor = root.walk();
            loop {
                let node = cursor.node();
                if node.kind() == "global_statement" {
                    for name in children(node).filter(|n| n.kind() == "identifier") {
                        result.names.insert(text(name, bytes), Binding::Other);
                    }
                }
                if cursor.goto_first_child() {
                    continue;
                }
                while !cursor.goto_next_sibling() {
                    if !cursor.goto_parent() {
                        break;
                    }
                }
                if cursor.node() == root {
                    break;
                }
            }
        }
        for node in children(root) {
            match node.kind() {
                "import_statement" | "import_from_statement" => {
                    let module = node.child_by_field_name("module_name");
                    for item in children(node).filter(|item| Some(*item) != module) {
                        if item.kind() == "wildcard_import" {
                            result.wildcard = true;
                            continue;
                        }
                        let imported =
                            text(item.child_by_field_name("name").unwrap_or(item), bytes);
                        let local = item
                            .child_by_field_name("alias")
                            .map(|n| text(n, bytes))
                            .unwrap_or(imported);
                        let path = module.map_or_else(
                            || imported.to_owned(),
                            |n| {
                                let prefix = text(n, bytes);
                                if prefix.ends_with('.') {
                                    format!("{prefix}{imported}")
                                } else {
                                    format!("{prefix}.{imported}")
                                }
                            },
                        );
                        // `import shop.helpers` binds shop, while an alias
                        // binds only the alias. Retain the exact module too.
                        if module.is_none()
                            && let Some((root, _)) = local.split_once('.')
                        {
                            result
                                .names
                                .entry(root)
                                .and_modify(|binding| {
                                    if !matches!(binding, Binding::Package) {
                                        *binding = Binding::Other;
                                    }
                                })
                                .or_insert(Binding::Package);
                        }
                        result
                            .names
                            .entry(local)
                            .and_modify(|v| *v = Binding::Other)
                            .or_insert(Binding::Import(path));
                    }
                }
                "function_definition" | "class_definition" => {
                    if let Some(name) = node.child_by_field_name("name") {
                        let name = text(name, bytes);
                        let binding = if node.kind() == "function_definition" {
                            Binding::Function
                        } else {
                            Binding::Other
                        };
                        result
                            .names
                            .entry(name)
                            .and_modify(|v| *v = Binding::Other)
                            .or_insert(binding);
                    }
                }
                _ => result.invalidate_bindings(node, bytes, 0),
            }
        }
        result
    }

    // Module-level control flow and destructuring can replace a helper
    // or import just as a direct assignment can. Never infer a new target
    // through a conditional definition.
    fn invalidate_bindings(&mut self, node: Node<'_>, bytes: &'a [u8], depth: usize) {
        if depth >= 48 {
            self.wildcard = true;
            return;
        }
        let target = match node.kind() {
            "assignment" | "augmented_assignment" | "for_statement" => {
                node.child_by_field_name("left")
            }
            "function_definition" | "class_definition" | "named_expression" => {
                node.child_by_field_name("name")
            }
            "as_pattern" => node.child_by_field_name("alias"),
            "delete_statement" => node.named_child(0),
            "import_statement" | "import_from_statement" => {
                let module = node.child_by_field_name("module_name");
                for item in children(node).filter(|c| Some(*c) != module) {
                    if item.kind() == "wildcard_import" {
                        self.wildcard = true;
                        continue;
                    }
                    let name = text(item.child_by_field_name("alias").unwrap_or(item), bytes);
                    self.names
                        .insert(name.split('.').next().unwrap_or(name), Binding::Other);
                }
                return;
            }
            "case_pattern" => {
                if !python_captures(node, 48 - depth, &mut |name| {
                    self.names.insert(text(name, bytes), Binding::Other);
                }) {
                    self.wildcard = true;
                }
                return;
            }
            "expression_statement"
            | "parenthesized_expression"
            | "decorated_definition"
            | "block"
            | "if_statement"
            | "elif_clause"
            | "else_clause"
            | "try_statement"
            | "except_clause"
            | "finally_clause"
            | "while_statement"
            | "with_statement"
            | "with_clause"
            | "with_item"
            | "match_statement"
            | "case_clause" => None,
            // A walrus in an argument, container or comprehension can bind
            // in the surrounding module. Lambda bodies bind their own names.
            "lambda" => return,
            _ if node.named_child_count() != 0 && text(node, bytes).contains(":=") => None,
            _ => return,
        };
        if let Some(lhs) = target {
            self.invalidate_target(lhs, bytes, depth + 1)
        }
        if !matches!(node.kind(), "function_definition" | "class_definition") {
            for child in children(node) {
                self.invalidate_bindings(child, bytes, depth + 1)
            }
        }
    }

    fn invalidate_target(&mut self, node: Node<'_>, bytes: &'a [u8], depth: usize) {
        if depth >= 48 {
            self.wildcard = true;
            return;
        }
        match node.kind() {
            "identifier" | "attribute" => {
                self.names.insert(text(node, bytes), Binding::Other);
            }
            "tuple_pattern"
            | "list_pattern"
            | "pattern_list"
            | "tuple"
            | "list"
            | "list_splat_pattern"
            | "as_pattern_target"
            | "parenthesized_expression"
            | "expression_list" => {
                for item in children(node) {
                    self.invalidate_target(item, bytes, depth + 1)
                }
            }
            _ => {}
        }
    }

    pub fn local_function(&self, name: &str) -> bool {
        !self.wildcard && matches!(self.names.get(name), Some(Binding::Function))
    }

    // Instance attributes can replace a method before the caller runs,
    // most commonly in __init__. Inspect each referenced class only once.
    pub fn unshadowed_method(&self, site: Node<'_>, bytes: &[u8], name: &str) -> bool {
        let Some(class) = std::iter::successors(Some(site), Node::parent)
            .find(|n| n.kind() == "class_definition")
        else {
            return false;
        };
        let Some(owner) = class.child_by_field_name("name") else {
            return false;
        };
        let owner = text(owner, bytes);
        if class.descendant_count() > 131_072
            || self.names.contains_key(format!("{owner}.{name}").as_str())
        {
            return false;
        }
        let mut writes = self.method_writes.borrow_mut();
        let shadowed = writes.entry(class.start_byte()).or_insert_with(|| {
            let mut names = HashSet::new();
            let mut pending = vec![(class, false)];
            while let Some((node, in_method)) = pending.pop() {
                if node.kind() == "class_definition" && node != class {
                    continue;
                }
                let in_method = in_method || node.kind() == "function_definition";
                if matches!(
                    node.kind(),
                    "assignment" | "augmented_assignment" | "for_statement"
                ) && let Some(lhs) = node.child_by_field_name("left")
                {
                    if !in_method && lhs.kind() == "identifier" {
                        names.insert(text(lhs, bytes).to_owned());
                    } else if lhs.kind() == "attribute"
                        && let Some(object) = lhs.child_by_field_name("object")
                        && let Some(attr) = lhs.child_by_field_name("attribute")
                    {
                        let object = text(peel(object), bytes);
                        if object == "self" || object == owner {
                            names.insert(text(attr, bytes).to_owned());
                        }
                    }
                }
                pending.extend(children(node).map(|child| (child, in_method)));
            }
            names
        });
        !shadowed.contains(name)
    }

    pub fn unbound(&self, name: &str) -> bool {
        !self.wildcard && !self.names.contains_key(name)
    }

    pub fn resolve(&self, name: &str) -> Option<String> {
        if self.wildcard {
            return None;
        }
        let (root, suffix) = name.split_once('.').unwrap_or((name, ""));
        if !suffix.is_empty() && matches!(self.names.get(name), Some(Binding::Other)) {
            return None;
        }
        let path = match self.names.get(root)? {
            Binding::Import(path) => path,
            Binding::Package => {
                let (module, _) = name.rsplit_once('.')?;
                return matches!(self.names.get(module), Some(Binding::Import(_)))
                    .then(|| name.to_owned());
            }
            _ => return None,
        };
        Some(if suffix.is_empty() {
            path.clone()
        } else {
            format!("{path}.{suffix}")
        })
    }
}

/// An explicit short-circuit scan. The iterator model already charges for
/// visiting its elements. Keep the operation for source attribution as well.
pub(super) struct Probe<'tree> {
    pub source: Node<'tree>,
    pub key: Node<'tree>,
    pub first_match: bool,
}

fn only(node: Node<'_>) -> Option<Node<'_>> {
    let mut parts = children(node);
    let item = parts.next()?;
    parts.next().is_none().then_some(item)
}

fn unwrapped(node: Node<'_>) -> Option<Node<'_>> {
    if node.kind() == "expression_statement" {
        only(node)
    } else {
        Some(node)
    }
}

/// Recognize a direct equality search. No user-defined transforms, extra
/// filters, custom predicates or arbitrary nested statements.
pub(super) fn probe<'t>(node: Node<'t>, bytes: &[u8]) -> Option<Probe<'t>> {
    let (clause, test, first_match) = match node.kind() {
        "call" => {
            let f = call(node, bytes)?;
            if f.receiver.is_some() || !matches!(f.leaf, "any" | "next") {
                return None;
            }
            let generator = if f.args.kind() == "generator_expression" {
                f.args
            } else {
                peel(children(f.args).next()?)
            };
            if generator.kind() != "generator_expression" {
                return None;
            }
            let mut parts = children(generator);
            let expr = peel(parts.next()?);
            let clause = parts.next()?;
            if clause.kind() != "for_in_clause" {
                return None;
            }
            let test = if f.leaf == "next" {
                if expr.kind() != "identifier"
                    || text(expr, bytes) != text(clause.child_by_field_name("left")?, bytes)
                {
                    return None;
                }
                let filter = parts.next()?;
                if filter.kind() != "if_clause" {
                    return None;
                }
                peel(only(filter)?)
            } else {
                expr
            };
            if parts.next().is_some() {
                return None;
            }
            (clause, test, f.leaf == "next")
        }
        "for_statement" | "for_expression" => {
            let guard = unwrapped(only(node.child_by_field_name("body")?)?)?;
            if !matches!(guard.kind(), "if_statement" | "if_expression")
                || guard.child_by_field_name("alternative").is_some()
                || node.child_by_field_name("alternative").is_some()
            {
                return None;
            }
            let mut action = children(guard.child_by_field_name("consequence")?);
            let mut exit = unwrapped(action.next()?)?;
            if matches!(exit.kind(), "assignment" | "assignment_expression") {
                let value = peel(exit.child_by_field_name("right")?);
                if exit.child_by_field_name("left")?.kind() != "identifier"
                    || !matches!(value.kind(), "identifier" | "true" | "boolean_literal")
                {
                    return None;
                }
                exit = unwrapped(action.next()?)?;
            }
            let simple_exit = match exit.kind() {
                "break_statement" | "break_expression" => children(exit).next().is_none(),
                "return_statement" | "return_expression" => only(exit).is_some_and(|result| {
                    matches!(result.kind(), "identifier" | "true" | "boolean_literal")
                }),
                _ => false,
            };
            if action.next().is_some() || !simple_exit {
                return None;
            }
            (node, peel(guard.child_by_field_name("condition")?), true)
        }
        _ => return None,
    };
    let source = peel(
        clause
            .child_by_field_name("right")
            .or_else(|| clause.child_by_field_name("value"))?,
    );
    let item = peel(
        clause
            .child_by_field_name("left")
            .or_else(|| clause.child_by_field_name("pattern"))?,
    );
    if source.kind() != "identifier" || item.kind() != "identifier" {
        return None;
    }
    let key = equality_key(test, item, bytes)?;
    Some(Probe {
        source,
        key,
        first_match,
    })
}

pub(super) fn equality_key<'t>(test: Node<'t>, item: Node<'t>, bytes: &[u8]) -> Option<Node<'t>> {
    if !matches!(test.kind(), "comparison_operator" | "binary_expression")
        || test.named_child_count() != 2
    {
        return None;
    }
    let a = test.named_child(0)?;
    let b = test.named_child(1)?;
    if bytes.get(a.end_byte()..b.start_byte())?.trim_ascii() != b"==" {
        return None;
    }
    let simple = |n| {
        let mut node = peel(n);
        while node.kind() == "unary_expression" && text(node, bytes).starts_with('*') {
            node = peel(node.named_child(0)?);
        }
        Some(node)
    };
    let a = simple(a)?;
    let b = simple(b)?;
    let is_item = |n| text(n, bytes) == text(item, bytes);
    match (is_item(a), is_item(b)) {
        (true, false) => Some(b),
        (false, true) => Some(a),
        _ => None,
    }
}

pub(super) fn statement_anchor(node: Node<'_>) -> Option<Node<'_>> {
    let parent = node.parent()?;
    let rhs = match parent.kind() {
        "let_declaration" | "named_expression" | "variable_declarator" => {
            parent.child_by_field_name("value")?
        }
        "assignment" | "assignment_expression" => parent.child_by_field_name("right")?,
        "return_statement" | "return_expression" => only(parent)?,
        _ => return None,
    };
    (rhs == node).then_some(parent)
}
