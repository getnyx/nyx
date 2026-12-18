//! Source-level evidence for Rust buffer allocations, copies and retention.

use super::{Confidence, Diag, diagnostic};
use crate::rust_resolve::{RustUseMap, parse_scope_uses};
use std::collections::{HashMap, HashSet};
use std::path::Path;
use tree_sitter::Node;

const CLONE: &str = "perf.rust.redundant_buffer_clone";
const ALLOCATION: &str = "perf.rust.repeated_buffer_allocation";
const GROWTH: &str = "perf.rust.unbounded_vec_growth";

#[cfg(test)]
pub(super) fn scan_auto(root: Node<'_>, bytes: &[u8], path: &Path, lang: &str) -> Vec<Diag> {
    if lang != "rust" || root.has_error() {
        return Vec::new();
    }
    let Ok(source) = std::str::from_utf8(bytes) else {
        return Vec::new();
    };
    if !source.contains("len") {
        return Vec::new();
    }

    // Jump directly to possible method names on the existing tree. The AST
    // determines the call shape, including whitespace and comments.
    let mut scan = Scan::new(bytes, path, true);
    for (start, word) in source.match_indices("clone") {
        let end = start + word.len();
        if let Some(method) = root.named_descendant_for_byte_range(start, end)
            && method.kind() == "field_identifier"
            && method.byte_range() == (start..end)
            && let Some(call) = method.parent().and_then(|field| field.parent())
        {
            scan.buffer_clone(call);
        }
    }
    scan.findings
}

pub(super) fn scan(root: Node<'_>, bytes: &[u8], path: &Path, lang: &str) -> Vec<Diag> {
    if lang != "rust"
        || ![&b"clone"[..], b"with_capacity", b"push"]
            .iter()
            .any(|word| bytes.windows(word.len()).any(|window| window == *word))
    {
        return Vec::new();
    }

    let mut scan = Scan::new(bytes, path, false);
    for node in subtree(root) {
        match node.kind() {
            "call_expression" => scan.buffer_clone(node),
            "let_declaration" => scan.loop_allocation(node),
            "loop_expression" | "while_expression" => scan.loop_growth(node),
            _ => {}
        }
    }
    scan.findings
        .sort_by(|a, b| (a.line, a.col, &a.id).cmp(&(b.line, b.col, &b.id)));
    scan.findings
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Elements {
    Unknown,
    Plain,
    Other,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Buffer {
    String,
    Vec(Elements),
}

impl Buffer {
    fn name(self) -> &'static str {
        match self {
            Self::String => "String",
            Self::Vec(_) => "Vec",
        }
    }

    fn is_copyable_buffer(self) -> bool {
        matches!(self, Self::String | Self::Vec(Elements::Plain))
    }

    fn shared_view(self, method: &str) -> bool {
        matches!(
            (self, method),
            (Self::String, "as_str" | "as_bytes") | (Self::Vec(_), "as_slice")
        )
    }
}

#[derive(Default)]
struct Scope<'src> {
    imports: RustUseMap,
    types: HashSet<&'src str>,
    values: HashSet<&'src str>,
    consuming: Option<Result<HashSet<&'src str>, ()>>,
    no_prelude: bool,
}

enum TypeName {
    Implicit,
    Imported(String),
    Shadowed,
}

struct Scan<'src> {
    bytes: &'src [u8],
    path: &'src Path,
    auto: bool,
    scopes: HashMap<usize, Scope<'src>>,
    findings: Vec<Diag>,
}

/// Share the Rust source checks' lexical type resolution with the structural
/// checks. One cache per file avoids rescanning every scope per operation.
pub(crate) struct TypeScope<'src>(Scan<'src>);

impl<'src> TypeScope<'src> {
    pub(crate) fn new(bytes: &'src [u8], path: &'src Path) -> Self {
        Self(Scan::new(bytes, path, false))
    }

    /// Resolve a crate-qualified name or an explicit import at its use site.
    /// An absolute path bypasses local names, including modules and type aliases.
    pub(crate) fn path(&mut self, at: Node<'_>, raw: &str) -> Option<String> {
        if let Some(path) = raw.strip_prefix("::") {
            return Some(path.to_owned());
        }
        let (head, tail) = raw.split_at(raw.find("::").unwrap_or(raw.len()));
        match self.0.visible_type(at, head) {
            TypeName::Shadowed => None,
            TypeName::Implicit => (!tail.is_empty()).then(|| raw.to_owned()),
            TypeName::Imported(mut path) => {
                // A local value can replace a directly imported function.
                if tail.is_empty() && at.kind() == "identifier" && self.0.local_value(at) {
                    return None;
                }
                let root = path.split("::").next()?;
                if root != head && !matches!(self.0.visible_type(at, root), TypeName::Implicit) {
                    return None;
                }
                path.push_str(tail);
                Some(path)
            }
        }
    }

    pub(crate) fn unshadowed(&mut self, node: Node<'_>, name: &str) -> bool {
        if matches!(name, "clone" | "to_vec" | "to_owned" | "contains")
            && self.0.custom_buffer_method(node, &[name])
        {
            return false;
        }
        match self.0.visible_type(node, name) {
            TypeName::Implicit => true,
            TypeName::Shadowed => false,
            TypeName::Imported(path) => match (name, path.trim_start_matches("::")) {
                ("Regex", "regex::Regex" | "regex::bytes::Regex") => true,
                ("Vec", "std::vec::Vec" | "alloc::vec::Vec")
                | ("String", "std::string::String" | "alloc::string::String") => {
                    self.0.standard_type(&path, node).is_some()
                }
                _ => false,
            },
        }
    }
}

impl<'src> Scan<'src> {
    fn new(bytes: &'src [u8], path: &'src Path, auto: bool) -> Self {
        Self {
            bytes,
            path,
            auto,
            scopes: HashMap::new(),
            findings: Vec::new(),
        }
    }

    fn text(&self, node: Node<'_>) -> &'src str {
        node.utf8_text(self.bytes).unwrap_or_default()
    }

    fn name(&self, node: Node<'_>) -> &'src str {
        let text = self.text(node);
        text.strip_prefix("r#").unwrap_or(text)
    }

    fn emit(&mut self, site: Node<'_>, rule: &str, confidence: Confidence, message: String) {
        let point = site.start_position();
        self.findings.push(diagnostic(
            self.path,
            point.row + 1,
            point.column + 1,
            rule,
            confidence,
            message,
        ));
    }

    fn buffer_clone(&mut self, call: Node<'_>) {
        let Some((receiver, clone_method, args)) = method_call(call) else {
            return;
        };
        if self.name(clone_method) != "clone" || expressions(args).next().is_some() {
            return;
        }
        let used = if self.auto { call } else { shared_borrow(call) };
        let Some((mut read, mut args, mut read_call)) = receiver_use(used) else {
            return;
        };
        let first_method = self.name(read);
        if (self.auto && first_method != "len") || !self.may_execute(read_call) {
            return;
        }
        let view = if matches!(first_method, "as_str" | "as_bytes" | "as_slice")
            && expressions(args).next().is_none()
        {
            let Some(view_use) = receiver_use(read_call) else {
                return;
            };
            (read, args, read_call) = view_use;
            Some(first_method)
        } else {
            None
        };
        let method = self.name(read);
        if read_call.has_error() || !read_only(method) || expressions(args).next().is_some() {
            return;
        }
        let receiver = unparenthesize(receiver);
        let Some(buffer) = self.receiver_buffer(receiver, 0) else {
            return;
        };
        if !buffer.is_copyable_buffer()
            || view.is_some_and(|view| !buffer.shared_view(view))
            || self.custom_buffer_method(receiver, &["clone", first_method, method])
        {
            return;
        }

        let name = self.text(receiver);
        self.emit(
            clone_method,
            CLONE,
            Confidence::High,
            format!(
                "`{name}.clone()` can allocate and copy a {} buffer just to call `{method}()`. Call `{method}()` on `{name}` directly.",
                buffer.name()
            ),
        );
    }

    // A trait's by-value method can precede a standard method requiring an
    // implicit borrow. An enclosing module's traits do not enter a child
    // module unless the child imports them.
    fn custom_buffer_method(&mut self, receiver: Node<'_>, methods: &[&str]) -> bool {
        ancestors(receiver)
            .take_while(|node| node.kind() != "mod_item")
            .filter(|scope| matches!(scope.kind(), "block" | "source_file" | "declaration_list"))
            .any(|node| {
                if self.scope(node).consuming.is_none() {
                    let result = self.consuming_methods(node);
                    self.scope(node).consuming = Some(result);
                }
                let Some(Ok(consuming)) = &self.scope(node).consuming else {
                    return true; // An alias cycle or excessive chain is ambiguous.
                };
                methods.iter().any(|method| consuming.contains(method))
            })
    }

    // Stop at the selected branch of a constant condition. A conditional
    // return with a live fallthrough must not hide a later buffer operation.
    fn always_exits(&self, stmt: Node<'_>, depth: usize) -> bool {
        if depth >= 16 {
            return false;
        }
        let stmt = unparenthesize(statement_expr(stmt));
        let exits = |node| self.always_exits(node, depth + 1);
        match stmt.kind() {
            "return_expression" | "break_expression" | "continue_expression" => true,
            "block" if stmt.named_child(0).is_none_or(|n| n.kind() != "label") => {
                expressions(stmt).any(exits)
            }
            "else_clause" => only_arg(stmt).is_some_and(exits),
            "if_expression" => {
                let condition = stmt
                    .child_by_field_name("condition")
                    .map(|n| self.text(unparenthesize(n)));
                let branch = |field| stmt.child_by_field_name(field).is_some_and(exits);
                match condition {
                    Some("true") => branch("consequence"),
                    Some("false") => branch("alternative"),
                    _ => branch("consequence") && branch("alternative"),
                }
            }
            _ => false,
        }
    }

    fn may_execute(&self, call: Node<'_>) -> bool {
        let mut child = call;
        for parent in ancestors(call) {
            let is_field = |field| parent.child_by_field_name(field) == Some(child);
            match parent.kind() {
                "function_item" => return true,
                "closure_expression" | "async_block" | "const_block" => return !self.auto,
                "block"
                    if expressions(parent)
                        .take_while(|stmt| *stmt != child)
                        .any(|stmt| self.always_exits(stmt, 0)) =>
                {
                    return false;
                }
                "if_expression" => {
                    if let Some(condition) = parent.child_by_field_name("condition") {
                        match self.text(unparenthesize(condition)) {
                            "false" if is_field("consequence") => return false,
                            "true" if is_field("alternative") => return false,
                            _ => {}
                        }
                    }
                }
                "for_expression" | "while_expression"
                    if is_field("body") && !self.loop_may_run(parent, 1) =>
                {
                    return false;
                }
                "binary_expression" if is_field("right") => {
                    if let (Some(left), Some(op)) = (
                        parent.child_by_field_name("left"),
                        parent.child_by_field_name("operator"),
                    ) && matches!(
                        (self.text(unparenthesize(left)), op.kind()),
                        ("false", "&&") | ("true", "||")
                    ) {
                        return false;
                    }
                }
                _ => {}
            }
            child = parent;
        }
        !self.auto
    }

    fn loop_allocation(&mut self, decl: Node<'_>) {
        let (Some(binding), Some(value), Some(block)) = (
            decl.child_by_field_name("pattern"),
            decl.child_by_field_name("value"),
            decl.parent(),
        ) else {
            return;
        };
        let Some(loop_node) = block.parent() else {
            return;
        };
        if binding.kind() != "identifier"
            || loop_node.child_by_field_name("body") != Some(block)
            || loop_node.has_error()
            || !self.loop_may_run(loop_node, 2)
        {
            return;
        }
        let Some((constructed, method, args)) = self.constructor(value) else {
            return;
        };
        let allocates_on_creation = match self.name(method) {
            "with_capacity"
                if only_arg(args)
                    .and_then(|arg| self.integer(arg))
                    .is_some_and(|n| n > 0) =>
            {
                true
            }
            "new" if expressions(args).next().is_none() => false,
            _ => return,
        };
        let buffer = match decl.child_by_field_name("type") {
            Some(ty) => self.buffer_type(ty).unwrap_or(constructed),
            None => constructed,
        };
        if buffer == Buffer::Vec(Elements::Other) || buffer.name() != constructed.name() {
            return;
        }

        let name = self.name(binding);
        let mut used_as_scratch = false;
        let mut holds_data = buffer.is_copyable_buffer();
        let mut pushes_into_empty_buffer = false;
        for stmt in expressions(block) {
            let exit = statement_expr(stmt).kind();
            if matches!(exit, "return_expression" | "break_expression")
                || (stmt.start_byte() < decl.start_byte() && exit == "continue_expression")
            {
                return;
            }
            if stmt.start_byte() <= decl.start_byte() {
                continue;
            }
            for reference in subtree(stmt).filter(|node| self.mentions(*node, name)) {
                let Some((method, args, call)) = receiver_use(reference) else {
                    return;
                };
                let method = self.name(method);
                if scratch_write(buffer, method) {
                    used_as_scratch = true;
                    if method == "push" {
                        holds_data |= only_arg(args).is_some_and(nonzero_literal_type);
                        pushes_into_empty_buffer |= call == statement_expr(stmt);
                    }
                } else if buffer.shared_view(method) && expressions(args).next().is_none() {
                    if !self.immediately_used_view(call) {
                        return;
                    }
                } else if !read_only(method) || expressions(args).next().is_some() {
                    return;
                }
                if ancestors(reference)
                    .take_while(|node| *node != block)
                    .any(|node| {
                        matches!(
                            node.kind(),
                            "closure_expression" | "async_block" | "macro_invocation"
                        )
                    })
                {
                    return;
                }
            }
        }
        if used_as_scratch && holds_data && (allocates_on_creation || pushes_into_empty_buffer) {
            let operation = if allocates_on_creation {
                format!("`{}::with_capacity`", buffer.name())
            } else {
                format!("Pushing into the fresh `{}`", buffer.name())
            };
            self.emit(
                method,
                ALLOCATION,
                Confidence::Medium,
                format!(
                    "{operation} allocates new scratch storage for `{name}` on each iteration. Consider allocating it before the loop and clearing it between iterations."
                ),
            );
        }
    }

    fn loop_growth(&mut self, loop_node: Node<'_>) {
        if loop_node.has_error()
            || (loop_node.kind() != "loop_expression"
                && !loop_node
                    .child_by_field_name("condition")
                    .is_some_and(|cond| self.text(unparenthesize(cond)) == "true"))
        {
            return;
        }
        let Some(body) = loop_node.child_by_field_name("body") else {
            return;
        };
        let mut reported = HashSet::new();
        for stmt in expressions(body).map(statement_expr) {
            let Some((receiver, method, args)) = method_call(stmt) else {
                continue;
            };
            if self.name(method) != "push" || receiver.kind() != "identifier" {
                continue;
            }
            let name = self.name(receiver);
            if reported.contains(name) {
                continue;
            }
            let Some(decl) = local_binding(self.bytes, receiver) else {
                continue;
            };
            if decl.kind() != "let_declaration" || decl.start_byte() >= loop_node.start_byte() {
                continue;
            }
            let nonzero_element = match self.receiver_buffer(receiver, 0) {
                Some(Buffer::Vec(Elements::Plain)) => true,
                Some(Buffer::Vec(Elements::Unknown)) => {
                    only_arg(args).is_some_and(nonzero_literal_type)
                }
                _ => false,
            };
            if !nonzero_element || !self.retains_all(body, name) {
                continue;
            }
            reported.insert(name);
            self.emit(
                method,
                GROWTH,
                Confidence::Medium,
                format!(
                    "This loop adds an item to `{name}` on every iteration and has no visible bound or eviction. Bound the vector or discard items after use."
                ),
            );
        }
    }

    fn retains_all(&self, body: Node<'_>, name: &str) -> bool {
        subtree(body).all(|node| {
            if node.is_error()
                || node.is_missing()
                || matches!(
                    node.kind(),
                    "break_expression"
                        | "continue_expression"
                        | "return_expression"
                        | "try_expression"
                        | "yield_expression"
                        | "macro_invocation"
                        | "macro_definition"
                        | "unsafe_block"
                        | "while_expression"
                        | "loop_expression"
                        | "for_expression"
                )
            {
                return false;
            }
            !self.mentions(node, name)
                || receiver_use(node).is_some_and(|(method, args, _)| {
                    let method = self.name(method);
                    (method == "push" && only_arg(args).is_some())
                        || (read_only(method) && expressions(args).next().is_none())
                })
        })
    }

    fn immediately_used_view(&self, view: Node<'_>) -> bool {
        receiver_use(view).is_some_and(|(read, args, _)| {
            read_only(self.name(read)) && expressions(args).next().is_none()
        }) || parenthesized(view).parent().is_some_and(|parent| {
            parent.kind() == "arguments"
                && parent
                    .parent()
                    .and_then(|call| call.parent())
                    .is_some_and(|stmt| stmt.kind() == "expression_statement")
        })
    }

    fn loop_may_run(&self, node: Node<'_>, iterations: usize) -> bool {
        match node.kind() {
            "loop_expression" => true,
            "while_expression" => node
                .child_by_field_name("condition")
                .is_some_and(|cond| self.text(unparenthesize(cond)) != "false"),
            "for_expression" => node.child_by_field_name("value").is_some_and(|value| {
                let value = unparenthesize(value);
                match value.kind() {
                    "range_expression" => {
                        let mut ends = expressions(value);
                        let mut cursor = value.walk();
                        let inclusive =
                            value.children(&mut cursor).any(|part| part.kind() == "..=");
                        ends.next().zip(ends.next()).is_none_or(|(start, end)| {
                            self.range_may_run(start, end, inclusive, iterations)
                        })
                    }
                    "array_expression" => match value.child_by_field_name("length") {
                        Some(len) => self
                            .integer(len)
                            .is_none_or(|len| len >= iterations as u128),
                        None => expressions(value).nth(iterations - 1).is_some(),
                    },
                    _ => true,
                }
            }),
            _ => false,
        }
    }

    fn range_may_run(
        &self,
        start: Node<'_>,
        end: Node<'_>,
        inclusive: bool,
        iterations: usize,
    ) -> bool {
        let distance = iterations - usize::from(inclusive);
        if let (Some(start), Some(end)) = (self.integer(start), self.integer(end)) {
            return end >= start && end - start >= distance as u128;
        }
        self.signed_integer(start)
            .zip(self.signed_integer(end))
            .is_none_or(|(start, end)| end.saturating_sub(start) >= distance as i128)
    }

    fn signed_integer(&self, node: Node<'_>) -> Option<i128> {
        let node = unparenthesize(node);
        if node.kind() == "unary_expression" && node.child(0)?.kind() == "-" {
            let magnitude = self.integer(expressions(node).next()?)?;
            if magnitude == i128::MIN.unsigned_abs() {
                return Some(i128::MIN);
            }
            return Some(-i128::try_from(magnitude).ok()?);
        }
        i128::try_from(self.integer(node)?).ok()
    }

    fn integer(&self, node: Node<'_>) -> Option<u128> {
        let node = unparenthesize(node);
        if node.kind() != "integer_literal" {
            return None;
        }
        // Any integer suffix starts with `i` or `u`, neither of which is a digit.
        let digits = self.text(node).split(['i', 'u']).next()?.replace('_', "");
        for (prefix, radix) in [("0x", 16), ("0o", 8), ("0b", 2)] {
            if let Some(digits) = digits.strip_prefix(prefix) {
                return u128::from_str_radix(digits, radix).ok();
            }
        }
        digits.parse().ok()
    }

    fn mentions(&self, node: Node<'_>, name: &str) -> bool {
        matches!(node.kind(), "identifier" | "shorthand_field_identifier")
            && self.name(node) == name
    }

    fn local_value(&mut self, at: Node<'_>) -> bool {
        let name = self.name(at);
        Self::value_declaration(self.bytes, at).is_some()
            || ancestors(at)
                .filter(|node| node.kind() == "block")
                .any(|node| self.scope(node).values.contains(name))
    }

    fn value_declaration<'tree>(bytes: &[u8], at: Node<'tree>) -> Option<Node<'tree>> {
        let name = |n: Node<'_>| {
            n.utf8_text(bytes)
                .unwrap_or_default()
                .trim_start_matches("r#")
        };
        let key = name(at);
        let binds = |pattern| {
            subtree(pattern).any(|n| {
                matches!(n.kind(), "identifier" | "shorthand_field_identifier") && name(n) == key
            })
        };
        let mut child = at;
        for node in ancestors(at) {
            match node.kind() {
                "block" => {
                    let mut prior = child.prev_named_sibling();
                    while let Some(stmt) = prior {
                        if stmt.kind() == "let_declaration"
                            && stmt.child_by_field_name("pattern").is_some_and(binds)
                        {
                            return Some(stmt);
                        }
                        prior = stmt.prev_named_sibling();
                    }
                }
                "for_expression" | "match_arm" => {
                    if node.child_by_field_name("pattern").is_some_and(binds) {
                        return Some(node);
                    }
                }
                "if_expression" | "while_expression" => {
                    if node.child_by_field_name("condition").is_some_and(|cond| {
                        matches!(cond.kind(), "let_condition" | "let_chain")
                            && subtree(cond).any(|part| {
                                part.kind() == "let_condition"
                                    && part.child_by_field_name("pattern").is_some_and(binds)
                            })
                    }) {
                        return Some(node);
                    }
                }
                "function_item" | "closure_expression" => {
                    if let Some(params) = node.child_by_field_name("parameters") {
                        for param in expressions(params) {
                            if binds(param.child_by_field_name("pattern").unwrap_or(param)) {
                                return Some(param);
                            }
                        }
                    }
                    if node.kind() == "function_item" {
                        return None;
                    }
                }
                _ => {}
            }
            child = node;
        }
        None
    }

    fn receiver_buffer(&mut self, node: Node<'_>, depth: usize) -> Option<Buffer> {
        if node.kind() != "identifier" || depth >= 8 {
            return None;
        }
        let binding = local_binding(self.bytes, node)?;
        // Items and imports are visible throughout a block, even before the
        // declaration. Only inspect blocks nested inside the candidate binding.
        let name = self.name(node);
        if ancestors(node)
            .take_while(|parent| parent.start_byte() > binding.start_byte())
            .filter(|parent| parent.kind() == "block")
            .any(|block| {
                let scope = self.scope(block);
                scope.values.contains(name)
                    || scope.imports.aliases.contains_key(name)
                    || scope.imports.aliases.contains_key(&format!("r#{name}"))
            })
        {
            return None;
        }
        if let Some(mut ty) = binding.child_by_field_name("type") {
            // A method call on `&String` or `&Vec<T>` selects `Clone` on the
            // buffer. On a double shared reference it can clone the reference.
            if ty.kind() == "reference_type" {
                if self.auto {
                    return None;
                }
                ty = ty.child_by_field_name("type")?;
            }
            return self.buffer_type(ty);
        }
        let value = unparenthesize(binding.child_by_field_name("value")?);
        if let Some((buffer, _, _)) = self.constructor(value) {
            return Some(buffer);
        }
        if self.auto {
            // Avoid assumptions about method dispatch and alias chains.
            return None;
        }
        if let Some((literal, method, args)) = method_call(value)
            && matches!(literal.kind(), "string_literal" | "raw_string_literal")
            && !self.text(literal).starts_with(['b', 'c'])
            && matches!(self.name(method), "to_string" | "to_owned")
            && expressions(args).next().is_none()
        {
            return Some(Buffer::String);
        }
        self.receiver_buffer(value, depth + 1)
    }

    fn constructor<'tree>(
        &mut self,
        node: Node<'tree>,
    ) -> Option<(Buffer, Node<'tree>, Node<'tree>)> {
        let node = unparenthesize(node);
        let (function, args) = call_parts(node)?;
        if function.kind() != "scoped_identifier" {
            return None;
        }
        let method = function.child_by_field_name("name")?;
        if !matches!(self.name(method), "new" | "with_capacity" | "from") {
            return None;
        }
        let buffer = self.buffer_type(function.child_by_field_name("path")?)?;
        Some((buffer, method, args))
    }

    fn buffer_type(&mut self, ty: Node<'_>) -> Option<Buffer> {
        let head = if ty.kind() == "generic_type" {
            ty.child_by_field_name("type")?
        } else {
            ty
        };
        let head_text = self.text(head);
        if self.auto && !matches!(head_text.rsplit("::").next()?, "String" | "Vec") {
            return None;
        }
        let buffer = if head_text.contains("::") {
            self.standard_type(head_text, head)?
        } else {
            match self.visible_type(head, self.name(head)) {
                TypeName::Imported(path) => self.standard_type(&path, head)?,
                TypeName::Implicit => match self.name(head) {
                    "String" => Buffer::String,
                    "Vec" => Buffer::Vec(Elements::Unknown),
                    _ => return None,
                },
                TypeName::Shadowed => return None,
            }
        };
        if matches!(buffer, Buffer::Vec(_))
            && let Some(args) = ty.child_by_field_name("type_arguments")
        {
            let element = only_arg(args)?;
            return Some(Buffer::Vec(
                if (element.kind() == "primitive_type"
                    && (!self.auto
                        || matches!(
                            self.visible_type(element, self.name(element)),
                            TypeName::Implicit
                        )))
                    || (matches!(element.kind(), "type_identifier" | "scoped_type_identifier")
                        && self.buffer_type(element) == Some(Buffer::String))
                {
                    Elements::Plain
                } else if self.text(element) == "_" {
                    Elements::Unknown
                } else {
                    Elements::Other
                },
            ));
        }
        Some(buffer)
    }

    fn standard_type(&mut self, path: &str, at: Node<'_>) -> Option<Buffer> {
        let mut parts = path.trim_start_matches("::").split("::").map(str::trim);
        let origin = parts.next()?;
        if !matches!(origin, "std" | "alloc")
            || (!path.starts_with("::")
                && !matches!(self.visible_type(at, origin), TypeName::Implicit))
        {
            return None;
        }
        match (parts.next(), parts.next(), parts.next()) {
            (Some("string"), Some("String"), None) => Some(Buffer::String),
            (Some("vec"), Some("Vec"), None) => Some(Buffer::Vec(Elements::Unknown)),
            _ => None,
        }
    }

    fn scope(&mut self, node: Node<'_>) -> &mut Scope<'src> {
        self.scopes.entry(node.id()).or_insert_with(|| {
            let imports = parse_scope_uses(self.bytes, node);
            let mut scope = Scope {
                imports,
                ..Scope::default()
            };
            for item in expressions(node) {
                if item.kind() == "inner_attribute_item" {
                    scope.no_prelude |=
                        ["no_std", "no_core", "no_implicit_prelude"]
                            .iter()
                            .any(|attr| {
                                item.named_child(0)
                                    .is_some_and(|n| n.utf8_text(self.bytes) == Ok(*attr))
                            });
                } else if node.kind() == "block"
                    && matches!(item.kind(), "const_item" | "static_item" | "function_item")
                    && let Some(name) = item.child_by_field_name("name")
                    && let Ok(raw) = name.utf8_text(self.bytes)
                {
                    scope.values.insert(raw.trim_start_matches("r#"));
                } else if matches!(
                    item.kind(),
                    "struct_item"
                        | "macro_definition"
                        | "enum_item"
                        | "union_item"
                        | "type_item"
                        | "trait_item"
                        | "mod_item"
                        | "extern_crate_declaration"
                ) && let Some(n) = item
                    .child_by_field_name("alias")
                    .or_else(|| item.child_by_field_name("name"))
                    && let Ok(raw) = n.utf8_text(self.bytes)
                {
                    let name = raw.strip_prefix("r#").unwrap_or(raw);
                    if item.kind() == "macro_definition" && !matches!(name, "format" | "vec") {
                        continue;
                    }
                    if item.kind() != "extern_crate_declaration"
                        || item.child_by_field_name("alias").is_some()
                        || !matches!(name, "std" | "alloc")
                    {
                        scope.types.insert(name);
                    }
                }
            }
            scope
        })
    }

    fn visible_type(&mut self, at: Node<'_>, name: &str) -> TypeName {
        let mut no_prelude = false;
        let mut in_module = false;
        for node in ancestors(at) {
            if node
                .child_by_field_name("type_parameters")
                .is_some_and(|params| {
                    expressions(params).any(|param| {
                        param.kind() == "type_parameter"
                            && param
                                .child_by_field_name("name")
                                .is_some_and(|n| self.name(n) == name)
                    })
                })
            {
                return TypeName::Shadowed;
            }
            if !matches!(node.kind(), "block" | "source_file" | "declaration_list") {
                continue;
            }
            let scope = self.scope(node);
            no_prelude |= scope.no_prelude;
            if !in_module {
                if scope.types.contains(name) {
                    return TypeName::Shadowed;
                }
                if let Some(path) = scope
                    .imports
                    .aliases
                    .get(name)
                    .or_else(|| scope.imports.aliases.get(&format!("r#{name}")))
                {
                    return TypeName::Imported(path.clone());
                }
                if scope
                    .imports
                    .wildcards
                    .iter()
                    .any(|path| !path.starts_with("std::prelude::"))
                {
                    return TypeName::Shadowed;
                }
            }
            in_module |= node.kind() == "declaration_list"
                && node
                    .parent()
                    .is_some_and(|parent| parent.kind() == "mod_item");
        }
        if no_prelude && matches!(name, "String" | "Vec") {
            TypeName::Shadowed
        } else {
            TypeName::Implicit
        }
    }
}

impl<'src> Scan<'src> {
    fn consuming_methods(&mut self, scope: Node<'_>) -> Result<HashSet<&'src str>, ()> {
        let mut traits: Vec<_> = expressions(scope)
            .filter(|item| item.kind() == "trait_item")
            .collect();
        let imports = self.scope(scope).imports.clone();
        for (alias, path) in &imports.aliases {
            if alias != "_" {
                self.import_traits(scope, path, false, &mut traits, 0)?;
            }
        }
        for path in &imports.wildcards {
            self.import_traits(scope, path, true, &mut traits, 0)?;
        }
        // Several anonymous imports can share the map key "_". Keep each one,
        // including group prefixes, even if a later import overwrites the key.
        if imports.aliases.contains_key("_") {
            for item in expressions(scope).filter(|item| item.kind() == "use_declaration") {
                for alias in subtree(item).filter(|n| n.kind() == "use_as_clause") {
                    if alias
                        .child_by_field_name("alias")
                        .is_some_and(|a| self.name(a) == "_")
                    {
                        let mut parts: Vec<_> = std::iter::once(alias)
                            .chain(ancestors(alias))
                            .take_while(|n| *n != item)
                            .filter(|n| matches!(n.kind(), "scoped_use_list" | "use_as_clause"))
                            .filter_map(|n| n.child_by_field_name("path"))
                            .map(|n| self.text(n))
                            .collect();
                        parts.reverse();
                        self.import_traits(scope, &parts.join("::"), false, &mut traits, 0)?;
                    }
                }
            }
        }
        Ok(traits
            .into_iter()
            .filter_map(|item| item.child_by_field_name("body"))
            .flat_map(expressions)
            .filter_map(|method| {
                let method_name = self.name(method.child_by_field_name("name")?);
                let params = method.child_by_field_name("parameters")?;
                let receiver = if method_name == "contains" {
                    expressions(params).next()?
                } else {
                    only_arg(params)?
                };
                let by_value = match receiver.kind() {
                    "self_parameter" => receiver.child(0)?.kind() != "&",
                    "parameter" => {
                        let mut ty = receiver.child_by_field_name("type")?;
                        // Rust's grammar uses tuple_type for (Self) too.
                        while ty.kind() == "tuple_type" {
                            ty = only_arg(ty)?;
                        }
                        receiver.child_by_field_name("pattern")?.kind() == "self"
                            && self.name(ty) == "Self"
                    }
                    _ => false,
                };
                by_value.then_some(method_name)
            })
            .collect())
    }

    // Resolve the first component lexically, then look only inside each
    // selected module. A re-export starts lookup in its own defining scope.
    fn import_traits<'tree>(
        &mut self,
        scope: Node<'tree>,
        path: &str,
        glob: bool,
        traits: &mut Vec<Node<'tree>>,
        depth: usize,
    ) -> Result<(), ()> {
        if depth >= 16 || path.len() > 4096 {
            return Err(());
        }
        let enclosing = |at: Node<'tree>| {
            std::iter::once(at).chain(ancestors(at)).find(|node| {
                node.kind() == "source_file"
                    || (node.kind() == "declaration_list"
                        && node.parent().is_some_and(|n| n.kind() == "mod_item"))
            })
        };
        let mut body = scope;
        let mut remaining = path;
        let mut first = true;
        loop {
            let (part, tail) = remaining.split_once("::").unwrap_or((remaining, ""));
            let part = part.trim();
            let leaf = tail.is_empty() && !glob;
            body = match part {
                "crate" => ancestors(scope).last().unwrap_or(scope),
                "self" => enclosing(body).ok_or(())?,
                "super" => enclosing(body)
                    .and_then(|n| n.parent())
                    .and_then(enclosing)
                    .ok_or(())?,
                _ => {
                    let mut next = None;
                    for parent in std::iter::once(body)
                        .chain(ancestors(body))
                        .take_while(|n| n.kind() != "mod_item" && (first || *n == body))
                        .filter(|n| {
                            matches!(n.kind(), "source_file" | "declaration_list" | "block")
                        })
                    {
                        let bindings = self.scope(parent);
                        if let Some(alias) = bindings.imports.aliases.get(part)
                            && alias != part
                            // In `use anyhow::{anyhow, Result}`, the first
                            // component names the crate. Replacing it with
                            // the imported member would expand indefinitely.
                            && (leaf || alias.split("::").next() != Some(part))
                        {
                            let expanded = if tail.is_empty() {
                                alias.clone()
                            } else {
                                format!("{alias}::{tail}")
                            };
                            return self.import_traits(parent, &expanded, glob, traits, depth + 1);
                        }
                        let name = part.trim_start_matches("r#");
                        if !bindings.types.contains(name) {
                            continue;
                        }
                        let items = expressions(parent).filter(|item| {
                            matches!(item.kind(), "trait_item" | "mod_item")
                                && item
                                    .child_by_field_name("name")
                                    .is_some_and(|n| self.name(n) == name)
                        });
                        if leaf {
                            traits.extend(items.filter(|n| n.kind() == "trait_item"));
                            return Ok(());
                        }
                        next = items
                            .filter(|n| n.kind() == "mod_item")
                            .find_map(|item| item.child_by_field_name("body"));
                        break;
                    }
                    let Some(next) = next else { return Ok(()) };
                    next
                }
            };
            if tail.is_empty() {
                if glob {
                    traits.extend(expressions(body).filter(|n| n.kind() == "trait_item"));
                }
                return Ok(());
            }
            first = false;
            remaining = tail;
        }
    }
}

/// The nearest simple, statically named local or parameter. A pattern
/// binding hides the outer declaration even if its type cannot be recovered.
pub(crate) fn local_binding<'tree>(bytes: &[u8], at: Node<'tree>) -> Option<Node<'tree>> {
    let decl = Scan::value_declaration(bytes, at)?;
    (matches!(decl.kind(), "let_declaration" | "parameter")
        && decl.child_by_field_name("pattern")?.kind() == "identifier")
        .then_some(decl)
}

fn read_only(method: &str) -> bool {
    matches!(method, "len" | "is_empty")
}

fn nonzero_literal_type(node: Node<'_>) -> bool {
    matches!(
        unparenthesize(node).kind(),
        "integer_literal" | "float_literal" | "char_literal" | "boolean_literal"
    )
}

fn scratch_write(buffer: Buffer, method: &str) -> bool {
    matches!(
        (buffer, method),
        (Buffer::String, "push" | "push_str") | (Buffer::Vec(_), "push" | "extend_from_slice")
    )
}

fn call_parts(node: Node<'_>) -> Option<(Node<'_>, Node<'_>)> {
    if node.kind() != "call_expression" {
        return None;
    }
    Some((
        node.child_by_field_name("function")?,
        node.child_by_field_name("arguments")?,
    ))
}

fn method_call(node: Node<'_>) -> Option<(Node<'_>, Node<'_>, Node<'_>)> {
    let (callee, args) = call_parts(node)?;
    if callee.kind() != "field_expression" {
        return None;
    }
    Some((
        callee.child_by_field_name("value")?,
        callee.child_by_field_name("field")?,
        args,
    ))
}

fn receiver_use(receiver: Node<'_>) -> Option<(Node<'_>, Node<'_>, Node<'_>)> {
    let receiver = parenthesized(receiver);
    let call = receiver.parent()?.parent()?;
    let (value, method, args) = method_call(call)?;
    (value == receiver).then_some((method, args, call))
}

fn statement_expr(node: Node<'_>) -> Node<'_> {
    if node.kind() == "expression_statement" {
        expressions(node).next().unwrap_or(node)
    } else {
        node
    }
}

fn only_arg(node: Node<'_>) -> Option<Node<'_>> {
    let mut args = expressions(node);
    let arg = args.next()?;
    args.next().is_none().then_some(arg)
}

fn parenthesized(mut node: Node<'_>) -> Node<'_> {
    while let Some(parent) = node
        .parent()
        .filter(|parent| parent.kind() == "parenthesized_expression")
    {
        node = parent;
    }
    node
}

fn shared_borrow(node: Node<'_>) -> Node<'_> {
    let node = parenthesized(node);
    node.parent()
        .filter(|parent| {
            let mut cursor = parent.walk();
            parent.kind() == "reference_expression"
                && parent.child_by_field_name("value") == Some(node)
                && !parent
                    .children(&mut cursor)
                    .any(|child| matches!(child.kind(), "mutable_specifier" | "raw"))
        })
        .unwrap_or(node)
}

fn unparenthesize(mut node: Node<'_>) -> Node<'_> {
    while node.kind() == "parenthesized_expression" {
        let Some(inner) = only_arg(node) else { break };
        node = inner;
    }
    node
}

fn expressions(node: Node<'_>) -> impl Iterator<Item = Node<'_>> {
    std::iter::successors(node.named_child(0), Node::next_named_sibling)
        .filter(|n| !matches!(n.kind(), "line_comment" | "block_comment"))
}

fn ancestors(node: Node<'_>) -> impl Iterator<Item = Node<'_>> {
    std::iter::successors(node.parent(), Node::parent)
}

fn subtree(root: Node<'_>) -> impl Iterator<Item = Node<'_>> {
    std::iter::successors(Some(root), move |node| {
        if let Some(first) = node.named_child(0) {
            return Some(first);
        }
        let mut node = *node;
        while node != root {
            if let Some(sibling) = node.next_named_sibling() {
                return Some(sibling);
            }
            node = node.parent()?;
        }
        None
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scan_source(source: &str) -> Vec<Diag> {
        review(source, false)
    }

    fn review(source: &str, auto: bool) -> Vec<Diag> {
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_rust::LANGUAGE.into())
            .unwrap();
        let tree = parser.parse(source, None).unwrap();
        assert!(
            !tree.root_node().has_error(),
            "{}",
            tree.root_node().to_sexp()
        );
        let scanner = if auto { scan_auto } else { scan };
        scanner(
            tree.root_node(),
            source.as_bytes(),
            Path::new("sample.rs"),
            "rust",
        )
    }

    #[test]
    fn automatic_clone_lengths_match_full_findings_exactly() {
        let source = r#"
fn lengths(text: String, bytes: Vec<u8>, names: ::std::vec::Vec<String>) {
    let _ = (text.clone()).len();
    let _ = bytes.clone /* copy */ ().len();
    let _ = names.clone().len();
    let payload = String::from("hello");
    let _ = payload.clone().len();
    let _ = text.clone().is_empty();
    let _ = bytes.clone().as_slice().len();
    for _ in 0..4 {
        let mut scratch = Vec::<u8>::with_capacity(128);
        scratch.push(1);
        consume(scratch.as_slice());
    }
}
"#;
        let automatic = review(source, true);
        assert_eq!(
            automatic
                .iter()
                .map(|d| (d.line, d.id.as_str()))
                .collect::<Vec<_>>(),
            [(3, CLONE), (4, CLONE), (5, CLONE), (7, CLONE)]
        );
        let full = scan_source(source);
        assert!(full.iter().any(|d| d.id == ALLOCATION));
        assert!(full.iter().any(|d| d.id == CLONE && d.line == 8));
        for finding in automatic {
            let expected = serde_json::to_value(&finding).unwrap();
            assert_eq!(
                full.iter()
                    .filter(|other| serde_json::to_value(other).unwrap() == expected)
                    .count(),
                1
            );
        }
    }

    #[test]
    fn automatic_clone_lengths_require_unambiguous_owned_buffers() {
        let source = r#"
use std::string::String as Text;
struct Custom;
type Alias = String;
fn keep<T>(text: Text, other: T, alias: Alias, names: Vec<Text>, custom: Custom,
           arc: std::sync::Arc<String>, items: Vec<T>, cheap: Vec<()>, borrowed: &String,
           owned: String) {
    let _ = text.clone().len();
    let _ = other.clone().len();
    let _ = alias.clone().len();
    let _ = names.clone().len();
    let _ = custom.clone().len();
    let _ = arc.clone().len();
    let _ = items.clone().len();
    let _ = cheap.clone().len();
    let _ = borrowed.clone().len();
    let _ = owned.clone().capacity();
    let _ = (&owned.clone()).len();
    let _ = owned.clone();
    let moved = owned;
    let _ = moved.clone().len();
}
mod shadow {
    struct String;
    fn size<Vec>(text: String, list: Vec) {
        let _ = text.clone().len();
        let _ = list.clone().len();
    }
}
mod unknown {
    use custom::*;
    fn size(text: String) { let _ = text.clone().len(); }
}
"#;
        assert!(review(source, true).is_empty());
        assert!(!scan_source(source).is_empty());
        let custom_method = r#"
trait Consume { fn clone(self) -> Vec<u8>; }
impl Consume for String { fn clone(self) -> Vec<u8> { self.into_bytes() } }
fn size(text: String) -> usize { text.clone().len() }
"#;
        assert!(review(custom_method, true).is_empty());
        assert!(scan_source(custom_method).is_empty());
    }

    #[test]
    fn consuming_trait_methods_follow_imports_and_module_boundaries() {
        let source = r#"
mod custom {
    pub trait T { fn clone(self: Self) -> Vec<u8>; }
    impl T for String { fn clone(self: Self) -> Vec<u8> { vec![1, 2] } }
    pub trait Other { fn count(self) -> usize; }
}
mod unrelated { pub trait T { fn count(self) -> usize; } }
mod wrapped {
    trait ByValue { fn clone(self: ((Self))) -> Vec<u8>; }
    impl ByValue for String { fn clone(self: ((Self))) -> Vec<u8> { vec![1] } }
    fn size(s: String) -> usize { s.clone().len() }
}
mod sibling {
    use super::custom::T;
    fn size(s: String) -> usize { s.clone().len() }
}
mod alias {
    use crate::custom as c;
    use c::T as Imported;
    fn size(s: String) -> usize { s.clone().len() }
}
mod anonymous {
    use crate::custom::{T as _, Other as _};
    fn size(s: ::std::string::String) -> usize { s.clone().len() }
}
fn local(s: String) -> usize { use custom::T as _; s.clone().len() }
fn control(s: String) -> usize { use unrelated::T; s.clone().len() }
mod parent {
    pub trait Consume { fn len(self) -> usize; }
    impl Consume for String { fn len(self) -> usize { 17 } }
    fn size(s: String) -> usize { s.clone().len() }
    mod child { fn control(s: String) -> usize { s.clone().len() } }
}
"#;
        for auto in [true, false] {
            let found = review(source, auto);
            assert_eq!(found.len(), 2, "{found:?}");
            assert!(found.iter().all(|d| {
                source
                    .lines()
                    .nth(d.line - 1)
                    .unwrap()
                    .contains("fn control")
            }));
        }
    }

    #[test]
    fn trait_reexports_and_inherited_module_aliases_keep_their_defining_scope() {
        let custom = r#"
mod custom {
    pub trait T { fn clone(self) -> Vec<u8>; }
    impl T for String { fn clone(self) -> Vec<u8> { vec![1] } }
    pub trait Other { fn count(self) -> usize; }
}
"#;
        for (imports, call) in [
            (
                "pub use custom::T;",
                "mod other { use super::T; fn n(s: String) -> usize { s.clone().len() } }",
            ),
            (
                "use custom as c;",
                "fn n(s: String) -> usize { use c::T; s.clone().len() }",
            ),
            (
                "pub use custom::T as Exported;",
                "mod other { use crate::Exported as _; fn n(s: String) -> usize { s.clone().len() } }",
            ),
        ] {
            let source = format!("{custom}\n{imports}\n{call}");
            let ordinary = source
                .replace("custom::T", "custom::Other")
                .replace("c::T", "c::Other")
                .replace("super::T", "super::Other");
            for auto in [true, false] {
                assert!(review(&source, auto).is_empty(), "{source}");
                assert_eq!(review(&ordinary, auto).len(), 1, "{ordinary}");
            }
        }
    }

    #[test]
    fn block_items_hide_parameters_and_only_definite_exits_hide_later_uses() {
        for auto in [true, false] {
            for (prefix, reachable) in [
                ("const s: &str = \"abc\";", false),
                ("static s: &str = \"abc\";", false),
                ("use c::FOO as s;", false),
                ("{ use c::FOO as s; }", true),
                ("if true { return 0; }", false),
                ("if false {} else { return 0; }", false),
                ("if flag { return 0; } else { return 1; }", false),
                ("if flag { return 0; }", true),
                ("if false { return 0; }", true),
                ("let f = || { return 0; };", true),
            ] {
                let source = format!(
                    r#"
mod c {{ pub const FOO: &str = "abc"; }}
fn size(s: String, flag: bool) -> usize {{ {prefix} s.clone().len() }}
"#
                );
                assert_eq!(
                    review(&source, auto).len(),
                    usize::from(reachable),
                    "{source}"
                );
            }
        }
    }

    #[test]
    fn automatic_clone_lengths_exclude_dead_code_and_deferred_bodies() {
        let source = r#"
fn length(text: String) {
    let _ = || text.clone().len();
    let _ = async { text.clone().len() };
    if false { let _ = text.clone().len(); }
    if true {} else { let _ = text.clone().len(); }
    while false { let _ = text.clone().len(); }
    let _ = false && text.clone().len() == 0;
    for _ in 0..0 { let _ = text.clone().len(); }
    for _ in 2..=1 { let _ = text.clone().len(); }
    let text = replacement();
    let _ = text.clone().len();
}
fn finished(text: String) {
    return;
    let _ = text.clone().len();
}
"#;
        assert!(review(source, true).is_empty());
        assert!(!scan_source(source).is_empty());
    }

    #[test]
    fn detects_std_buffer_clones_read_for_length_or_emptiness() {
        let findings = scan_source(
            r#"
use std::{string::String as Text, vec::Vec};
fn lengths(text: Text, bytes: Vec<u8>, names: ::std::vec::Vec<String>) {
    let _ = (text.clone()).as_str().len();
    let _ = bytes.clone().as_slice().is_empty();
    let _ = names.clone().len();
    let another = "text".to_owned();
    let _ = another.clone().as_bytes().len();
    let last = another;
    let _ = last.clone().is_empty();
}
"#,
        );
        assert_eq!(
            findings
                .iter()
                .map(|d| (d.line, d.id.as_str()))
                .collect::<Vec<_>>(),
            vec![(4, CLONE), (5, CLONE), (6, CLONE), (8, CLONE), (10, CLONE)]
        );
        assert_eq!(findings[0].col, 19);
    }

    #[test]
    fn leaves_ownership_capacity_and_cheap_or_unknown_clones_alone() {
        let findings = scan_source(
            r#"
use std::sync::Arc;
fn keep<T: Clone>(name: String, arc: Arc<String>, other: Vec<T>, cheap: Vec<()>) {
    let _ = arc.clone().len();
    let _ = other.clone().len();
    let _ = cheap.clone().len();
    let _ = name.clone().capacity();
    let _ = name.clone().as_ptr();
    let _owned = name.clone();
    let _ = (&mut name.clone()).len();
}
"#,
        );
        assert!(findings.is_empty());
    }

    #[test]
    fn distinguishes_buffer_clones_from_cloning_shared_references() {
        let findings = scan_source(
            r#"
fn sizes(text: &String, bytes: &mut Vec<u8>, reference: &&String) {
    let _ = (&text.clone()).len();
    let _ = bytes.clone().is_empty();
    let _ = reference.clone().len();
}
"#,
        );
        assert_eq!(
            findings
                .iter()
                .map(|d| (d.line, d.id.as_str()))
                .collect::<Vec<_>>(),
            vec![(3, CLONE), (4, CLONE)]
        );
    }

    #[test]
    fn respects_value_and_type_shadowing() {
        let findings = scan_source(
            r#"
mod local {
    use crate::user_types::Vec;
    fn check<String>(param: String, list: Vec<u8>, seed: ::std::string::String) {
        let _ = param.clone().len();
        let _ = list.clone().len();
        let _ = seed.clone().len();
        let _ = |seed| seed.clone().len();
        if let Some(seed) = next() { let _ = seed.clone().len(); }
        match next() { Some(seed) => { let _ = seed.clone().len(); }, _ => {} }
        for seed in next_items() { let _ = seed.clone().len(); }
        let Holder { seed } = next();
        let _ = seed.clone().len();
    }
}
mod other {
    struct String;
    fn check(value: String) { let _ = value.clone().len(); }
}
fn check(value: String) { let _ = value.clone().len(); }
"#,
        );
        assert_eq!(
            findings
                .iter()
                .map(|d| (d.line, d.id.as_str()))
                .collect::<Vec<_>>(),
            vec![(7, CLONE), (20, CLONE)]
        );
    }

    #[test]
    fn detects_scratch_buffers_with_known_positive_capacity() {
        let findings = scan_source(
            r#"
fn build(items: &[u8]) {
    for _ in 0..4 {
        let mut bytes: Vec<u8> = Vec::with_capacity(32);
        bytes.extend_from_slice(items);
        consume(bytes.as_slice());
        let mut text = String::with_capacity(0x10usize);
        text.push('x');
        consume(text.as_str());
        let mut extra = Vec::<u8>::with_capacity(4);
        extra.push(1);
        let mut empty = Vec::new();
        empty.push(1u32);
    }
}
"#,
        );
        assert_eq!(
            findings
                .iter()
                .map(|d| (d.line, d.id.as_str()))
                .collect::<Vec<_>>(),
            vec![
                (4, ALLOCATION),
                (7, ALLOCATION),
                (10, ALLOCATION),
                (12, ALLOCATION)
            ]
        );
    }

    #[test]
    fn checks_signed_range_endpoints_before_reporting_loop_allocations() {
        let findings = scan_source(
            r#"
fn scan_signed_steps() {
    for _ in -1..0 {
        let mut one = String::with_capacity(4);
        one.push('a');
    }
    for _ in -3..=-3 {
        let mut one = String::with_capacity(4);
        one.push('a');
    }
    for _ in -2..0 {
        let mut multiple = String::with_capacity(4);
        multiple.push('a');
    }
    for _ in (-2i32)..=-1 {
        let mut multiple = String::with_capacity(4);
        multiple.push('a');
    }
}
"#,
        );
        assert_eq!(
            findings
                .iter()
                .map(|d| (d.line, d.id.as_str()))
                .collect::<Vec<_>>(),
            [(12, ALLOCATION), (16, ALLOCATION)]
        );
    }

    #[test]
    fn ignores_single_iteration_zero_capacity_and_escaping_buffers() {
        let findings = scan_source(
            r#"
fn write(items: &[u8], mut outer: Vec<Vec<u8>>) {
    for _ in 0u32..1u32 {
        let mut one = Vec::<u8>::with_capacity(4);
        one.push(1);
    }
    for _ in 0..=0 {
        let mut one = String::with_capacity(4);
        one.push('a');
    }
    while false {
        let mut one = String::with_capacity(4);
        one.push('a');
    }
    for _ in items {
        let mut bytes = Vec::<u8>::with_capacity(32);
        bytes.push(1);
        outer.push(bytes);
        let mut zero = Vec::<u8>::with_capacity(0);
        zero.push(1);
        let mut zst = Vec::<()>::with_capacity(4);
        zst.push(());
        let mut alias = String::with_capacity(4);
        alias.push('a');
        let _ = alias.as_str().as_ptr();
        let mut maybe = Vec::new();
        if should_push() { maybe.push(1u8); }
        let mut release = Vec::new();
        release.push(1u8);
        outer.push(release);
    }
    loop {
        let mut only_once = String::with_capacity(4);
        only_once.push('a');
        break;
    }
}
"#,
        );
        assert!(findings.is_empty());
    }

    #[test]
    fn reports_each_vector_once_when_an_endless_loop_retains_items() {
        let findings = scan_source(
            r#"
fn collect() {
    let mut pending: Vec<u8> = Vec::new();
    let mut history = Vec::new();
    while true {
        pending.push(read());
        history.push(1u32);
        pending.push(read());
        let _ = history.len();
    }
}
fn collect_indefinitely() {
    let mut values = Vec::<String>::new();
    loop { values.push(read_line()); }
}
"#,
        );
        assert_eq!(
            findings
                .iter()
                .map(|d| (d.line, d.id.as_str()))
                .collect::<Vec<_>>(),
            vec![(6, GROWTH), (7, GROWTH), (14, GROWTH)]
        );
    }

    #[test]
    fn leaves_bounded_and_opaque_loop_retention_alone() {
        let findings = scan_source(
            r#"
fn capped() {
    let mut buffer = Vec::<u8>::new();
    loop { buffer.push(read()); if buffer.len() == 64 { buffer.clear(); } }
}
fn may_exit() {
    let mut buffer = Vec::<u8>::new();
    loop { buffer.push(read()); if buffer.len() == 64 { break; } }
}
fn may_fail() -> Result<(), Error> {
    let mut buffer = Vec::<u8>::new();
    loop { buffer.push(read()?); }
}
fn conditional_push() {
    let mut buffer = Vec::<u8>::new();
    loop { if poll() { buffer.push(read()); } }
}
fn opaque() {
    let mut buffer = Vec::<u8>::new();
    loop { buffer.push(read()); maybe_stop!(); }
}
fn aliased() {
    let mut buffer = Vec::<u8>::new();
    loop { buffer.push(read()); cap(&mut buffer); }
}
fn bounded() {
    let mut buffer = Vec::<u8>::new();
    for _ in 0..64 { buffer.push(read()); }
}
fn per_iteration() {
    loop { let mut buffer = Vec::<u8>::new(); buffer.push(read()); }
}
fn zero_sized() {
    let mut buffer = Vec::<()>::new();
    loop { buffer.push(()); }
}
"#,
        );
        assert_eq!(
            findings
                .iter()
                .map(|d| (d.line, d.id.as_str()))
                .collect::<Vec<_>>(),
            vec![(31, ALLOCATION)]
        );
    }
}
