//! Integer values a C or C++ file fixes for file-scope names.
//!
//! A condition that reads such a name, or calls such a function, has the
//! same outcome on every execution, so the branch it never takes is dead.
//!
//! An object qualifies when the file declares the name exactly once outside
//! every function, directly at file scope, as a plain integer object with a
//! small nonnegative literal initializer that is neither `volatile` nor
//! `_Atomic`.  A `const` object keeps that value.  A `static` one keeps it
//! when no occurrence of the name anywhere in the file can write it: in C an
//! assignment, an increment or decrement, taking its address, or passing it
//! to a call, which may be a macro that assigns it; in C++ anything but a
//! test or a comparison with a literal, since a reference can bind it in a
//! call, a return or an operator.  No macro may name it and the
//! file may have no inline assembly.  Another file that includes this one as
//! source could still write a `static` object; that is not followed.
//!
//! A function qualifies when its only file-scope definition is `static`,
//! returns a built-in integer type and its body is a single `return` of such
//! a literal.  C may also declare it ahead; C++ may not, since another
//! declaration could be an overload.
//!
//! The reading function must be a free function whose enclosing scopes are
//! only namespaces, and it must not declare any entity of the same name
//! anywhere inside it, so ordinary lookup ends at the file-scope
//! declaration.  A qualified name or a syntax error anywhere in the file
//! withdraws the fact.

use super::{parse_c_int, strip_parens};
use crate::symbol::Lang;
use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use tree_sitter::Node;

/// Largest initializer the facts accept, so the value is the same in
/// every integer type.
const MAX_VALUE: i64 = 127;

#[derive(Default)]
pub(super) struct FileConstants<'c> {
    objects: HashMap<&'c str, i64>,
    functions: HashMap<&'c str, i64>,
    /// Per reading function, the names it declares, or `None` when lookup
    /// from it may not reach file scope.
    declared: RefCell<HashMap<usize, Option<HashSet<String>>>>,
}

impl<'c> FileConstants<'c> {
    pub(super) fn collect<'t>(
        root: Node<'t>,
        code: &'c [u8],
        lang: Lang,
        macro_mentions: &dyn Fn(&str) -> bool,
    ) -> Self {
        let text = |n: Node| -> &'c str { n.utf8_text(code).unwrap_or("") };
        // A syntax error can hide a write.
        if root.has_error() {
            return FileConstants::default();
        }
        let mut outer: HashMap<&'c str, Vec<Node<'t>>> = HashMap::new();
        let mut written: HashSet<&'c str> = HashSet::new();
        let mut asm = false;
        // (node, inside a function body or parameter list)
        let mut stack = vec![(root, false)];
        while let Some((n, inner)) = stack.pop() {
            let kind = n.kind();
            if kind.contains("asm") {
                asm = true;
            }
            if kind == "identifier" {
                if n.parent()
                    .is_some_and(|p| p.kind() == "qualified_identifier")
                {
                    // A qualified name can declare, hide or write any entity
                    // of that name.
                    outer.entry(text(n)).or_default().extend([n, n]);
                } else if declares(n) {
                    if !inner {
                        outer.entry(text(n)).or_default().push(n);
                    }
                } else if may_write(n, lang, code) {
                    written.insert(text(n));
                }
                continue;
            }
            let inner = inner
                || matches!(
                    kind,
                    "compound_statement" | "parameter_list" | "template_parameter_list"
                );
            let mut cursor = n.walk();
            stack.extend(n.named_children(&mut cursor).map(|c| (c, inner)));
        }

        let mut out = FileConstants::default();
        for (name, decls) in outer {
            if macro_mentions(name) {
                continue;
            }
            let definitions: Vec<Node> = decls
                .iter()
                .copied()
                .filter(|d| !(lang == Lang::C && is_prototype(*d)))
                .collect();
            let [id] = definitions[..] else {
                continue;
            };
            if let Some(value) = object_value(id, lang, code) {
                let constant = value.1;
                if constant || (!asm && !written.contains(name)) {
                    out.objects.insert(name, value.0);
                }
            } else if let Some(value) = returned_value(id, lang, code) {
                out.functions.insert(name, value);
            }
        }
        out
    }

    /// The value of the file-scope object or zero-argument function call
    /// `e` read in the function whose body is `body`.
    pub(super) fn value(&self, e: Node, body: Node, code: &[u8]) -> Option<i64> {
        let text = |n: Node| n.utf8_text(code).unwrap_or("");
        let e = strip_parens(e);
        let (name, value) = match e.kind() {
            "identifier" => {
                let value = *self.objects.get(text(e))?;
                (text(e), value)
            }
            "call_expression" => {
                let callee = e.child_by_field_name("function")?;
                let args = e.child_by_field_name("arguments")?;
                if callee.kind() != "identifier"
                    || args
                        .named_children(&mut args.walk())
                        .any(|a| a.kind() != "comment")
                {
                    return None;
                }
                let value = *self.functions.get(text(callee))?;
                (text(callee), value)
            }
            _ => return None,
        };
        let function = body.parent()?;
        let mut declared = self.declared.borrow_mut();
        let names = declared
            .entry(function.id())
            .or_insert_with(|| declared_names(function, code));
        names
            .as_ref()
            .is_some_and(|names| !names.contains(name))
            .then_some(value)
    }
}

/// The names the free function `function` declares anywhere inside it, or
/// `None` when ordinary lookup from it may stop before file scope: a
/// method, a template or a function nested in another scope.
fn declared_names(function: Node, code: &[u8]) -> Option<HashSet<String>> {
    if function.kind() != "function_definition" {
        return None;
    }
    let own_name = function
        .child_by_field_name("declarator")
        .filter(|d| d.kind() == "function_declarator")
        .and_then(|d| d.child_by_field_name("declarator"))
        .filter(|id| id.kind() == "identifier")?;
    let mut scope = function.parent();
    while let Some(s) = scope {
        if !matches!(
            s.kind(),
            "translation_unit"
                | "namespace_definition"
                | "declaration_list"
                | "linkage_specification"
                | "preproc_if"
                | "preproc_ifdef"
                | "preproc_elif"
                | "preproc_else"
        ) {
            return None;
        }
        scope = s.parent();
    }
    let mut names = HashSet::new();
    let mut stack = vec![function];
    while let Some(n) = stack.pop() {
        if n.kind() == "identifier" {
            if n != own_name && declares(n) {
                names.insert(n.utf8_text(code).ok()?.to_owned());
            }
            continue;
        }
        let mut cursor = n.walk();
        stack.extend(n.named_children(&mut cursor));
    }
    Some(names)
}

/// Whether the identifier `n` names the entity a declaration introduces.
fn declares(n: Node) -> bool {
    let Some(parent) = n.parent() else {
        return false;
    };
    parent.child_by_field_name("declarator") == Some(n)
        || parent.child_by_field_name("name") == Some(n)
        || matches!(
            parent.kind(),
            "parenthesized_declarator"
                | "reference_declarator"
                | "structured_binding_declarator"
                | "lambda_capture_specifier"
                | "using_declaration"
                | "attributed_declarator"
        )
}

/// Whether an occurrence `n` of a name that is not a declaration can
/// write the object it names.
fn may_write(n: Node, lang: Lang, code: &[u8]) -> bool {
    let mut child = n;
    let mut parent = n.parent();
    while let Some(p) = parent.filter(|p| p.kind() == "parenthesized_expression") {
        child = p;
        parent = p.parent();
    }
    let Some(parent) = parent else {
        return true;
    };
    let operator = || {
        parent
            .child_by_field_name("operator")
            .and_then(|o| o.utf8_text(code).ok())
            .unwrap_or("")
    };
    if lang == Lang::C {
        // A call may be a function-like macro from a header that assigns
        // its argument.
        return match parent.kind() {
            "assignment_expression" => parent.child_by_field_name("left") == Some(child),
            "update_expression" | "argument_list" | "ERROR" => true,
            "pointer_expression" => operator() == "&",
            _ => false,
        };
    }
    // A C++ name is a plain read only where no reference can bind it.
    let literal = |side: Option<Node>| {
        side.map(strip_parens)
            .is_some_and(|s| matches!(s.kind(), "number_literal" | "true" | "false"))
    };
    let reads = match parent.kind() {
        "condition_clause" => parent.child_by_field_name("value") == Some(child),
        "if_statement" | "while_statement" | "do_statement" | "switch_statement" => {
            parent.child_by_field_name("condition") == Some(child)
        }
        "unary_expression" => operator() == "!",
        "binary_expression" => {
            matches!(operator(), "==" | "!=" | "<" | "<=" | ">" | ">=")
                && if parent.child_by_field_name("left") == Some(child) {
                    literal(parent.child_by_field_name("right"))
                } else {
                    literal(parent.child_by_field_name("left"))
                }
        }
        _ => false,
    };
    !reads
}

/// A C prototype of a function the file defines elsewhere.
fn is_prototype(id: Node) -> bool {
    id.parent()
        .filter(|d| d.kind() == "function_declarator")
        .and_then(|d| d.parent())
        .is_some_and(|decl| decl.kind() == "declaration")
}

/// The literal a top-level integer object `id` is initialized with, and
/// whether the object is `const`.
fn object_value(id: Node, lang: Lang, code: &[u8]) -> Option<(i64, bool)> {
    let init = id.parent().filter(|p| p.kind() == "init_declarator")?;
    let decl = init.parent().filter(|d| d.kind() == "declaration")?;
    if decl.parent()?.kind() != "translation_unit" {
        return None;
    }
    let text = |n: Node| n.utf8_text(code).unwrap_or("");
    let mut constant = false;
    let mut is_static = false;
    for child in decl.named_children(&mut decl.walk()) {
        match child.kind() {
            "storage_class_specifier" => match text(child) {
                "static" => is_static = true,
                "extern" => {}
                _ => return None,
            },
            "type_qualifier" => match text(child) {
                "const" | "constexpr" => constant = true,
                _ => return None,
            },
            "init_declarator" | "identifier" | "comment" => {}
            _ if Some(child) == decl.child_by_field_name("type") => {}
            _ => return None,
        }
    }
    if !(constant || is_static) {
        return None;
    }
    let bool_type = integer_type(decl.child_by_field_name("type")?, code)?;
    let value = literal_value(init.child_by_field_name("value")?, lang, code, bool_type)?;
    Some((value, constant))
}

/// The literal a top-level `static` function `id` always returns.
fn returned_value(id: Node, lang: Lang, code: &[u8]) -> Option<i64> {
    let declarator = id.parent().filter(|p| p.kind() == "function_declarator")?;
    let function = declarator
        .parent()
        .filter(|f| f.kind() == "function_definition")?;
    if function.parent()?.kind() != "translation_unit"
        || function.child_by_field_name("declarator") != Some(declarator)
    {
        return None;
    }
    let text = |n: Node| n.utf8_text(code).unwrap_or("");
    let mut is_static = false;
    for child in function.named_children(&mut function.walk()) {
        match child.kind() {
            "storage_class_specifier" => match text(child) {
                "static" => is_static = true,
                "inline" => {}
                _ => return None,
            },
            "function_declarator" | "compound_statement" | "comment" => {}
            _ if Some(child) == function.child_by_field_name("type") => {}
            _ => return None,
        }
    }
    if !is_static {
        return None;
    }
    let bool_type = integer_type(function.child_by_field_name("type")?, code)?;
    let body = function.child_by_field_name("body")?;
    let mut cursor = body.walk();
    let mut statements = body
        .named_children(&mut cursor)
        .filter(|s| s.kind() != "comment");
    let ret = statements.next()?;
    if statements.next().is_some() || ret.kind() != "return_statement" {
        return None;
    }
    let mut cursor = ret.walk();
    let mut values = ret
        .named_children(&mut cursor)
        .filter(|s| s.kind() != "comment");
    let value = values.next()?;
    if values.next().is_some() {
        return None;
    }
    literal_value(value, lang, code, bool_type)
}

/// For a built-in integer type, whether it is the boolean type.
fn integer_type(ty: Node, code: &[u8]) -> Option<bool> {
    let spelling = ty.utf8_text(code).ok()?;
    match ty.kind() {
        "primitive_type" => match spelling {
            "bool" | "_Bool" => Some(true),
            "float" | "double" | "void" | "nullptr_t" | "max_align_t" => None,
            _ => Some(false),
        },
        "sized_type_specifier" => {
            (!spelling.contains("double") && !spelling.contains("float")).then_some(false)
        }
        _ => None,
    }
}

fn literal_value(value: Node, lang: Lang, code: &[u8], bool_type: bool) -> Option<i64> {
    let value = strip_parens(value);
    let n = match value.kind() {
        "number_literal" => parse_c_int(value.utf8_text(code).ok()?)?,
        "true" if lang == Lang::Cpp => 1,
        "false" if lang == Lang::Cpp => 0,
        _ => return None,
    };
    let max = if bool_type { 1 } else { MAX_VALUE };
    (0..=max).contains(&n).then_some(n)
}
