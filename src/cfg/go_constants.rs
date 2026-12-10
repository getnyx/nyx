//! Go branch conditions whose value is fixed before the program runs.
//!
//! The condition arithmetic ([`CondArith`]) of a Go `if` or `for` can read
//! the predeclared `true` and `false`, `len` of a string literal (a Go
//! constant), and a local declared once with such a value and never written
//! afterwards. A predeclared name keeps its meaning only while nothing binds
//! it: a local anywhere in the enclosing function, a declaration at the top
//! level of any file of the package, or an import of this file. Package
//! facts come from [`crate::cfg::MongoPackages`]; without them nothing folds.
use crate::cfg::expressions::conditions::{binary_op_token, parse_int_literal};
use crate::cfg::{CondArith, node_str};
use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet};
use tree_sitter::Node;

const TRUE: u8 = 1;
const FALSE: u8 = 2;
const LEN: u8 = 4;
pub(crate) const ALL: u8 = TRUE | FALSE | LEN;

fn bit(name: &str) -> u8 {
    match name {
        "true" => TRUE,
        "false" => FALSE,
        "len" => LEN,
        _ => 0,
    }
}

/// Bits of the predeclared names that the Go source `src` spells at its top
/// level: outside every brace, comment and literal. A package-level
/// declaration or an import can only sit there, so a name missing from the
/// result is bound by nothing at the top of the file. Initializers at the top
/// level (`var debug = false`) count too, which only gives up a fold.
pub(crate) fn top_level_names(src: &[u8]) -> u8 {
    let word = |b: u8| b.is_ascii_alphanumeric() || b == b'_' || b >= 0x80;
    let skip_quoted = |mut i: usize, quote: u8| {
        while i < src.len() && src[i] != quote && src[i] != b'\n' {
            i += if src[i] == b'\\' { 2 } else { 1 };
        }
        i + 1
    };
    let mut bits = 0;
    let mut depth = 0usize;
    let mut i = 0;
    while i < src.len() {
        let b = src[i];
        if b == b'/' && src.get(i + 1) == Some(&b'/') {
            i = src[i..]
                .iter()
                .position(|&c| c == b'\n')
                .map_or(src.len(), |p| i + p);
        } else if b == b'/' && src.get(i + 1) == Some(&b'*') {
            i = src[i + 2..]
                .windows(2)
                .position(|w| w == b"*/")
                .map_or(src.len(), |p| i + 2 + p + 2);
        } else if b == b'"' || b == b'\'' {
            i = skip_quoted(i + 1, b);
        } else if b == b'`' {
            i = src[i + 1..]
                .iter()
                .position(|&c| c == b'`')
                .map_or(src.len(), |p| i + 1 + p + 1);
        } else if word(b) {
            let start = i;
            while i < src.len() && word(src[i]) {
                i += 1;
            }
            if depth == 0 {
                bits |= std::str::from_utf8(&src[start..i]).map_or(0, bit);
            }
        } else {
            match b {
                b'{' => depth += 1,
                b'}' => depth = depth.saturating_sub(1),
                _ => {}
            }
            i += 1;
        }
    }
    bits
}

/// What one Go function declares, read once for every condition in it.
struct Function {
    start: usize,
    end: usize,
    /// Predeclared names some declaration in the function binds.
    shadowed: u8,
    /// Names declared once, with a value, and never assigned, incremented,
    /// ranged into, received into or addressed afterwards.
    constants: BTreeSet<String>,
}

thread_local! {
    static PACKAGE: Cell<u8> = const { Cell::new(0) };
    static FUNCTION: RefCell<Option<Function>> = const { RefCell::new(None) };
}

/// Publish the predeclared names neither the package `package_bits` nor this
/// file binds at the top level while the file's CFG is built.
pub(crate) fn with_file_scope<R>(code: &[u8], package_bits: u8, f: impl FnOnce() -> R) -> R {
    struct Restore(u8, Option<Function>);
    impl Drop for Restore {
        fn drop(&mut self) {
            PACKAGE.set(self.0);
            FUNCTION.set(self.1.take());
        }
    }
    let bits = package_bits & ALL & !top_level_names(code);
    let _restore = Restore(PACKAGE.replace(bits), FUNCTION.take());
    f()
}

/// The names `list` (an identifier or an expression list) declares, of any
/// node kind: `true := 0` parses its target as the `true` literal.
fn list_names<'c>(list: Option<Node<'_>>, code: &'c [u8]) -> Vec<&'c str> {
    let Some(list) = list else {
        return Vec::new();
    };
    if list.kind() != "expression_list" {
        return node_str(list, code).into_iter().collect();
    }
    list.named_children(&mut list.walk())
        .filter(|n| !n.is_extra())
        .filter_map(|n| node_str(n, code))
        .collect()
}

fn field_names<'c>(node: Node<'_>, field: &str, code: &'c [u8]) -> Vec<&'c str> {
    node.children_by_field_name(field, &mut node.walk())
        .filter_map(|n| node_str(n, code))
        .collect()
}

fn list_len(list: Option<Node<'_>>) -> usize {
    list.map_or(0, |l| {
        if l.kind() == "expression_list" {
            l.named_children(&mut l.walk())
                .filter(|n| !n.is_extra())
                .count()
        } else {
            1
        }
    })
}

fn defines(stmt: Node<'_>) -> bool {
    stmt.children(&mut stmt.walk()).any(|c| c.kind() == ":=")
}

/// The identifier an assignment target, an increment or an address-of
/// operand writes, parentheses removed.
fn written<'c>(mut target: Node<'_>, code: &'c [u8]) -> Option<&'c str> {
    while target.kind() == "parenthesized_expression" {
        target = target.named_child(0)?;
    }
    (target.kind() == "identifier")
        .then(|| node_str(target, code))
        .flatten()
}

fn read_function(outer: Node<'_>, code: &[u8]) -> Function {
    let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
    let mut valued: BTreeSet<&str> = BTreeSet::new();
    let mut writes: BTreeSet<&str> = BTreeSet::new();
    let mut jumps = false;
    let mut stack = vec![outer];
    while let Some(node) = stack.pop() {
        let mut declared: Vec<&str> = Vec::new();
        match node.kind() {
            "short_var_declaration" => {
                let (left, right) = (
                    node.child_by_field_name("left"),
                    node.child_by_field_name("right"),
                );
                declared = list_names(left, code);
                if list_len(left) == list_len(right) {
                    valued.extend(declared.iter().copied());
                }
            }
            "var_spec" | "const_spec" => {
                declared = field_names(node, "name", code);
                if node.child_by_field_name("type").is_none()
                    && list_len(node.child_by_field_name("value")) == declared.len()
                {
                    valued.extend(declared.iter().copied());
                }
            }
            "type_spec"
            | "type_alias"
            | "parameter_declaration"
            | "variadic_parameter_declaration"
            | "type_parameter_declaration" => declared = field_names(node, "name", code),
            "range_clause" | "receive_statement" => {
                let left = list_names(node.child_by_field_name("left"), code);
                if defines(node) {
                    declared = left;
                } else {
                    writes.extend(left);
                }
            }
            "type_switch_statement" => {
                declared = list_names(node.child_by_field_name("alias"), code)
            }
            "assignment_statement" => {
                if let Some(left) = node.child_by_field_name("left") {
                    let targets: Vec<Node> = if left.kind() == "expression_list" {
                        left.named_children(&mut left.walk()).collect()
                    } else {
                        vec![left]
                    };
                    writes.extend(targets.into_iter().filter_map(|t| written(t, code)));
                }
            }
            "inc_statement" | "dec_statement" => {
                writes.extend(node.named_child(0).and_then(|t| written(t, code)));
            }
            "unary_expression"
                if node
                    .child_by_field_name("operator")
                    .is_some_and(|o| o.kind() == "&") =>
            {
                writes.extend(
                    node.child_by_field_name("operand")
                        .and_then(|t| written(t, code)),
                );
            }
            "goto_statement" => jumps = true,
            _ => {}
        }
        for name in declared {
            *counts.entry(name).or_default() += 1;
        }
        stack.extend(node.named_children(&mut node.walk()));
    }
    // tree-sitter-go reads `true` and `false` as literals, so binding one
    // (`func f(false bool)`) is a syntax error there: a function with one
    // declares unknown names.
    let broken = outer.has_error();
    let shadowed = if broken {
        ALL
    } else {
        counts.keys().fold(0, |acc, name| acc | bit(name))
    };
    let constants = if jumps || broken {
        BTreeSet::new()
    } else {
        counts
            .into_iter()
            .filter(|(name, n)| *n == 1 && valued.contains(name) && !writes.contains(name))
            .map(|(name, _)| name.to_owned())
            .collect()
    };
    Function {
        start: outer.start_byte(),
        end: outer.end_byte(),
        shadowed,
        constants,
    }
}

/// Run `f` on the facts of the outermost function around `at`, read once per
/// function: functions are built one after the other.
fn in_function<R>(at: Node<'_>, code: &[u8], f: impl FnOnce(&Function) -> R) -> Option<R> {
    let mut outer = None;
    let mut up = Some(at);
    while let Some(n) = up {
        if matches!(
            n.kind(),
            "function_declaration" | "method_declaration" | "func_literal"
        ) {
            outer = Some(n);
        }
        up = n.parent();
    }
    let outer = outer?;
    FUNCTION.with_borrow_mut(|cached| {
        if cached
            .as_ref()
            .is_none_or(|c| (c.start, c.end) != (outer.start_byte(), outer.end_byte()))
        {
            *cached = Some(read_function(outer, code));
        }
        cached.as_ref().map(f)
    })
}

/// Whether `name` at `at` is Go's predeclared identifier.
fn predeclared(at: Node<'_>, name: &str, code: &[u8]) -> bool {
    let bit = bit(name);
    bit != 0
        && PACKAGE.get() & bit != 0
        && in_function(at, code, |f| f.shadowed & bit == 0).unwrap_or(false)
}

/// Byte length of the string literal in `len("...")`, a Go constant.
fn literal_length(call: Node<'_>, code: &[u8]) -> Option<i64> {
    let function = call.child_by_field_name("function")?;
    let args = call.child_by_field_name("arguments")?;
    let mut list = args
        .named_children(&mut args.walk())
        .filter(|a| !a.is_extra())
        .collect::<Vec<_>>()
        .into_iter();
    let (Some(arg), None) = (list.next(), list.next()) else {
        return None;
    };
    let raw = match arg.kind() {
        "raw_string_literal" => true,
        "interpreted_string_literal" => false,
        _ => return None,
    };
    if function.kind() != "identifier" || !predeclared(function, "len", code) {
        return None;
    }
    let text = node_str(arg, code)?;
    let inner = text.get(1..text.len().checked_sub(1)?)?;
    let value = crate::abstract_interp::string_domain::go_literal_value(inner, raw)?;
    i64::try_from(value.len()).ok()
}

/// A Go integer literal. A leading zero spells octal (`0755`), which the
/// shared parser reads as decimal, so it is left unread.
fn int_literal(node: Node<'_>, code: &[u8]) -> Option<i64> {
    let text = node_str(node, code)?;
    let legacy_octal = text.len() > 1
        && text.starts_with('0')
        && text[1..].bytes().all(|b| b.is_ascii_digit() || b == b'_');
    if legacy_octal {
        return None;
    }
    parse_int_literal(node, code)
}

/// How an operand is evaluated.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Operand {
    /// The whole condition or a side of a comparison: a local constant is
    /// read as its value.
    Compared,
    /// Inside runtime arithmetic, which can wrap on a narrow `int`: a local
    /// stays a variable.
    Computed,
    /// The value of a constant declaration: no variable at all.
    Constant,
}

/// The value of `name` at `at` when it is a local of [`Function::constants`]:
/// the literal its only declaration assigns.
fn local_constant(at: Node<'_>, name: &str, code: &[u8], depth: u32) -> Option<CondArith> {
    if !in_function(at, code, |f| f.constants.contains(name))? {
        return None;
    }
    let ident = crate::labels::go_local_binding(at, name, code)?;
    let mut stmt = ident.parent()?;
    if stmt.kind() == "expression_list" {
        stmt = stmt.parent()?;
    }
    let (names, values) = match stmt.kind() {
        "short_var_declaration" => (
            list_names(stmt.child_by_field_name("left"), code),
            stmt.child_by_field_name("right")?,
        ),
        "var_spec" | "const_spec" => (
            field_names(stmt, "name", code),
            stmt.child_by_field_name("value")?,
        ),
        _ => return None,
    };
    let position = names.iter().position(|n| *n == name)?;
    let value = if values.kind() == "expression_list" {
        values
            .named_children(&mut values.walk())
            .filter(|v| !v.is_extra())
            .nth(position)?
    } else {
        values
    };
    arith(value, code, depth + 1, Operand::Constant)
}

fn arith(node: Node<'_>, code: &[u8], depth: u32, operand: Operand) -> Option<CondArith> {
    if depth > 64 {
        return None;
    }
    match node.kind() {
        "parenthesized_expression" => arith(node.named_child(0)?, code, depth + 1, operand),
        "int_literal" => int_literal(node, code).map(CondArith::Lit),
        kind @ ("true" | "false") => {
            predeclared(node, kind, code).then_some(CondArith::Bool(kind == "true"))
        }
        "identifier" => {
            let name = node_str(node, code)?;
            match operand {
                Operand::Compared => local_constant(node, name, code, depth)
                    .or(Some(CondArith::Var(name.to_owned()))),
                Operand::Computed => Some(CondArith::Var(name.to_owned())),
                Operand::Constant => None,
            }
        }
        "call_expression" => literal_length(node, code).map(CondArith::Lit),
        "unary_expression" => {
            if node.child_by_field_name("operator")?.kind() != "-" {
                return None;
            }
            let inner = match operand {
                Operand::Constant => Operand::Constant,
                _ => Operand::Computed,
            };
            Some(CondArith::Neg(Box::new(arith(
                node.child_by_field_name("operand")?,
                code,
                depth + 1,
                inner,
            )?)))
        }
        "binary_expression" => {
            let op = binary_op_token(node)?;
            let inner = match operand {
                Operand::Constant => Operand::Constant,
                _ if op.is_comparison() => Operand::Compared,
                _ => Operand::Computed,
            };
            let lhs = arith(node.child_by_field_name("left")?, code, depth + 1, inner)?;
            let rhs = arith(node.child_by_field_name("right")?, code, depth + 1, inner)?;
            Some(CondArith::Bin(op, Box::new(lhs), Box::new(rhs)))
        }
        _ => None,
    }
}

/// The [`CondArith`] of the Go condition `node`, or `None` when it is not
/// integer arithmetic and comparisons over literals, locals and the
/// constants above.
#[inline(never)]
pub(crate) fn cond_arith(node: Node<'_>, code: &[u8]) -> Option<CondArith> {
    arith(node, code, 0, Operand::Compared)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The value of every `if` condition in `src`, in source order, built
    /// with `package` as the package's unbound predeclared names.
    fn conditions(src: &str, package: u8) -> Vec<Option<bool>> {
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter::Language::from(tree_sitter_go::LANGUAGE))
            .unwrap();
        let tree = parser.parse(src, None).unwrap();
        let code = src.as_bytes();
        let mut found = Vec::new();
        let mut stack = vec![tree.root_node()];
        while let Some(n) = stack.pop() {
            if n.kind() == "if_statement" {
                found.push(n.child_by_field_name("condition").unwrap());
            }
            let mut children: Vec<_> = n.named_children(&mut n.walk()).collect();
            children.reverse();
            stack.extend(children);
        }
        with_file_scope(code, package, || {
            found
                .into_iter()
                .map(|c| cond_arith(c, code).and_then(|a| a.eval_bool(&|_| None)))
                .collect()
        })
    }

    #[test]
    fn top_level_names_skip_bodies_comments_and_literals() {
        assert_eq!(top_level_names(b"package p\nfunc f() { true := 1 }"), 0);
        assert_eq!(
            top_level_names(b"package p\n// len\n/* true */\nvar s = \"false\" + `len`"),
            0
        );
        assert_eq!(top_level_names(b"package p\nconst true = 0 == 1"), TRUE);
        assert_eq!(top_level_names(b"package p\nimport len \"strings\""), LEN);
        assert_eq!(
            top_level_names(b"package p\nfunc len(s string) int { return 0 }\nvar x = false"),
            LEN | FALSE
        );
    }

    #[test]
    fn literal_conditions_fold_while_the_names_are_predeclared() {
        let src = r#"package p
            func f(n int) {
                if true {}
                if false {}
                if len("test")+len("data") > 3 {}
                if len(`ab`) > 5 {}
                if len("\x41é") == 3 {}
                if n > 3 {}
                if 010 > 9 {}
                if 0x10 > 9 {}
            }"#;
        assert_eq!(
            conditions(src, ALL),
            vec![
                Some(true),
                Some(false),
                Some(true),
                Some(false),
                Some(true),
                None,
                None,
                Some(true)
            ]
        );
        // Without package facts the names may be bound in another file.
        assert_eq!(conditions(src, 0)[..5], [None, None, None, None, None]);
        assert_eq!(conditions(src, TRUE)[..3], [Some(true), None, None]);
    }

    #[test]
    fn a_local_or_top_level_binding_keeps_the_name_unknown() {
        let local_true = r#"package p
            func f(x string) {
                true := x == "1"
                if true {}
            }"#;
        assert_eq!(conditions(local_true, ALL), vec![None]);
        let local_len = r#"package p
            func g() {
                len := func(string) int { return 9 }
                if len("ab") > 5 {}
                if false {}
            }"#;
        assert_eq!(conditions(local_len, ALL), vec![None, Some(false)]);
        let parameter = r#"package p
            func h(false bool) {
                if false {}
            }"#;
        assert_eq!(conditions(parameter, ALL), vec![None]);
        let top = "package p\nconst true = 1 == 0\nfunc f() {\n if true {}\n if false {}\n}";
        assert_eq!(conditions(top, ALL), vec![None, Some(false)]);
    }

    #[test]
    fn a_local_folds_only_when_declared_once_and_never_written() {
        let src = r#"package p
            import "fmt"
            func once() {
                limit := len("abcdefghij")
                fixed := true
                var lower = 3
                if limit > 5 {}
                if fixed {}
                if lower > 5 {}
                if limit+1 > 5 {}
            }
            func assigned(n int) {
                limit := 10
                if n > 0 { limit = n }
                if limit > 5 {}
            }
            func addressed(s string) {
                limit := 10
                fmt.Sscan(s, &limit)
                if limit > 5 {}
            }
            func closure() {
                limit := 10
                lower := func() { limit = 1 }
                lower()
                if limit > 5 {}
            }
            func twice(b bool) {
                limit := 10
                if b { limit := 1; _ = limit }
                if limit > 5 {}
            }
            func typed() {
                var limit int8 = 10
                if limit > 5 {}
            }
            func jumps() {
                limit := 10
            again:
                if limit > 5 { goto again }
            }"#;
        assert_eq!(
            conditions(src, ALL),
            vec![
                Some(true),
                Some(true),
                Some(false),
                // Arithmetic on a local can wrap at run time.
                None,
                None, // assigned: n > 0
                None,
                None, // addressed
                None, // closure
                None, // twice: b
                None,
                None, // typed
                None  // jumps
            ]
        );
    }
}
