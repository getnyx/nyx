//! POSIX shell words are safe only when inserted as complete argument words.
use super::fast_kind::FastKind;
use super::helpers::node_str;
use super::{
    language::rust_returns::resolved_functions, literals::rust_single_quote_shell_word,
    rust_std_names,
};
use std::cell::RefCell;
use std::collections::HashSet;
use tree_sitter::Node;

thread_local! {
    static HELPERS: RefCell<HashSet<String>> = RefCell::default();
}

pub(super) fn with_helpers<R>(root: Node, code: &[u8], build: impl FnOnce() -> R) -> R {
    struct Restore(HashSet<String>);
    impl Drop for Restore {
        fn drop(&mut self) {
            HELPERS.replace(std::mem::take(&mut self.0));
        }
    }
    let helpers = if !root.has_error()
        && !rust_std_names::quote_names_ambiguous()
        && code.windows(7).any(|s| s == b"replace")
    {
        resolved_functions(root, code, returns_quoted_word)
    } else {
        HashSet::new()
    };
    let _restore = Restore(HELPERS.replace(helpers));
    build()
}

fn only_child(n: Node) -> Option<Node> {
    let mut c = n.walk();
    let mut children = n.named_children(&mut c).filter(|n| !n.is_extra());
    let child = children.next()?;
    children.next().is_none().then_some(child)
}

fn returns_quoted_word(func: Node, code: &[u8]) -> bool {
    let Some(param) = func.child_by_field_name("parameters").and_then(only_child) else {
        return false;
    };
    let Some(name) = param
        .child_by_field_name("pattern")
        .and_then(|n| node_str(n, code))
    else {
        return false;
    };
    if param
        .child_by_field_name("type")
        .and_then(|n| node_str(n, code))
        != Some("&str")
    {
        return false;
    }
    let Some(body) = func.child_by_field_name("body").and_then(only_child) else {
        return false;
    };
    rust_single_quote_shell_word(body, code, |s| s == name)
}

/// Whether a tuple pattern can bind `name`. `None` when a part of the pattern
/// is not a plain name, a wildcard or a nested tuple, so its names are unknown.
pub(super) fn tuple_may_bind(pattern: Node, name: &str, code: &[u8]) -> Option<bool> {
    fn bare(s: &str) -> &str {
        s.strip_prefix("r#").unwrap_or(s)
    }
    let name = bare(name);
    let mut pending = vec![pattern];
    let mut binds = false;
    while let Some(p) = pending.pop() {
        let mut c = p.walk();
        for part in p.named_children(&mut c).filter(|n| !n.is_extra()) {
            match part.fkind() {
                "identifier" => binds |= bare(node_str(part, code)?) == name,
                "tuple_pattern" => pending.push(part),
                _ if node_str(part, code)? == "_" => {}
                _ => return None,
            }
        }
    }
    Some(binds)
}

/// Find the nearest binding in the same statement block. A binding with a
/// pattern other than a single name ends the search conservatively, except a
/// tuple of plain names that does not include the name.
pub(super) fn immutable_local<'a>(at: Node<'a>, name: &str, code: &[u8]) -> Option<Node<'a>> {
    let declaration = immutable_declaration(at, name, code)?;
    if declaration.child_by_field_name("pattern")?.fkind() != "identifier" {
        return None;
    }
    declaration.child_by_field_name("value")
}

/// The immutable `let` in the same statement block whose pattern is the name
/// or a tuple of plain names that includes it.
pub(super) fn immutable_declaration<'a>(at: Node<'a>, name: &str, code: &[u8]) -> Option<Node<'a>> {
    let mut stmt = at;
    for _ in 0..16 {
        let parent = stmt.parent()?;
        if parent.fkind() == "block" {
            let mut prev = stmt.prev_named_sibling();
            for _ in 0..32 {
                let n = prev?;
                // A statement macro can introduce a binding in this block.
                if n.fkind() == "macro_invocation"
                    || (n.fkind() == "expression_statement"
                        && only_child(n).is_some_and(|e| e.fkind() == "macro_invocation"))
                {
                    return None;
                }
                if n.fkind() == "let_declaration" {
                    let pattern = n.child_by_field_name("pattern")?;
                    let binds = match pattern.fkind() {
                        "identifier" => {
                            let binder = node_str(pattern, code)?;
                            binder.strip_prefix("r#").unwrap_or(binder)
                                == name.strip_prefix("r#").unwrap_or(name)
                        }
                        // A tuple of plain names that leaves this name out cannot rebind it.
                        "tuple_pattern" => tuple_may_bind(pattern, name, code)?,
                        _ => return None,
                    };
                    if binds {
                        // An attributed declaration may be absent after cfg expansion.
                        if std::iter::successors(n.prev_named_sibling(), |s| s.prev_named_sibling())
                            .find(|s| !s.is_extra())
                            .is_some_and(|s| s.fkind() == "attribute_item")
                        {
                            return None;
                        }
                        let mut c = n.walk();
                        if n.children(&mut c).any(|x| x.fkind() == "mutable_specifier") {
                            return None;
                        }
                        return Some(n);
                    }
                }
                prev = n.prev_named_sibling();
            }
            return None;
        }
        if matches!(
            parent.fkind(),
            "closure_expression" | "match_arm" | "function_item"
        ) {
            return None;
        }
        stmt = parent;
    }
    None
}

pub(super) fn literal<'a>(n: Node, code: &'a [u8]) -> Option<&'a str> {
    if n.fkind() != "string_literal" {
        return None;
    }
    let mut c = n.walk();
    if n.named_children(&mut c)
        .any(|n| n.fkind() != "string_content")
    {
        return None;
    }
    node_str(n, code)?.strip_prefix('"')?.strip_suffix('"')
}

fn is_string_local(at: Node, name: &str, code: &[u8]) -> bool {
    // Only accept an immutable string local with an explicit type. Concrete
    // helper formals are checked independently by returns_quoted_word.
    immutable_local(at, name, code)
        .and_then(|v| v.parent())
        .and_then(|d| d.child_by_field_name("type"))
        .and_then(|n| node_str(n, code))
        .is_some_and(|t| matches!(t, "&str" | "std::string::String"))
}

fn word_binding(value: Node, code: &[u8]) -> bool {
    if value.fkind() == "macro_invocation" {
        return rust_single_quote_shell_word(value, code, |s| is_string_local(value, s, code));
    }
    if value.fkind() != "call_expression" {
        return false;
    }
    let Some(f) = value.child_by_field_name("function") else {
        return false;
    };
    if f.fkind() != "identifier" {
        return false;
    }
    let Some(name) = node_str(f, code) else {
        return false;
    };
    HELPERS.with_borrow(|fs| fs.contains(name))
}

/// The script is a fixed utility followed by literal arguments and complete
/// unquoted holes. Only a previously proven word can occupy each hole.
fn quoted_script(n: Node, code: &[u8]) -> bool {
    if n.fkind() != "macro_invocation"
        || !n
            .child_by_field_name("macro")
            .and_then(|m| node_str(m, code))
            .is_some_and(rust_std_names::format_macro)
    {
        return false;
    }
    let mut c = n.walk();
    let Some(tt) = n.named_children(&mut c).find(|n| n.fkind() == "token_tree") else {
        return false;
    };
    let args = super::expressions::numeric_values::split_format_macro_segments(tt);
    let Some(([lit], inputs)) = args.split_first().map(|(t, a)| (t.as_slice(), a)) else {
        return false;
    };
    let Some(template) = literal(*lit, code) else {
        return false;
    };
    let mut words = template.split(' ').filter(|w| !w.is_empty());
    let Some(command) = words.next() else {
        return false;
    };
    if !super::rust_spawn::is_argv_only_program(command) || inputs.is_empty() {
        return false;
    }
    // Quoting preserves a leading dash. A fixed first operand of `--`
    // ends option parsing before any caller-controlled word is consumed.
    if !super::rust_spawn::is_output_only_program(command) && words.next() != Some("--") {
        return false;
    }
    let mut holes = 0;
    for word in words {
        if word == "{}" {
            holes += 1;
        } else if !word
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-._/=".contains(&b))
        {
            return false;
        }
    }
    holes == inputs.len()
        && inputs.iter().all(|tokens| {
            let [id] = tokens.as_slice() else {
                return false;
            };
            id.fkind() == "identifier"
                && node_str(*id, code)
                    .and_then(|name| immutable_local(n, name, code))
                    .is_some_and(|v| word_binding(v, code))
        })
}

fn method<'a, 'c>(call: Node<'a>, code: &'c [u8]) -> Option<(Node<'a>, &'c str, Node<'a>)> {
    if call.fkind() != "call_expression" {
        return None;
    }
    let func = call.child_by_field_name("function")?;
    let name = node_str(func.child_by_field_name("field")?, code)?;
    Some((
        func.child_by_field_name("value")?,
        name,
        call.child_by_field_name("arguments")?,
    ))
}

pub(super) fn safe_shell_spawn(n: Node, code: &[u8]) -> bool {
    if n.has_error() || rust_std_names::quote_names_ambiguous() {
        return false;
    }
    let call = match n.fkind() {
        "let_declaration" => n.child_by_field_name("value"),
        "expression_statement" => only_child(n),
        "call_expression" => Some(n),
        _ => None,
    };
    let Some((mut builder, "output" | "status" | "spawn", args)) =
        call.and_then(|n| method(n, code))
    else {
        return false;
    };
    if args.named_child_count() != 0 {
        return false;
    }
    for _ in 0..3 {
        let Some((inner, "stdout" | "stderr" | "stdin", args)) = method(builder, code) else {
            break;
        };
        let Some(io) = only_child(args) else {
            return false;
        };
        let Some(factory) = io
            .child_by_field_name("function")
            .and_then(|v| node_str(v, code))
        else {
            return false;
        };
        let io_name = factory.strip_prefix("std::process::").unwrap_or(factory);
        if !matches!(io_name, "Stdio::piped" | "Stdio::null" | "Stdio::inherit")
            || io
                .child_by_field_name("arguments")
                .is_none_or(|args| args.named_child_count() != 0)
        {
            return false;
        }
        builder = inner;
    }
    let Some((inner, "arg", args)) = method(builder, code) else {
        return false;
    };
    let Some(mut script) = only_child(args) else {
        return false;
    };
    if script.fkind() == "reference_expression" {
        let Some(value) = script.child_by_field_name("value") else {
            return false;
        };
        script = value;
    }
    let Some((ctor, "arg", flag)) = method(inner, code) else {
        return false;
    };
    if only_child(flag).and_then(|n| literal(n, code)) != Some("-c") {
        return false;
    }
    let Some(f) = ctor.child_by_field_name("function") else {
        return false;
    };
    if f.child_by_field_name("name")
        .and_then(|n| node_str(n, code))
        != Some("new")
        || !f
            .child_by_field_name("path")
            .and_then(|n| node_str(n, code))
            .is_some_and(rust_std_names::command_type)
        || !ctor
            .child_by_field_name("arguments")
            .and_then(only_child)
            .and_then(|n| literal(n, code))
            .is_some_and(|p| matches!(p, "sh" | "/bin/sh" | "bash" | "/bin/bash"))
    {
        return false;
    }
    let value = match script.fkind() {
        "identifier" => node_str(script, code).and_then(|s| immutable_local(n, s, code)),
        "macro_invocation" => Some(script),
        _ => None,
    };
    value.is_some_and(|v| quoted_script(v, code))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The value `immutable_local` finds for `name` where it is read in the
    /// last statement of `fn f() { <body> }`.
    fn value_of(body: &str, name: &str) -> Option<String> {
        let src = format!("fn f() {{\n    {body}\n}}\n");
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter::Language::from(tree_sitter_rust::LANGUAGE))
            .unwrap();
        let tree = parser.parse(src.as_bytes(), None).unwrap();
        let block = tree
            .root_node()
            .named_child(0)
            .and_then(|f| f.child_by_field_name("body"))
            .unwrap();
        let last = block.named_children(&mut block.walk()).last().unwrap();
        immutable_local(last, name, src.as_bytes())
            .and_then(|v| v.utf8_text(src.as_bytes()).ok())
            .map(str::to_owned)
    }

    #[test]
    fn tuple_bindings_end_the_search_only_for_the_names_they_bind() {
        let found = |body: &str| value_of(body, "base");
        assert_eq!(
            found("let base = \"/srv\"; let (a, b) = pair(); use_it(base);").as_deref(),
            Some("\"/srv\"")
        );
        assert_eq!(
            found("let base = \"/srv\"; let (a, (b, _)) = pair(); use_it(base);").as_deref(),
            Some("\"/srv\"")
        );
        for body in [
            "let base = \"/srv\"; let (a, base) = pair(); use_it(base);",
            "let base = \"/srv\"; let (a, (r#base, c)) = pair(); use_it(base);",
            "let base = \"/srv\"; let (a, mut b) = pair(); use_it(base);",
            "let base = \"/srv\"; let (a, ref b) = pair(); use_it(base);",
            "let base = \"/srv\"; let Pair { a, base } = pair(); use_it(base);",
        ] {
            assert_eq!(found(body), None, "{body}");
        }
    }
}
