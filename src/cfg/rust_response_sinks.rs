//! Rust sinks selected by the shape of the call: a `Location` header on a
//! redirect response builder, an HTTP redirect written by hand as text, and
//! the destination of a UDP socket.
use super::fast_kind::FastKind;
use super::helpers::node_str;
use super::{rust_receivers, rust_shell_words, rust_std_names};
use crate::labels::{Cap, DataLabel, GateMatch};
use tree_sitter::Node;

/// The gate for the method call `call` when its arguments or receiver select
/// one of the sinks above.  The method name is read from the call itself: the
/// node's callee text can still name an outer `.unwrap()`.
pub(in crate::cfg) fn gate(call: Node, code: &[u8]) -> Option<GateMatch> {
    let leaf = node_str(
        call.child_by_field_name("function")
            .filter(|f| f.fkind() == "field_expression")?
            .child_by_field_name("field")?,
        code,
    )?;
    let (cap, payload_args): (Cap, &'static [usize]) = match leaf {
        "insert_header" | "append_header" if location_on_redirect(call, code) => {
            (Cap::OPEN_REDIRECT, &[0])
        }
        "raw_header" if location_on_redirect(call, code) => (Cap::OPEN_REDIRECT, &[1]),
        "write_all" | "write" if writes_redirect_text(call, code) => (Cap::OPEN_REDIRECT, &[0]),
        "connect" if rust_receivers::udp_socket_receiver(call, code) => (Cap::SSRF, &[0]),
        "send_to" if rust_receivers::udp_socket_receiver(call, code) => (Cap::SSRF, &[1]),
        _ => return None,
    };
    Some(GateMatch {
        label: DataLabel::Sink(cap),
        payload_args,
        object_destination_fields: &[],
    })
}

fn only_child(n: Node) -> Option<Node> {
    let mut c = n.walk();
    let mut children = n.named_children(&mut c).filter(|n| !n.is_extra());
    let child = children.next()?;
    children.next().is_none().then_some(child)
}

/// `receiver.method(args)`: the receiver, the method name and the arguments.
fn method_call<'t, 'c>(call: Node<'t>, code: &'c [u8]) -> Option<(Node<'t>, &'c str, Node<'t>)> {
    if call.fkind() != "call_expression" {
        return None;
    }
    let func = call
        .child_by_field_name("function")
        .filter(|f| f.fkind() == "field_expression")?;
    Some((
        func.child_by_field_name("value")?,
        node_str(func.child_by_field_name("field")?, code)?,
        call.child_by_field_name("arguments")?,
    ))
}

/// actix-web `insert_header((header::LOCATION, url))` / `append_header(..)`
/// and rocket `raw_header("Location", url)` on a builder whose final status
/// is a redirect.  The status comes from the last `status(..)` call of the
/// chain, else from the constructor that starts it (`HttpResponse::Found()`,
/// `HttpResponse::build(StatusCode::FOUND)`).  A `Location` header on any
/// other status does not redirect.
fn location_on_redirect(call: Node, code: &[u8]) -> bool {
    let Some((receiver, method, args)) = method_call(call, code) else {
        return false;
    };
    let holder = if method == "raw_header" {
        args
    } else {
        match only_child(args).filter(|p| p.fkind() == "tuple_expression") {
            Some(pair) => pair,
            None => return false,
        }
    };
    let mut c = holder.walk();
    let elements: Vec<Node> = holder
        .named_children(&mut c)
        .filter(|n| !n.is_extra())
        .collect();
    let [name, _] = elements.as_slice() else {
        return false;
    };
    if !is_location_name(*name, code) {
        return false;
    }
    // A later `status(..)` in the same chain replaces the earlier status.
    let mut later_status = None;
    let mut top = call;
    while let Some(field) = top
        .parent()
        .filter(|p| p.fkind() == "field_expression" && p.child_by_field_name("value") == Some(top))
        && let Some(outer) = field.parent().filter(|p| p.fkind() == "call_expression")
    {
        if let Some((_, "status", outer_args)) = method_call(outer, code) {
            later_status = Some(outer_args);
        }
        top = outer;
    }
    if let Some(args) = later_status {
        return only_child(args).is_some_and(|s| is_redirect_status(s, code));
    }
    chain_status_is_redirect(receiver, code)
}

fn is_location_name(n: Node, code: &[u8]) -> bool {
    match n.fkind() {
        "string_literal" => {
            rust_shell_words::literal(n, code).is_some_and(|s| s.eq_ignore_ascii_case("location"))
        }
        "identifier" | "scoped_identifier" => {
            node_str(n, code).is_some_and(|p| p.rsplit("::").next() == Some("LOCATION"))
        }
        _ => false,
    }
}

/// The status of the builder expression `n`, read back through its chain.
fn chain_status_is_redirect(mut n: Node, code: &[u8]) -> bool {
    for _ in 0..32 {
        while n.fkind() == "parenthesized_expression" {
            let Some(inner) = only_child(n) else {
                return false;
            };
            n = inner;
        }
        if n.fkind() != "call_expression" {
            return false;
        }
        if let Some((receiver, method, args)) = method_call(n, code) {
            if method == "status" {
                return only_child(args).is_some_and(|s| is_redirect_status(s, code));
            }
            n = receiver;
            continue;
        }
        let (Some(path), Some(args)) = (
            n.child_by_field_name("function")
                .filter(|f| f.fkind() == "scoped_identifier")
                .and_then(|f| node_str(f, code)),
            n.child_by_field_name("arguments"),
        ) else {
            return false;
        };
        let Some((owner, ctor)) = path.rsplit_once("::") else {
            return false;
        };
        let owner = owner.rsplit("::").next().unwrap_or(owner);
        return match (owner, ctor) {
            (
                "HttpResponse",
                "Found" | "SeeOther" | "MovedPermanently" | "TemporaryRedirect"
                | "PermanentRedirect",
            ) => args.named_child_count() == 0,
            ("HttpResponse", "build") | ("HttpResponseBuilder", "new") => {
                only_child(args).is_some_and(|s| is_redirect_status(s, code))
            }
            _ => false,
        };
    }
    false
}

/// A status that makes a client follow `Location`: 301, 302, 303, 307, 308,
/// as an `http::StatusCode` constant, a rocket `Status` or a number.
fn is_redirect_status(n: Node, code: &[u8]) -> bool {
    let Some(text) = node_str(n, code) else {
        return false;
    };
    match n.fkind() {
        "integer_literal" => matches!(text, "301" | "302" | "303" | "307" | "308"),
        "scoped_identifier" => {
            text.rsplit_once("::")
                .is_some_and(|(owner, name)| match owner.rsplit("::").next() {
                    Some("StatusCode") => matches!(
                        name,
                        "MOVED_PERMANENTLY"
                            | "FOUND"
                            | "SEE_OTHER"
                            | "TEMPORARY_REDIRECT"
                            | "PERMANENT_REDIRECT"
                    ),
                    Some("Status") => matches!(
                        name,
                        "MovedPermanently"
                            | "Found"
                            | "SeeOther"
                            | "TemporaryRedirect"
                            | "PermanentRedirect"
                    ),
                    _ => false,
                })
        }
        _ => false,
    }
}

/// A raw HTTP response written to a stream (`stream.write_all(text.as_bytes())`)
/// whose fixed text is a redirect whose only interpolated value starts the
/// `Location` header.
fn writes_redirect_text(call: Node, code: &[u8]) -> bool {
    redirect_format(call, code).is_some()
}

/// The `format!` invocation a raw redirect written by `call` comes from, its
/// decoded template and the segments of its arguments, the template first.
type RedirectFormat<'t> = (Node<'t>, String, Vec<Vec<Node<'t>>>);

fn redirect_format<'t>(call: Node<'t>, code: &[u8]) -> Option<RedirectFormat<'t>> {
    let (_, _, args) = method_call(call, code)?;
    let mac = written_format(only_child(args)?, code, 0)?;
    let mut c = mac.walk();
    let tt = mac
        .named_children(&mut c)
        .find(|n| n.fkind() == "token_tree")?;
    let segments = super::expressions::numeric_values::split_format_macro_segments(tt);
    let text = template(segments.first()?, code)?;
    redirect_response_text(&text).then_some((mac, text, segments))
}

/// The local whose value a raw redirect written by `call` puts in its
/// `Location` header, and the node that reads it: the sole `format!`
/// argument when it is a plain name (or `&name`), else the name the sole
/// hole captures, read at the macro.
pub(super) fn raw_redirect_target<'t>(call: Node<'t>, code: &[u8]) -> Option<(String, Node<'t>)> {
    let (mac, text, segments) = redirect_format(call, code)?;
    match &segments[1..] {
        [arg] => {
            let name = match arg.as_slice() {
                [name] => *name,
                [amp, name] if amp.kind() == "&" => *name,
                _ => return None,
            };
            (name.fkind() == "identifier")
                .then(|| Some((node_str(name, code)?.to_string(), name)))?
        }
        [] => {
            let mut rest = text.as_str();
            let hole = loop {
                let at = rest.find('{')?;
                rest = &rest[at + 1..];
                match rest.strip_prefix('{') {
                    Some(after) => rest = after,
                    None => break &rest[..rest.find('}')?],
                }
            };
            let name = hole.split(':').next()?;
            (name.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
                && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_'))
            .then(|| (name.to_string(), mac))
        }
        _ => None,
    }
}

/// The `format!` invocation whose text `n` writes: through `&`,
/// `as_bytes()`, `into_bytes()`, `as_str()` and immutable locals.
fn written_format<'t>(mut n: Node<'t>, code: &[u8], depth: u32) -> Option<Node<'t>> {
    if depth > 4 {
        return None;
    }
    for _ in 0..8 {
        match n.fkind() {
            "reference_expression" | "parenthesized_expression" => {
                n = n.child_by_field_name("value").or_else(|| only_child(n))?;
            }
            "call_expression" => {
                let (receiver, method, args) = method_call(n, code)?;
                if !matches!(method, "as_bytes" | "into_bytes" | "as_str")
                    || args.named_child_count() != 0
                {
                    return None;
                }
                n = receiver;
            }
            "macro_invocation" => {
                let name = node_str(n.child_by_field_name("macro")?, code)?;
                return rust_std_names::format_macro(name).then_some(n);
            }
            "identifier" => {
                let name = node_str(n, code)?;
                let value = rust_shell_words::immutable_local(n, name, code)?;
                return written_format(value, code, depth + 1);
            }
            _ => return None,
        }
    }
    None
}

/// The value of a format string segment made of one string literal, with
/// its escapes decoded.
fn template(segment: &[Node], code: &[u8]) -> Option<String> {
    let [lit] = segment else {
        return None;
    };
    if lit.fkind() != "string_literal" {
        return None;
    }
    decode_literal(node_str(*lit, code)?)
}

/// Decode a plain `"..."` literal.  `None` for escapes other than the common
/// ones; a `\` line continuation drops the newline and the indentation after it.
fn decode_literal(raw: &str) -> Option<String> {
    let body = raw.strip_prefix('"')?.strip_suffix('"')?;
    let mut out = String::with_capacity(body.len());
    let mut chars = body.chars().peekable();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match chars.next()? {
            'r' => out.push('\r'),
            'n' => out.push('\n'),
            't' => out.push('\t'),
            '0' => out.push('\0'),
            c @ ('\\' | '"' | '\'') => out.push(c),
            '\n' => {
                while chars.peek().is_some_and(|c| c.is_whitespace()) {
                    chars.next();
                }
            }
            _ => return None,
        }
    }
    Some(out)
}

/// Format holes in `s`; `{{` is a literal brace.
fn holes(s: &str) -> usize {
    let mut count = 0;
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '{' {
            if chars.peek() == Some(&'{') {
                chars.next();
            } else {
                count += 1;
            }
        }
    }
    count
}

/// An HTTP/1.x redirect status line, then a header block with exactly one
/// `Location` header whose value starts with a format hole, and no hole
/// anywhere else in the text.
fn redirect_response_text(text: &str) -> bool {
    let mut lines = text.split('\n').map(|l| l.strip_suffix('\r').unwrap_or(l));
    let Some(status) = lines.next().and_then(|l| {
        l.strip_prefix("HTTP/1.1 ")
            .or_else(|| l.strip_prefix("HTTP/1.0 "))
    }) else {
        return false;
    };
    // `get` keeps a status line with non-ASCII text from splitting a char.
    let code = status.get(..3).unwrap_or(status);
    let reason = &status[code.len()..];
    if !matches!(code, "301" | "302" | "303" | "307" | "308")
        || !(reason.is_empty() || reason.starts_with(' '))
    {
        return false;
    }
    let mut location = None;
    for line in lines.take_while(|l| !l.is_empty()) {
        let Some((name, value)) = line.split_once(':') else {
            return false;
        };
        if name.trim().eq_ignore_ascii_case("location") {
            if location.is_some() {
                return false;
            }
            location = Some(value.trim_start());
        }
    }
    location.is_some_and(|value| {
        value.starts_with('{') && !value.starts_with("{{") && holes(value) == holes(text)
    })
}

#[cfg(test)]
mod tests {
    use super::{decode_literal, raw_redirect_target, redirect_response_text};

    /// The name each `write_all` call of `src` puts in its `Location` header.
    fn targets(src: &str) -> Vec<Option<String>> {
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter::Language::from(tree_sitter_rust::LANGUAGE))
            .unwrap();
        let tree = parser.parse(src, None).unwrap();
        let mut calls = Vec::new();
        let mut stack = vec![tree.root_node()];
        while let Some(n) = stack.pop() {
            if n.kind() == "call_expression"
                && n.child_by_field_name("function")
                    .and_then(|f| f.child_by_field_name("field"))
                    .is_some_and(|f| f.utf8_text(src.as_bytes()) == Ok("write_all"))
            {
                calls.push(n);
            }
            let mut c = n.walk();
            stack.extend(n.children(&mut c));
        }
        calls.sort_by_key(|n| n.start_byte());
        calls
            .into_iter()
            .map(|call| raw_redirect_target(call, src.as_bytes()).map(|(name, _)| name))
            .collect()
    }

    #[test]
    fn raw_redirect_target_names_the_location_value() {
        let src = r#"fn f() {
            let a = format!("HTTP/1.1 302 Found\r\nLocation: {}\r\n\r\n", next);
            s.write_all(a.as_bytes());
            s.write_all(format!("HTTP/1.1 302 Found\r\nLocation: {}\r\n\r\n", &next).as_bytes());
            s.write_all(format!("HTTP/1.1 302 Found\r\nX: {{v}}\r\nLocation: {next:?}\r\n\r\n").as_bytes());
            s.write_all(format!("HTTP/1.1 302 Found\r\nLocation: {}\r\n\r\n", base.join(&next)).as_bytes());
            s.write_all(format!("HTTP/1.1 200 OK\r\nLocation: {}\r\n\r\n", next).as_bytes());
        }"#;
        assert_eq!(
            targets(src),
            vec![
                Some("next".to_string()),
                Some("next".to_string()),
                Some("next".to_string()),
                None,
                None
            ]
        );
    }

    #[test]
    fn literal_escapes_and_continuations_decode() {
        assert_eq!(
            decode_literal(
                r#""HTTP/1.1 302 Found\r\n\
                Location: {}\r\n\r\n""#
            )
            .as_deref(),
            Some("HTTP/1.1 302 Found\r\nLocation: {}\r\n\r\n")
        );
        assert_eq!(decode_literal(r#""a\"b\\c""#).as_deref(), Some("a\"b\\c"));
        assert_eq!(decode_literal(r#""\x41""#), None);
        assert_eq!(decode_literal("r\"x\""), None);
    }

    #[test]
    fn raw_redirect_text_needs_a_redirect_status_and_a_leading_location_hole() {
        assert!(redirect_response_text(
            "HTTP/1.1 302 Found\r\nLocation: {}\r\nContent-Length: 0\r\n\r\n"
        ));
        assert!(redirect_response_text(
            "HTTP/1.0 301 Moved\nlocation: {next}\n\n"
        ));
        assert!(!redirect_response_text(
            "HTTP/1.1 200 OK\r\nLocation: {}\r\n\r\n"
        ));
        assert!(!redirect_response_text(
            "HTTP/1.1 304 Not Modified\r\nLocation: {}\r\n\r\n"
        ));
        assert!(!redirect_response_text(
            "HTTP/1.1 302 Found\r\nLocation: /home\r\nX-Note: {}\r\n\r\n"
        ));
        assert!(!redirect_response_text(
            "HTTP/1.1 302 Found\r\nLocation: {}\r\n\r\n<p>{}</p>"
        ));
        assert!(!redirect_response_text(
            "HTTP/1.1 302 Found\r\nLocation: https://portal.example/{}\r\n\r\n"
        ));
        assert!(!redirect_response_text(
            "HTTP/1.1 3020 Found\r\nLocation: {}\r\n\r\n"
        ));
        assert!(!redirect_response_text("Location: {}\r\n\r\n"));
        assert!(!redirect_response_text(
            "HTTP/1.1 ééé\r\nLocation: {}\r\n\r\n"
        ));
        assert!(!redirect_response_text(
            "HTTP/1.1 3\u{1f600}\r\nLocation: {}\r\n\r\n"
        ));
        assert!(!redirect_response_text(
            "HTTP/1.1 30\r\nLocation: {}\r\n\r\n"
        ));
    }
}
