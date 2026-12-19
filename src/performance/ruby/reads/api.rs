//! Identify the operation before attributing any of its arguments to I/O.
use super::*;

fn receiver<'a>(site: &Call<'a, '_>, bytes: &'a [u8]) -> Option<&'a str> {
    let target = site.receiver?;
    if !matches!(target.kind(), "constant" | "scope_resolution") {
        return None;
    }
    let name = text(target, bytes);
    Some(name.strip_prefix("::").unwrap_or(name))
}

// Follow a bounded set of key and path constructions. Require every part
// to be known, even when only one argument reaches a read in the callee.
// For example, a '#' in a forwarded prefix can hide the item in a fragment.
pub(super) fn input(n: Node<'_>, bytes: &[u8], bindings: &Bindings<'_>) -> Option<Input> {
    let mut input = Input::default();
    let mut pending = vec![n];
    for _ in 0..96 {
        let Some(part) = pending.pop() else {
            return Some(input);
        };
        match part.kind() {
            "identifier" => {
                if let Some(rhs) = bindings.initializer(part) {
                    pending.push(rhs);
                } else {
                    match bindings.value(part) {
                        Value::Item(i) => input.items |= 1u64.checked_shl(i.into())?,
                        Value::Param(i) => input.params |= 1u32.checked_shl(i)?,
                        _ => return None,
                    }
                }
            }
            "string" if part.named_child_count() <= 96 => pending.extend(children(part)),
            "string_content" if !text(part, bytes).contains('#') => {}
            "integer" | "simple_symbol" | "true" | "false" | "nil" => {}
            "interpolation" | "parenthesized_statements" => pending.push(only(part)?),
            "element_reference" if part.named_child_count() == 2 => pending.extend(children(part)),
            "binary" if has(part, "+") => pending.extend(children(part)),
            "call" if part.child_by_field_name("block").is_none() && !has(part, "&.") => {
                let method = text(part.child_by_field_name("method")?, bytes);
                if method == "to_s" && part.child_by_field_name("arguments").is_none() {
                    pending.push(part.child_by_field_name("receiver")?);
                    continue;
                }
                let site = call(part, bytes)?;
                let values = args(site.args)?;
                match (receiver(&site, bytes), method, values.as_slice()) {
                    (Some("File"), "join", [_, ..]) if bindings.names.builtin("File") => {
                        pending.extend(values);
                    }
                    (Some("URI"), "encode_www_form_component", [arg])
                        if bindings.names.builtin("URI") =>
                    {
                        pending.push(*arg);
                    }
                    _ => return None,
                }
            }
            _ => return None,
        }
    }
    None
}

// A URI may name a non-HTTP resource, or vary only in credentials that
// Net::HTTP.get does not send. Follow literal prefixes through local aliases.
fn http_url(
    mut n: Node<'_>,
    bytes: &[u8],
    bindings: &Bindings<'_>,
    allow_path: bool,
) -> Option<()> {
    let mut credentials = false;
    for _ in 0..12 {
        credentials |= text(n, bytes).contains('@');
        match n.kind() {
            "identifier" => match bindings.initializer(n) {
                Some(rhs) => n = rhs,
                None => return Some(()),
            },
            "binary" if has(n, "+") => n = n.child_by_field_name("left")?,
            "parenthesized_statements" => n = only(n)?,
            "string" => {
                let first = children(n).next()?;
                if first.kind() == "interpolation" {
                    n = only(first)?;
                    continue;
                }
                if first.kind() != "string_content" {
                    return Some(());
                }
                let Some((scheme, host)) = text(first, bytes).split_once("://") else {
                    return allow_path.then_some(());
                };
                if !scheme.eq_ignore_ascii_case("https") && !scheme.eq_ignore_ascii_case("http") {
                    return None;
                }
                return (host.contains(['/', '?']) || !credentials).then_some(());
            }
            _ => return Some(()),
        }
    }
    None
}

fn uri<'t>(mut n: Node<'t>, bytes: &[u8], bindings: &Bindings<'_>) -> Option<Node<'t>> {
    for _ in 0..12 {
        if let Some(rhs) = bindings.initializer(n) {
            n = rhs;
            continue;
        }
        // Net::HTTP.get takes a URI object in its one-argument form.
        if n.kind() == "identifier" {
            return Some(n);
        }
        let site = call(n, bytes)?;
        if n.kind() == "call"
            && n.child_by_field_name("block").is_none()
            && !has(n, "&.")
            && bindings.names.builtin("URI")
            && (site.receiver.is_none() && site.leaf == "URI"
                || receiver(&site, bytes) == Some("URI") && site.leaf == "parse")
        {
            let value = only(site.args)?;
            http_url(value, bytes, bindings, false)?;
            return Some(value);
        }
        return None;
    }
    None
}

// A caller may construct the URI and pass it directly to a GET helper.
pub(super) fn argument(n: Node<'_>, bytes: &[u8], bindings: &Bindings<'_>) -> Option<Input> {
    // The callee may parse the URL itself. Keep ordinary path arguments
    // available for file helpers, but reject an explicit foreign scheme.
    let value = uri(n, bytes, bindings).unwrap_or(n);
    http_url(value, bytes, bindings, true)?;
    input(value, bytes, bindings)
}

fn finder<'t>(method: &str, arg: Node<'t>, bytes: &[u8]) -> Option<Node<'t>> {
    match method {
        "find" => Some(arg),
        "find_by" | "find_by!" => {
            let pair = if arg.kind() == "hash" {
                only(arg)?
            } else {
                arg
            };
            if pair.kind() != "pair" {
                return None;
            }
            let key = pair.child_by_field_name("key")?;
            match (key.kind(), text(key, bytes)) {
                ("hash_key_symbol", "id") | ("simple_symbol", ":id") => {
                    pair.child_by_field_name("value")
                }
                _ => None,
            }
        }
        _ => None,
    }
}

pub(super) fn classify(
    n: Node<'_>,
    bytes: &[u8],
    bindings: &Bindings<'_>,
) -> Option<(Kind, Input)> {
    if n.kind() != "call" || n.child_by_field_name("block").is_some() || has(n, "&.") {
        return None;
    }
    let site = call(n, bytes)?;
    let target = receiver(&site, bytes)?;
    let (kind, value) = match (target, site.leaf) {
        ("File", "read" | "binread") if bindings.names.builtin("File") => {
            (Kind::RubyFile, only(site.args)?)
        }
        ("Net::HTTP", "get" | "get_response") if bindings.names.builtin("Net") => {
            let values = args(site.args)?;
            let value = match values.as_slice() {
                [address] => uri(*address, bytes, bindings)?,
                // Keep the literal-host overload separate from URI + headers.
                [host, path]
                    if host.kind() == "string"
                        && only(*host).is_some_and(|node| {
                            node.kind() == "string_content"
                                && text(node, bytes)
                                    .bytes()
                                    .all(|b| b.is_ascii_alphanumeric() || b".-".contains(&b))
                        }) =>
                {
                    *path
                }
                _ => return None,
            };
            (Kind::RubyHttp, value)
        }
        (name, "find" | "find_by" | "find_by!") if bindings.names.active_record_model(name) => {
            (Kind::RubyQuery, finder(site.leaf, only(site.args)?, bytes)?)
        }
        _ => return None,
    };
    Some((kind, input(value, bytes, bindings)?))
}
