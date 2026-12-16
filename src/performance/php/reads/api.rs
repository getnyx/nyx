//! Resolve the stream or PDO operation before using an argument as evidence.
use super::*;
use io::sql::Parameters;

fn literal<'a>(node: Node<'_>, bytes: &'a [u8]) -> Option<&'a str> {
    let quote = match node.kind() {
        "string" => '\'',
        "encapsed_string" => '"',
        _ => return None,
    };
    if children(node).any(|n| n.kind() != "string_content") {
        return None;
    }
    text(node, bytes).strip_prefix(quote)?.strip_suffix(quote)
}

// A variable alone might select any PHP stream wrapper. Require a scheme
// or a directory separator before the first dynamic part of the path.
fn stream(mut node: Node<'_>, bytes: &[u8], bindings: &Bindings<'_>) -> Option<Kind> {
    for _ in 0..16 {
        node = peel(node);
        match node.kind() {
            "variable_name" => node = bindings.initializer(node)?,
            "binary_expression" if has(node, ".") => node = node.child_by_field_name("left")?,
            "name" if text(node, bytes).eq_ignore_ascii_case("__DIR__") => {
                return Some(Kind::PhpFile);
            }
            "string" | "encapsed_string" => {
                let first = children(node).next()?;
                if first.kind() != "string_content" {
                    return None;
                }
                let prefix = text(first, bytes);
                if let Some((scheme, _)) = prefix.split_once("://")
                    && (scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("https"))
                {
                    return Some(Kind::PhpHttp);
                }
                let (directory, _) = prefix.split_once('/')?;
                return (!directory.contains([':', '\\'])).then_some(Kind::PhpFile);
            }
            _ => return None,
        }
    }
    None
}

/// Follow only expressions that preserve a dependency on an item or
/// formal. Arbitrary calls, casts and dynamic variables can discard it.
pub(super) fn input(
    node: Node<'_>,
    bytes: &[u8],
    bindings: &Bindings<'_>,
    forwarding: Option<Node<'_>>,
) -> Option<Input> {
    let mut result = Input::default();
    let mut pending = vec![node];
    for _ in 0..96 {
        let Some(next) = pending.pop() else {
            return Some(result);
        };
        let n = peel(next);
        match n.kind() {
            "variable_name" => {
                // Project resolution rejects by-reference formals at this
                // forwarding site. Other calls may replace the variable.
                if forwarding.map_or_else(
                    || bindings.exposed(n),
                    |site| bindings.exposed_elsewhere(n, site),
                ) {
                    return None;
                }
                if let Some(rhs) = bindings.initializer(n) {
                    pending.push(rhs);
                } else {
                    match bindings.value(n) {
                        Value::Param(i) => result.params |= 1u32.checked_shl(i)?,
                        Value::Item(i) => result.items |= 1u64.checked_shl(i.into())?,
                        _ => return None,
                    }
                }
            }
            "subscript_expression" if n.named_child_count() == 2 => pending.extend(children(n)),
            "binary_expression" if has(n, ".") => pending.extend(children(n)),
            "encapsed_string" | "string" if n.named_child_count() <= 96 => {
                pending.extend(children(n));
            }
            // URL fragments are not sent with a request.
            "string_content" if !text(n, bytes).contains('#') => {}
            "name" if text(n, bytes).eq_ignore_ascii_case("__DIR__") => {}
            "integer" | "float" | "boolean" | "null" => {}
            "function_call_expression"
                if bindings.builtin(n, "rawurlencode") || bindings.builtin(n, "urlencode") =>
            {
                let values = args(call(n, bytes)?.args)?;
                let [value] = values.as_slice() else {
                    return None;
                };
                pending.push(*value);
            }
            _ => return None,
        }
    }
    None
}

fn pdo(mut receiver: Node<'_>, bindings: &Bindings<'_>) -> bool {
    for _ in 0..12 {
        if bindings.exposed(receiver) {
            return false;
        }
        match bindings.initializer(receiver) {
            Some(alias) if alias.kind() == "variable_name" => receiver = alias,
            _ => return bindings.pdo(receiver),
        }
    }
    false
}

fn query(
    receiver: Node<'_>,
    values: Node<'_>,
    bytes: &[u8],
    bindings: &Bindings<'_>,
) -> Option<Input> {
    let mut prepare = peel(receiver);
    if prepare.kind() == "variable_name" {
        if bindings.exposed(prepare) {
            return None;
        }
        prepare = peel(bindings.initializer(prepare)?);
    }
    let stmt = call(prepare, bytes)?;
    if prepare.kind() != "member_call_expression"
        || stmt.function.kind() != "name"
        || has(prepare, "{")
        || !stmt.leaf.eq_ignore_ascii_case("prepare")
        || !pdo(peel(stmt.receiver?), bindings)
        || values.kind() != "array_creation_expression"
        || values.named_child_count() > MAX_ARGUMENTS
    {
        return None;
    }
    let sql = args(stmt.args)?;
    let [sql] = sql.as_slice() else { return None };
    let mut sql = peel(*sql);
    if sql.kind() == "variable_name" {
        if bindings.exposed(sql) {
            return None;
        }
        sql = peel(bindings.initializer(sql)?);
    }
    let mut parameters = io::sql::pdo_lookup(literal(sql, bytes)?)?;
    let mut result = Input::default();
    for item in children(values) {
        let mut parts = children(item);
        match &mut parameters {
            Parameters::Positional(remaining) => *remaining = remaining.checked_sub(1)?,
            Parameters::Named(names) => {
                let key = literal(peel(parts.next()?), bytes)?;
                if !names.remove(key.strip_prefix(':').unwrap_or(key)) {
                    return None;
                }
            }
        }
        let value = input(parts.next()?, bytes, bindings, None)?;
        if parts.next().is_some() {
            return None;
        }
        result.items |= value.items;
        result.params |= value.params;
    }
    match parameters {
        Parameters::Positional(0) => Some(result),
        Parameters::Named(keys) if keys.is_empty() => Some(result),
        _ => None,
    }
}

pub(super) fn classify(
    node: Node<'_>,
    bytes: &[u8],
    bindings: &Bindings<'_>,
) -> Option<(Kind, Input)> {
    let site = call(node, bytes)?;
    if node.kind() == "member_call_expression"
        && site.function.kind() == "name"
        && !has(node, "{")
        && site.leaf.eq_ignore_ascii_case("execute")
    {
        let values = args(site.args)?;
        let [values] = values.as_slice() else {
            return None;
        };
        let dep = query(site.receiver?, peel(*values), bytes, bindings)?;
        return Some((Kind::PhpQuery, dep));
    }
    if node.kind() != "function_call_expression" || !bindings.builtin(node, "file_get_contents") {
        return None;
    }
    // An explicit context can change the HTTP method or request body.
    let arguments = args(site.args)?;
    let path = match arguments.as_slice() {
        [path] => *path,
        [path, flag] if text(peel(*flag), bytes).eq_ignore_ascii_case("false") => *path,
        _ => return None,
    };
    Some((
        stream(path, bytes, bindings)?,
        input(path, bytes, bindings, None)?,
    ))
}
