//! Prove the API from an imported or qualified type before tracing its
//! inputs. In particular, neither send nor get alone identifies an API.
use super::*;

fn typed(node: Node<'_>, bindings: &Bindings<'_>, ty: &str) -> bool {
    node.kind() == "identifier"
        && bindings.unchanged(node)
        && bindings
            .declared_type(node)
            .is_some_and(|t| bindings.is_type(t, ty))
}

fn http_client(mut receiver: Node<'_>, bytes: &[u8], bindings: &Bindings<'_>) -> Option<()> {
    const CLIENT: &str = "java.net.http.HttpClient";
    for _ in 0..8 {
        receiver = peel(receiver);
        if typed(receiver, bindings, CLIENT) {
            return Some(());
        }
        if receiver.kind() == "identifier" {
            receiver = bindings.initializer(receiver)?;
            continue;
        }
        let mut site = call(receiver, bytes)?;
        if site.leaf == "build" && children(site.args).next().is_none() {
            site = call(peel(site.receiver?), bytes)?;
            if site.leaf != "newBuilder" {
                return None;
            }
        } else if site.leaf != "newHttpClient" {
            return None;
        }
        return (children(site.args).next().is_none() && bindings.is_type(site.receiver?, CLIENT))
            .then_some(());
    }
    None
}

// Only a completed GET, including the builder's default method. A request
// body, headers, timeouts and the response handler do not select the URL.
fn request_uri<'t>(mut node: Node<'t>, bytes: &[u8], bindings: &Bindings<'_>) -> Option<Node<'t>> {
    for _ in 0..8 {
        node = peel(node);
        if node.kind() != "identifier" {
            break;
        }
        node = bindings.initializer(node)?;
    }
    let build = call(peel(node), bytes)?;
    if build.leaf != "build" || children(build.args).next().is_some() {
        return None;
    }
    let mut receiver = build.receiver?;
    let mut uri = None;
    for _ in 0..12 {
        let step = call(peel(receiver), bytes)?;
        receiver = step.receiver?;
        match (step.leaf, children(step.args).count()) {
            ("newBuilder", n @ 0..=1)
                if bindings.is_type(receiver, "java.net.http.HttpRequest") =>
            {
                return if n == 1 {
                    uri.or_else(|| only(step.args))
                } else {
                    uri
                };
            }
            // Traverse from build() to newBuilder(), so the last uri wins.
            ("uri", 1) => {
                uri.get_or_insert(only(step.args)?);
            }
            ("GET", 0) | ("header" | "setHeader", 2) | ("timeout" | "version", 1) => {}
            _ => return None,
        }
    }
    None
}

pub(super) fn classify(
    node: Node<'_>,
    site: &Call<'_, '_>,
    bytes: &[u8],
    bindings: &Bindings<'_>,
) -> Option<(Kind, Input)> {
    let receiver = peel(site.receiver?);
    let mut args = children(site.args);
    let (kind, key) = match (site.leaf, children(site.args).count()) {
        ("readAllBytes" | "size" | "getLastModifiedTime", 1)
        | ("readString" | "readAllLines", 1 | 2)
            if bindings.is_type(receiver, "java.nio.file.Files") =>
        {
            (Kind::JavaFile, args.next()?)
        }
        ("send", 2) => {
            http_client(receiver, bytes, bindings)?;
            (Kind::JavaHttp, request_uri(args.next()?, bytes, bindings)?)
        }
        ("executeQuery", 0) => {
            let statement = call(peel(bindings.initializer(receiver)?), bytes)?;
            if statement.leaf != "prepareStatement"
                || !typed(peel(statement.receiver?), bindings, "java.sql.Connection")
            {
                return None;
            }
            let mut sql = peel(only(statement.args)?);
            if sql.kind() == "identifier" {
                sql = peel(bindings.initializer(sql)?);
            }
            let raw = text(sql, bytes);
            if sql.kind() != "string_literal" || raw.contains('\\') {
                return None;
            }
            let count = io::sql::jdbc_lookup(raw.strip_prefix('"')?.strip_suffix('"')?)?;
            let input = jdbc_inputs(node, receiver, count, bytes, bindings)?;
            return Some((Kind::JavaQuery, input));
        }
        _ => return None,
    };
    Some((kind, input(key, bytes, bindings).unwrap_or_default()))
}

// Require a complete, consecutive sequence of direct setters on this very
// statement immediately before the execution. Never infer parameter state
// across branches, escapes, clearParameters, or a previous loop iteration.
fn jdbc_inputs(
    mut node: Node<'_>,
    receiver: Node<'_>,
    count: usize,
    bytes: &[u8],
    bindings: &Bindings<'_>,
) -> Option<Input> {
    let decl = bindings.declaration(receiver)?;
    while node.parent()?.kind() != "block" {
        let parent = node.parent()?;
        match parent.kind() {
            // Any earlier initializer in the same statement could have
            // changed the parameters before this query was executed.
            "resource_specification" if children(parent).next() == Some(node) => {}
            "local_variable_declaration"
                if parent.child_by_field_name("declarator") == Some(node) => {}
            "resource"
            | "try_with_resources_statement"
            | "variable_declarator"
            | "return_statement"
            | "expression_statement"
            | "parenthesized_expression" => {}
            "method_invocation" if parent.child_by_field_name("object") == Some(node) => {}
            _ => return None,
        }
        node = parent;
    }
    let mut positions = 0u32;
    let mut result = Input::default();
    for _ in 0..count {
        node = std::iter::successors(node.prev_named_sibling(), Node::prev_named_sibling)
            .find(|part| !part.is_extra())?;
        if node.kind() != "expression_statement" {
            return None;
        }
        let setter = call(only(node)?, bytes)?;
        let target = peel(setter.receiver?);
        if bindings.declaration(target)? != decl
            || !matches!(
                setter.leaf,
                "setString"
                    | "setNString"
                    | "setInt"
                    | "setLong"
                    | "setShort"
                    | "setByte"
                    | "setBoolean"
                    | "setFloat"
                    | "setDouble"
                    | "setObject"
                    | "setBigDecimal"
                    | "setBytes"
                    | "setDate"
                    | "setTime"
                    | "setTimestamp"
            )
        {
            return None;
        }
        let mut args = children(setter.args);
        let index = text(args.next()?, bytes);
        let position: usize = index.parse().ok()?;
        if index.starts_with('0') || !(1..=count).contains(&position) {
            return None;
        }
        let bit = 1 << (position - 1);
        if positions & bit != 0 {
            return None;
        }
        positions |= bit;
        let dep = input(args.next()?, bytes, bindings)?;
        if args.next().is_some() {
            return None;
        }
        result.items |= dep.items;
        result.params |= dep.params;
    }
    Some(result)
}

// Absolute children replace their base. Only an unescaped, relative
// string literal proves a dependency on the receiver on every platform.
fn relative_literal(arg: Node<'_>, bytes: &[u8]) -> bool {
    let arg = peel(arg);
    arg.kind() == "string_literal"
        && text(arg, bytes)
            .strip_prefix('"')
            .and_then(|s| s.strip_suffix('"'))
            .is_some_and(|s| !s.starts_with('/') && !s.contains([':', '\\', '"']))
}

/// Follow a small set of value-preserving expressions. An arbitrary method
/// could discard its argument, mutate shared state, or read from a cache.
pub(super) fn input(node: Node<'_>, bytes: &[u8], bindings: &Bindings<'_>) -> Option<Input> {
    let mut result = Input::default();
    let mut pending = vec![node];
    for _ in 0..96 {
        let Some(next) = pending.pop() else {
            return Some(result);
        };
        let n = peel(next);
        match n.kind() {
            // A counted loop variable also has an initializer (zero).
            // Resolve its changing item identity before following locals.
            "identifier" => match bindings.value(n) {
                Value::Param(i) => result.params |= 1u32.checked_shl(i)?,
                Value::Item(i) => result.items |= 1u64.checked_shl(i.into())?,
                Value::Local(_) => pending.push(bindings.initializer(n)?),
                Value::Unknown => return None,
            },
            "array_access" => pending.extend(children(n)),
            "binary_expression" if has(n, "+") => pending.extend(children(n)),
            "object_creation_expression"
                if bindings.is_type(n.child_by_field_name("type")?, "java.net.URI") =>
            {
                pending.push(only(n.child_by_field_name("arguments")?)?);
            }
            "method_invocation" => {
                let site = call(n, bytes)?;
                let receiver = peel(site.receiver?);
                match site.leaf {
                    "of" if bindings.is_type(receiver, "java.nio.file.Path") => {}
                    "get" if bindings.is_type(receiver, "java.nio.file.Paths") => {}
                    "create" if bindings.is_type(receiver, "java.net.URI") => {
                        only(site.args)?;
                    }
                    "resolve"
                        if typed(receiver, bindings, "java.nio.file.Path")
                            || typed(receiver, bindings, "java.net.URI") =>
                    {
                        if relative_literal(only(site.args)?, bytes) {
                            pending.push(receiver);
                        }
                    }
                    "get"
                        if typed(receiver, bindings, "java.util.List")
                            || typed(receiver, bindings, "java.util.ArrayList") =>
                    {
                        pending.push(receiver);
                        only(site.args)?;
                    }
                    _ => return None,
                }
                if site.args.named_child_count() > MAX_ARGUMENTS {
                    return None;
                }
                pending.extend(children(site.args));
            }
            "string_literal"
            | "character_literal"
            | "decimal_integer_literal"
            | "true"
            | "false"
            | "null_literal" => {}
            _ => return None,
        }
    }
    None
}
