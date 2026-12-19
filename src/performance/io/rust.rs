//! Follow a request back from its execution site to its typed client or
//! query constructor. A builder alone does not issue a request.
use super::*;
use crate::advisory::{rust_memory::local_binding, sql_calls::literal_sql};

pub(super) fn classify<'t>(c: &Site<'_, 't>) -> Option<Read<'t>> {
    let f = call(c.node, c.bytes)?;
    match (f.receiver, f.leaf) {
        (Some(builder), "send") if children(f.args).next().is_none() => request(c, builder),
        (Some(builder), "fetch_one" | "fetch_optional" | "fetch_all") if awaited(c.node) => {
            // The executor argument is not a query input.
            only(f.args)?;
            query(c, builder)
        }
        (Some(conn), "query_row" | "query_row_and_then") => {
            let mut args = children(f.args);
            let sql = literal_sql(peel(args.next()?), c.bytes)?;
            let params = args.next()?;
            args.next()?; // Row mapping callback.
            if args.next().is_some()
                || receiver_type(c, conn)? != "rusqlite::Connection"
                || !sql::point_read(sql)
            {
                return None;
            }
            Some(Read {
                kind: Kind::RustQuery,
                inputs: vec![params],
            })
        }
        (None, leaf) if leaf == "get" || f.function.kind() == "identifier" => {
            let url = only(f.args)?;
            match c.rust_path(f.function, c.text(f.function))?.as_str() {
                "reqwest::blocking::get" => {}
                "reqwest::get" if awaited(c.node) => {}
                _ => return None,
            }
            Some(Read {
                kind: Kind::RustHttp,
                inputs: vec![url],
            })
        }
        _ => None,
    }
}

pub(super) fn async_file<'t>(c: &Site<'_, 't>) -> Option<Read<'t>> {
    if !async_work::awaited(c.node) {
        return None;
    }
    let f = call(c.node, c.bytes)?;
    if f.receiver.is_some() {
        return None;
    }
    let path = c.rust_path(f.function, c.text(f.function))?;
    let (module, name) = path.rsplit_once("::")?;
    if !matches!(module, "tokio::fs" | "async_std::fs")
        || !matches!(
            name,
            "read"
                | "read_to_string"
                | "metadata"
                | "symlink_metadata"
                | "read_link"
                | "canonicalize"
        )
    {
        return None;
    }
    Some(Read {
        kind: Kind::RustFile,
        inputs: vec![only(f.args)?],
    })
}

fn only(args: Node<'_>) -> Option<Node<'_>> {
    let mut args = children(args);
    let arg = args.next()?;
    args.next().is_none().then_some(arg)
}

fn awaited(node: Node<'_>) -> bool {
    std::iter::successors(node.parent(), Node::parent)
        .find(|n| n.kind() != "parenthesized_expression")
        .is_some_and(|n| n.kind() == "await_expression")
}

fn request<'t>(c: &Site<'_, 't>, mut builder: Node<'t>) -> Option<Read<'t>> {
    let mut inputs = Vec::new();
    loop {
        let step = call(peel(builder), c.bytes)?;
        builder = step.receiver?;
        match step.leaf {
            "get" => {
                match receiver_type(c, builder)?.as_str() {
                    "reqwest::blocking::Client" => {}
                    "reqwest::Client" if awaited(c.node) => {}
                    _ => return None,
                }
                inputs.push(only(step.args)?);
                break;
            }
            "query" => inputs.push(only(step.args)?),
            // A changing timeout or header does not imply a different key.
            "timeout" | "header" | "headers" | "basic_auth" | "bearer_auth" => {}
            _ => return None,
        }
    }
    inputs.reverse();
    Some(Read {
        kind: Kind::RustHttp,
        inputs,
    })
}

fn query<'t>(c: &Site<'_, 't>, mut builder: Node<'t>) -> Option<Read<'t>> {
    let mut inputs = Vec::new();
    loop {
        let step = call(peel(builder), c.bytes)?;
        if let Some(previous) = step.receiver {
            if step.leaf != "bind" {
                return None;
            }
            inputs.push(only(step.args)?);
            builder = previous;
            continue;
        }
        if !matches!(
            c.rust_path(step.function, c.text(step.function))?.as_str(),
            "sqlx::query" | "sqlx::query_as" | "sqlx::query_scalar"
        ) {
            return None;
        }
        let sql = literal_sql(peel(only(step.args)?), c.bytes)?;
        if !matches!(sql::parameters(sql)?, sql::Parameters::Positional(count) if count == inputs.len())
        {
            return None;
        }
        inputs.reverse();
        return Some(Read {
            kind: Kind::RustQuery,
            inputs,
        });
    }
}

/// Resolve types at the declaration, since the call can be in an inner
/// scope with different imports. Bound the number of local aliases followed.
fn receiver_type<'t>(c: &Site<'_, 't>, mut node: Node<'t>) -> Option<String> {
    for _ in 0..8 {
        node = peel(node);
        match node.kind() {
            "identifier" => {
                let decl = local_binding(c.bytes, node)?;
                if let Some(mut ty) = decl.child_by_field_name("type") {
                    while ty.kind() == "reference_type" {
                        ty = ty.child_by_field_name("type")?;
                    }
                    return c.rust_path(ty, c.text(ty));
                }
                node = decl.child_by_field_name("value")?;
            }
            "try_expression" => node = only(node)?,
            "call_expression" => {
                let f = call(node, c.bytes)?;
                if matches!(f.leaf, "unwrap" | "expect") {
                    node = f.receiver?;
                    continue;
                }
                let ty = f.function.child_by_field_name("path")?;
                let path = c.rust_path(ty, c.text(ty))?;
                return matches!(
                    (path.as_str(), f.leaf),
                    (
                        "reqwest::Client" | "reqwest::blocking::Client",
                        "new" | "default"
                    ) | (
                        "rusqlite::Connection",
                        "open" | "open_in_memory" | "open_with_flags"
                    )
                )
                .then_some(path);
            }
            _ => return None,
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn inputs(source: &str) -> Vec<(usize, Vec<&str>)> {
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_rust::LANGUAGE.into())
            .unwrap();
        let tree = parser.parse(source, None).unwrap();
        let root = tree.root_node();
        assert!(!root.has_error());
        let bytes = source.as_bytes();
        let types = RefCell::new(TypeScope::new(bytes, Path::new("sample.rs")));
        let imports = Imports::default();
        let mut pending = vec![root];
        let mut result = Vec::new();
        while let Some(node) = pending.pop() {
            pending.extend(children(node));
            if node.kind() == "call_expression"
                && let Some(read) = classify(&Site {
                    node,
                    function: root,
                    bytes,
                    imports: &imports,
                    python: None,
                    rust_path: &|at, raw| types.borrow_mut().path(at, raw),
                })
            {
                result.push((
                    node.start_position().row + 1,
                    read.inputs.into_iter().map(|n| text(n, bytes)).collect(),
                ));
            }
        }
        result.sort();
        result
    }

    #[test]
    fn only_executed_requests_supply_urls_and_query_parameters() {
        let source = r#"use reqwest::{blocking::Client as Http, get as download};
async fn run(client: &Http, url: &str) {
    client.get(url).query(&params).header("id", value).send();
    (download(url)).await;
    let client = reqwest::Client::new();
    client.get(url).send().await;
    client.get(url);
    client.get(url).send();
    client.post(url).send().await;
    download(url);
    let download = custom;
    download(url).await;
    for client in mocks { client.get(url).send().await; }
    { use crate::mock as reqwest; reqwest::blocking::get(url); }
}"#;
        assert_eq!(
            inputs(source),
            [
                (3, vec!["url", "&params"]),
                (4, vec!["url"]),
                (6, vec!["url"])
            ]
        );
    }

    #[test]
    fn only_executed_selects_supply_binds() {
        let source = r#"use sqlx::query_as as rows;
async fn run(db: &rusqlite::Connection, pool: &sqlx::PgPool) {
    rows::<_, User>("SELECT * FROM users WHERE id = $1 AND org = $2").bind(id).bind(org).fetch_all(pool).await;
    db.query_row("SELECT x FROM t WHERE id = ?1", [id], |r| r.get(0));
    sqlx::query("SELECT x FROM t WHERE id = $1").bind(id).fetch_one(pool);
    sqlx::query("SELECT x FROM t WHERE id = $1").bind(id).bind(other).fetch_one(pool).await;
    sqlx::query("SELECT x FROM t WHERE id = ANY($1)").bind(ids).fetch_all(pool).await;
    sqlx::query("DELETE FROM t WHERE id = $1 RETURNING id").bind(id).fetch_one(pool).await;
    let db = Custom;
    db.query_row("SELECT x FROM t WHERE id = ?1", [id], |r| r.get(0));
}"#;
        assert_eq!(inputs(source), [(3, vec!["id", "org"]), (4, vec!["[id]"])]);
    }

    #[test]
    fn absolute_crate_paths_bypass_local_modules() {
        let source = r#"mod reqwest {}
mod sqlx {}
async fn run(client: &reqwest::Client, url: &str) {
    reqwest::blocking::get(url);
    client.get(url).send().await;
    sqlx::query("SELECT id FROM t WHERE id = $1").bind(id).fetch_one(pool).await;
    ::reqwest::blocking::get(url);
    ::sqlx::query("SELECT id FROM t WHERE id = $1").bind(id).fetch_one(pool).await;
}"#;
        assert_eq!(inputs(source), [(7, vec!["url"]), (8, vec!["id"])]);
    }
}
