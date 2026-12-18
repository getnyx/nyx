//! Constant PostgreSQL queries attached to Nyx's indexed function summaries.

use crate::cfg::BodyCfg;
use crate::rust_resolve::parse_scope_uses;
use crate::summary::{FuncSummary, PostgresQuerySite};
use std::collections::HashMap;

pub(crate) fn attach<'a>(
    bodies: impl Iterator<Item = &'a BodyCfg>,
    tree: &tree_sitter::Tree,
    bytes: &[u8],
    summaries: &mut [FuncSummary],
) {
    let mut by_body = HashMap::new();
    let mut sqlx_shadowing = HashMap::new();
    for body in bodies {
        let Some(key) = body.meta.func_key.as_ref() else {
            continue;
        };
        let (start, end) = body.meta.span;
        let Some(root) = tree.root_node().descendant_for_byte_range(start, end) else {
            continue;
        };
        let mut queries = Vec::new();
        let mut stack = vec![root];
        while let Some(node) = stack.pop() {
            if node != root && matches!(node.kind(), "function_item" | "closure_expression") {
                continue;
            }
            if let Some(query) = query_site(node, bytes, &mut sqlx_shadowing) {
                queries.push(query);
            }
            stack.extend(node.named_children(&mut node.walk()));
        }
        queries.sort_unstable();
        queries.dedup();
        if !queries.is_empty() {
            by_body.insert(
                (
                    key.name.as_str(),
                    key.container.as_str(),
                    key.disambig,
                    key.kind,
                ),
                queries,
            );
        }
    }
    for summary in summaries {
        let key = (
            summary.name.as_str(),
            summary.container.as_str(),
            summary.disambig,
            summary.kind,
        );
        if let Some(queries) = by_body.remove(&key) {
            summary.postgres_queries = queries;
        }
    }
}

fn query_site(
    node: tree_sitter::Node<'_>,
    bytes: &[u8],
    sqlx_shadowing: &mut HashMap<usize, bool>,
) -> Option<PostgresQuerySite> {
    if node.kind() != "call_expression" || node.has_error() {
        return None;
    }
    let callee = node
        .child_by_field_name("function")?
        .utf8_text(bytes)
        .ok()?;
    let (function, database) = explicit_postgres(callee)?;
    if (!function.starts_with("::") || !database.starts_with("::"))
        && local_sqlx_at(node, bytes, sqlx_shadowing)
    {
        return None;
    }
    let args = node.child_by_field_name("arguments")?;
    let literal = args
        .named_children(&mut args.walk())
        .find(|arg| !arg.is_extra())?;
    let sql = literal_sql(literal, bytes)?;
    let point = literal.start_position();
    Some(PostgresQuerySite {
        line: point.row + 1,
        col: point.column + 1,
        sql: sql.to_owned(),
    })
}

pub(crate) fn literal_sql<'a>(literal: tree_sitter::Node<'_>, bytes: &'a [u8]) -> Option<&'a str> {
    if !matches!(literal.kind(), "string_literal" | "raw_string_literal") {
        return None;
    }
    let text = literal.utf8_text(bytes).ok()?;
    let sql = text.get(text.find('"')? + 1..text.rfind('"')?)?;
    // Interpreted literals with escapes need language-level decoding.
    if sql.len() > 64 * 1024 || (literal.kind() == "string_literal" && sql.contains('\\')) {
        return None;
    }
    Some(sql)
}

fn explicit_postgres(callee: &str) -> Option<(&str, &str)> {
    let (name, generics) = callee.split_once("::<")?;
    if !matches!(
        name.trim_start_matches("::"),
        "sqlx::query" | "sqlx::query_as" | "sqlx::query_scalar"
    ) {
        return None;
    }
    let first = generics.split([',', '>']).next().unwrap_or_default().trim();
    matches!(first, "sqlx::Postgres" | "::sqlx::Postgres").then_some((name, first))
}

fn local_sqlx_at(
    mut node: tree_sitter::Node<'_>,
    bytes: &[u8],
    shadowing: &mut HashMap<usize, bool>,
) -> bool {
    while let Some(parent) = node.parent() {
        let module = parent.kind() == "declaration_list"
            && parent
                .parent()
                .is_some_and(|item| item.kind() == "mod_item");
        if (module || matches!(parent.kind(), "source_file" | "block"))
            && *shadowing
                .entry(parent.id())
                .or_insert_with(|| declares_local_sqlx(parent, bytes))
        {
            return true;
        }
        if module {
            break;
        }
        node = parent;
    }
    false
}

fn declares_local_sqlx(scope: tree_sitter::Node<'_>, bytes: &[u8]) -> bool {
    let imports = parse_scope_uses(bytes, scope);
    if ["sqlx", "r#sqlx"]
        .into_iter()
        .any(|name| imports.aliases.get(name).is_some_and(|path| path != "sqlx"))
    {
        return true;
    }
    scope.named_children(&mut scope.walk()).any(|item| {
        let name = match item.kind() {
            "mod_item" | "struct_item" | "enum_item" | "trait_item" | "type_item"
            | "union_item" => item.child_by_field_name("name"),
            "extern_crate_declaration" => item.child_by_field_name("alias"),
            _ => None,
        };
        name.is_some_and(|name| matches!(name.utf8_text(bytes), Ok("sqlx" | "r#sqlx")))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uses_only_the_explicit_postgres_type_argument() {
        assert!(explicit_postgres("sqlx::query::<sqlx::Postgres>").is_some());
        assert!(explicit_postgres("::sqlx::query_as::<::sqlx::Postgres, (i64,)>").is_some());
        for unrelated in [
            "sqlx::query",
            "sqlx::query::<sqlx::Sqlite>",
            "sqlx::query_as::<_, sqlx::Postgres>",
            "fake::query::<sqlx::Postgres>",
        ] {
            assert!(explicit_postgres(unrelated).is_none(), "{unrelated}");
        }
    }

    #[test]
    fn attaches_nested_sqlx_calls_to_nyx_function_summaries() {
        let path = std::path::Path::new("orders.rs");
        let source = br#"
async fn fetch(pool: &sqlx::PgPool, id: i64) {
    let orders = sqlx::query::<sqlx::Postgres>("SELECT id FROM orders WHERE id = $1")
        .bind(id)
        .fetch_all(pool).await;
}
"#;
        let mut cfg = crate::utils::Config::default();
        let extract = |cfg: &crate::utils::Config| {
            crate::ast::extract_summaries_from_bytes_with_root(source, path, cfg, None)
                .unwrap()
                .into_iter()
                .find(|summary| summary.name == "fetch")
                .unwrap()
                .postgres_queries
        };
        assert!(extract(&cfg).is_empty());
        cfg.advisory.database = true;
        let sites = extract(&cfg);
        assert_eq!(sites.len(), 1, "{sites:?}");
        assert_eq!(sites[0].line, 3);
        assert!(sites[0].sql.ends_with("id = $1"));
    }

    #[test]
    fn qualified_sqlx_calls_respect_local_modules_and_import_aliases() {
        let path = std::path::Path::new("orders.rs");
        let source = br#"
mod sqlx {
    pub struct Postgres;
    pub fn query<T>(_: &str) {}
}
fn shadowed_module() {
    sqlx::query::<sqlx::Postgres>("SELECT 1");
    ::sqlx::query::<sqlx::Postgres>("SELECT 2");
    sqlx::query::<::sqlx::Postgres>("SELECT 3");
    ::sqlx::query::<::sqlx::Postgres>("SELECT 4");
}
mod app {
    fn shadowed_import() {
        use crate::sqlx as sqlx;
        sqlx::query::<sqlx::Postgres>("SELECT 5");
    }
    fn external() {
        sqlx::query::<sqlx::Postgres>("SELECT 6");
    }
}
"#;
        let mut cfg = crate::utils::Config::default();
        cfg.advisory.database = true;
        let mut queries: Vec<_> =
            crate::ast::extract_summaries_from_bytes_with_root(source, path, &cfg, None)
                .unwrap()
                .into_iter()
                .flat_map(|summary| summary.postgres_queries)
                .map(|site| site.sql)
                .collect();
        queries.sort_unstable();
        assert_eq!(queries, ["SELECT 4", "SELECT 6"]);
    }
}
