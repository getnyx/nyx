//! Statement-local query costs. Keep engine-specific DDL out of the
//! PostgreSQL migration history when a file declares a different dialect.
use super::{Confidence, Diag, diagnostic};
use sqlparser::{
    ast::{
        Expr, FunctionArguments, LimitClause, OrderByKind, SetExpr, Spanned, Statement,
        TopQuantity, Value,
    },
    dialect::{Dialect, GenericDialect, MsSqlDialect, MySqlDialect, SQLiteDialect},
    parser::Parser,
};
use std::path::Path;

pub(super) const OFFSET: &str = "sql.query.deep_offset";
pub(super) const RANDOM: &str = "sql.query.random_order";

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Engine {
    MySql,
    Sqlite,
    SqlServer,
    Unspecified,
}

impl Engine {
    pub(super) fn for_path(path: &Path) -> Option<Self> {
        if !path.extension()?.eq_ignore_ascii_case("sql") {
            return None;
        }
        let stem = path.file_stem()?.to_str()?;
        Some(
            match stem.rsplit('.').next()?.to_ascii_lowercase().as_str() {
                "mysql" | "mariadb" => Self::MySql,
                "sqlite" | "sqlite3" => Self::Sqlite,
                "mssql" | "sqlserver" => Self::SqlServer,
                _ => Self::Unspecified,
            },
        )
    }

    fn dialect(self) -> &'static dyn Dialect {
        match self {
            Self::MySql => &MySqlDialect {},
            Self::Sqlite => &SQLiteDialect {},
            Self::SqlServer => &MsSqlDialect {},
            Self::Unspecified => &GenericDialect {},
        }
    }

    fn random_order(self, expr: &Expr) -> bool {
        let Expr::Function(call) = expr else {
            return false;
        };
        let [name] = call.name.0.as_slice() else {
            return false;
        };
        let Some(name) = name.as_ident().filter(|name| name.quote_style.is_none()) else {
            return false;
        };
        let expected = match self {
            Self::MySql => "rand",
            Self::SqlServer => "newid",
            Self::Sqlite | Self::Unspecified => "random",
        };
        name.value.eq_ignore_ascii_case(expected)
            && matches!(&call.args, FunctionArguments::List(list) if list.args.is_empty() && list.clauses.is_empty())
            && call.over.is_none()
            && call.filter.is_none()
    }
}

fn integer(expr: &Expr) -> Option<u64> {
    let Expr::Value(value) = expr else {
        return None;
    };
    let Value::Number(number, _) = &value.value else {
        return None;
    };
    number.parse().ok()
}

pub(super) fn scan(path: &Path, engine: Engine, bytes: &[u8]) -> Vec<Diag> {
    let Ok(source) = std::str::from_utf8(bytes) else {
        return vec![];
    };
    // Avoid a second parse of schema dumps and migrations with no pagination.
    if engine != Engine::SqlServer
        && !bytes
            .windows(5)
            .any(|w| w.eq_ignore_ascii_case(b"limit") || w.eq_ignore_ascii_case(b"fetch"))
    {
        return vec![];
    }
    let Ok(statements) = Parser::new(engine.dialect())
        .with_recursion_limit(64)
        .try_with_sql(source)
        .and_then(|mut parser| parser.parse_statements())
    else {
        return vec![];
    };

    let mut hits = Vec::new();
    for statement in statements {
        let Statement::Query(query) = statement else {
            continue;
        };
        let SetExpr::Select(select) = query.body.as_ref() else {
            continue;
        };
        if select.from.is_empty() {
            continue;
        }

        let (offset, limit) = match &query.limit_clause {
            Some(LimitClause::LimitOffset { limit, offset, .. }) => {
                (offset.as_ref().map(|o| &o.value), limit.as_ref())
            }
            Some(LimitClause::OffsetCommaLimit { offset, limit }) => (Some(offset), Some(limit)),
            None => (None, None),
        };
        if query
            .fetch
            .as_ref()
            .is_some_and(|fetch| fetch.with_ties || fetch.percent)
        {
            continue;
        }
        let limit = limit.or_else(|| query.fetch.as_ref()?.quantity.as_ref());
        let top = select.top.as_ref().and_then(|top| {
            if engine != Engine::SqlServer || top.percent || top.with_ties {
                return None;
            }
            match top.quantity.as_ref()? {
                TopQuantity::Constant(n) => Some(*n),
                TopQuantity::Expr(expr) => integer(expr),
            }
        });
        let Some(page_size) = limit.and_then(integer).or(top).filter(|n| *n > 0) else {
            continue;
        };
        let mut emit = |expr: &Expr, rule, message: String, review: &str| {
            let pos = expr.span().start;
            let mut hit = diagnostic(
                path,
                pos.line.max(1) as usize,
                pos.column.max(1) as usize,
                rule,
                Confidence::Medium,
                message,
            );
            hit.labels.push(("Review".into(), review.into()));
            hits.push(hit);
        };
        if let Some(order) = &query.order_by
            && let OrderByKind::Expressions(items) = &order.kind
            && let Some(first) = items.first()
            && engine.random_order(&first.expr)
        {
            emit(&first.expr, RANDOM, "Random ordering can assign a sort key to every qualifying row before returning the requested sample.".into(),
                "Inspect the query plan. If this operation is frequent, compare a sampling method that preserves the required distribution.");
        }
        if let Some(offset) = offset
            && let Some(count) = integer(offset)
            && count >= 10_000
        {
            emit(
                offset,
                OFFSET,
                format!(
                    "The query skips {count} rows to return at most {page_size}. A deep page can require reading earlier rows again."
                ),
                "For sequential pages, compare an indexed seek from the last row of a stable, unique ordering. Keep offset pagination if arbitrary page access is required.",
            );
        }
    }
    hits
}

#[cfg(test)]
mod tests {
    use super::*;
    fn review(name: &str, sql: &str) -> Vec<Diag> {
        let path = Path::new(name);
        scan(path, Engine::for_path(path).unwrap(), sql.as_bytes())
    }

    #[test]
    fn pagination_dialects_and_positions() {
        for (name, text) in [
            ("run.sql", "LIMIT 20 OFFSET 10000"),
            ("run.sqlite.sql", "LIMIT 20 OFFSET 10000"),
            ("run.MySQL.SQL", "LIMIT 10000, 20"),
            ("run.mssql.sql", "OFFSET 10000 ROWS FETCH NEXT 20 ROWS ONLY"),
        ] {
            let hits = review(name, &format!("SELECT * FROM orders ORDER BY id\n{text};"));
            assert_eq!(hits.len(), 1, "{name}");
            assert_eq!(
                (&*hits[0].id, hits[0].line, hits[0].col),
                (OFFSET, 2, text.find("10000").unwrap() + 1)
            );
        }
    }

    #[test]
    fn sql_server_top_samples() {
        for page in ["10", "(10)"] {
            assert_eq!(
                review(
                    "run.mssql.sql",
                    &format!("SELECT TOP {page} id FROM t ORDER BY NEWID()")
                )[0]
                .id,
                RANDOM
            );
        }
        for page in ["0", "10 PERCENT", "10 WITH TIES"] {
            assert!(
                review(
                    "run.mssql.sql",
                    &format!("SELECT TOP {page} id FROM t ORDER BY NEWID()")
                )
                .is_empty()
            );
        }
    }

    #[test]
    fn random_order_requires_a_leading_unqualified_call() {
        for (name, call) in [
            ("run.sql", "random()"),
            ("run.sqlite.sql", "RANDOM()"),
            ("run.mysql.sql", "rand()"),
        ] {
            let hits = review(
                name,
                &format!("SELECT id FROM items\nORDER BY {call} LIMIT 10;"),
            );
            assert_eq!(hits.len(), 1);
            assert_eq!((&*hits[0].id, hits[0].line, hits[0].col), (RANDOM, 2, 10));
        }
        for tail in [
            "ORDER BY random() LIMIT 0",
            "ORDER BY id, random() LIMIT 8",
            "ORDER BY app.random() LIMIT 8",
            "ORDER BY random(1) LIMIT 8",
            "ORDER BY id LIMIT 5 OFFSET 9999",
            "ORDER BY id LIMIT ? OFFSET ?",
            "WHERE name = 'ORDER BY random() LIMIT 1' -- OFFSET 50000",
        ] {
            assert!(
                review("run.sql", &format!("SELECT id FROM items {tail}")).is_empty(),
                "{tail}"
            );
        }
    }
}
