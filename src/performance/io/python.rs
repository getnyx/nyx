//! Only request URLs, query parameters and actual SQL bind values can
//! carry a per-item key. Other arguments (timeouts, headers, etc.) cannot.

use super::*;
use crate::advisory::{PythonDatabase, PythonReadSites};

pub(super) fn classify<'t>(
    c: &Site<'_, 't>,
    scope: &inputs::Scope<'_, 't>,
    database: bool,
) -> Option<Read<'t>> {
    read(c.python?, c.node, database, |node| {
        scope.bind_container(node)
    })
}

fn read<'t>(
    sites: &dyn PythonReadSites<'t>,
    node: Node<'t>,
    database: bool,
    container: impl FnOnce(Node<'t>) -> Option<Node<'t>>,
) -> Option<Read<'t>> {
    if let Some(inputs) = sites.request(node) {
        return Some(Read {
            kind: Kind::PythonHttp,
            inputs,
        });
    }
    if !database {
        return None;
    }
    let (driver, query, binds) = sites.execute(node)?;
    let parameters = match driver {
        PythonDatabase::Sqlite => sql::parameters(query)?,
        PythonDatabase::Psycopg => sql::psycopg_lookup(query)?,
    };
    let binds = container(binds)?;
    let inputs = match (parameters, binds.kind()) {
        (sql::Parameters::Positional(count), "tuple" | "list") => {
            let values: Vec<_> = children(binds).take(count + 1).collect();
            if values.len() != count || values.iter().any(|v| v.kind() == "list_splat") {
                return None;
            }
            values
        }
        (sql::Parameters::Named(names), "dictionary") => {
            // Drivers ignore surplus dictionary entries. Those values must
            // not turn a fixed lookup into a per-item lookup.
            let mut values = std::collections::BTreeMap::new();
            for (i, pair) in children(binds).enumerate() {
                if i >= 32 || pair.kind() != "pair" {
                    return None;
                }
                let key = sites.literal(pair.child_by_field_name("key")?)?;
                if names.contains(key) {
                    // Python keeps the last value for a duplicate key.
                    values.insert(key, pair.child_by_field_name("value")?);
                }
            }
            if values.len() != names.len() {
                return None;
            }
            values.into_values().collect()
        }
        (sql::Parameters::Positional(_), "identifier" | "attribute" | "subscript")
            if matches!(driver, PythonDatabase::Sqlite) =>
        {
            vec![binds]
        }
        _ => return None,
    };
    Some(Read {
        kind: Kind::PythonQuery,
        inputs,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::advisory::PythonReads;

    fn inputs(source: &str) -> Vec<(usize, Vec<&str>)> {
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_python::LANGUAGE.into())
            .unwrap();
        let tree = parser.parse(source, None).unwrap();
        let root = tree.root_node();
        assert!(!root.has_error());
        let bytes = source.as_bytes();
        let sites = PythonReads::new(root, bytes);
        let mut pending = vec![root];
        let mut result = Vec::new();
        while let Some(site) = pending.pop() {
            pending.extend(children(site));
            if site.kind() == "call"
                && let Some(read) = read(&sites, site, true, Some)
            {
                result.push((
                    site.start_position().row + 1,
                    read.inputs.into_iter().map(|n| text(n, bytes)).collect(),
                ));
            }
        }
        result.sort();
        result
    }

    #[test]
    fn local_aliases_are_scoped_and_typed_receivers_require_imports() {
        let source = r#"from httpx import Client
def read(url, receiver: Client):
    import requests as api
    f = api.head
    f(url)
    receiver.request(method="GET", url=url)
def unknown(url, receiver: other.Client):
    api.get(url)
    receiver.get(url)
def rebound(url, receiver: Client):
    receiver.get = fake
    receiver.get(url)
"#;
        assert_eq!(inputs(source), [(5, vec!["url"]), (6, vec!["url"])]);
    }

    #[test]
    fn resolved_reads_use_only_url_and_params() {
        let source = r#"import requests as r
from requests import get as fetch
from httpx import AsyncClient as Async
async def run(url, opts, timeout):
    fetch(url, timeout=timeout)
    with r.Session() as session:
        session.request('GET', url, opts)
    async with Async(base_url='https://example.org') as client:
        client.get(url)
        await (client.head(url=url, params=opts))
        await client.post(url)
    r.request('PUT', url)
    r.get(url, **opts)
    return (fetch(item) for item in opts)
def shadow(r, url):
    r.get(url)
    fetch(url)
    fetch = other
"#;
        assert_eq!(
            inputs(source),
            [
                (5, vec!["url"]),
                (7, vec!["url", "opts"]),
                (10, vec!["url", "opts"])
            ]
        );
    }

    #[test]
    fn psycopg_rejects_unresolved_custom_or_unconsumed_executions() {
        let source = r#"import psycopg as pg
import psycopg2
from psycopg import Cursor
def run(pk, fixed, dsn, cur: Cursor):
    cur.execute("SELECT name FROM t WHERE id = %s", (pk, fixed))
    cur.execute("SELECT name FROM t WHERE id = %s", pk)
    cur.execute("SELECT name FROM t WHERE id = ?", (pk,))
    cur.execute("SELECT name FROM t WHERE id = %(id)s", {"unused": pk})
    cur.execute("SELECT name FROM t WHERE id = %(id)s", {"id": pk, "id": fixed})
    pg.connect(dsn, cursor_factory=custom).execute("SELECT x FROM t WHERE id = %s", (pk,))
    pg.connect(dsn).cursor(name).execute("SELECT x FROM t WHERE id = %s", (pk,))
    psycopg2.connect(dsn).execute("SELECT x FROM t WHERE id = %s", (pk,))
    psycopg2.connect(dsn, factory).cursor().execute("SELECT x FROM t WHERE id = %s", (pk,))
def shadow(pg, pk):
    pg.connect(dsn).execute("SELECT name FROM t WHERE id = %s", (pk,))
async def load(db: pg.AsyncConnection, pk):
    async with db.cursor() as cur:
        cur.execute("SELECT name FROM t WHERE id = %s", (pk,))
        await cur.execute("SELECT name FROM t WHERE id = %s", (pk,))
def rebound(cur: Cursor, pk):
    cur.execute = custom
    cur.execute("SELECT name FROM t WHERE id = %s", (pk,))
"#;
        assert_eq!(inputs(source), [(9, vec!["fixed"]), (19, vec!["pk"])]);
    }

    #[test]
    fn sqlite_uses_only_bound_select_parameters() {
        let source = r#"import sqlite3 as db
from sqlite3 import Cursor
def run(pk, path, other, cursor: Cursor):
    with db.connect(path) as conn:
        conn.execute('SELECT name FROM users WHERE id = ?', (pk,)).fetchone()
        cur = conn.cursor()
        cur.execute('SELECT name FROM users WHERE id = :k', {'extra': other, 'k': pk})
        cur.execute('DELETE FROM users WHERE id = ?', (pk,))
        cur.executemany('SELECT * FROM users WHERE id = ?', [(pk,)])
    cursor.execute('SELECT * FROM users WHERE id = ?', [pk])
    other.execute('SELECT * FROM users WHERE id = ?', (pk,))
    cursor.execute('SELECT * FROM users WHERE id IN (?, ?)', (pk, other))
    cursor.execute('SELECT * FROM users WHERE id = ?', (pk, other))
def shadow(cursor: db.Cursor, pk):
    cursor = fake
    cursor.execute('SELECT * FROM users WHERE id = ?', [pk])
def mapping(cursor: db.Cursor, pk, other):
    cursor.execute('SELECT name FROM users WHERE id = :k', {'k': other, 'k': pk})
    cursor.execute('SELECT name FROM users WHERE id = :k', {'unused': pk})
"#;
        assert_eq!(
            inputs(source),
            [
                (5, vec!["pk"]),
                (7, vec!["pk"]),
                (10, vec!["pk"]),
                (18, vec!["pk"])
            ]
        );
    }
}
