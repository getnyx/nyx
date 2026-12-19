//! One owned easy handle or prepared statement, either reused across a
//! range or created and released per item. Count only perform and step.
use super::*;
use io::sql::{self, Parameters};

fn invoke<'t>(node: Node<'t>, name: &str, b: &Bindings<'_>) -> Option<Vec<Node<'t>>> {
    let site = call(node, b.bytes)?;
    if site.function.kind() != "identifier" || site.leaf != name || !b.names.builtin(name) {
        return None;
    }
    args(site.args)
}

fn action(stmt: Node<'_>, name: &str, handle: Node<'_>, b: &Bindings<'_>) -> Option<()> {
    let values = invoke(expression(stmt)?, name, b)?;
    matches!(&values[..], [target] if same(*target, handle, b)).then_some(())
}

fn handle<'t>(decl: Node<'t>, ty: &str, b: &Bindings<'_>) -> Option<(Node<'t>, Option<Node<'t>>)> {
    let kind = decl.child_by_field_name("type")?;
    let mut d = decl.child_by_field_name("declarator")?;
    let inferred = ty == "CURL" && text(kind, b.bytes) == "auto";
    if decl.kind() != "declaration"
        || !inferred && text(kind, b.bytes) != ty
        || !children(decl).all(|n| n == kind || n == d)
    {
        return None;
    }
    let mut value = None;
    if d.kind() == "init_declarator" {
        value = Some(peel(d.child_by_field_name("value")?));
        d = d.child_by_field_name("declarator")?;
    }
    let name = match d.kind() {
        "pointer_declarator" => only(d)?,
        "identifier" if inferred => d,
        _ => return None,
    };
    b.declared(name)?;
    (name.kind() == "identifier").then_some((name, value))
}

fn literal<'a>(node: Node<'_>, bytes: &'a [u8]) -> Option<&'a str> {
    let raw = text(node, bytes);
    if node.kind() != "string_literal" || raw.contains(['\\', '\0']) {
        return None;
    }
    raw.strip_prefix('"')?.strip_suffix('"')
}

impl<'t> Sequence<'t> {
    pub(super) fn http(&self, node: Node<'t>, b: &Bindings<'_>) -> Option<Input> {
        let (decl, options, actions, close) =
            match (&self.before[..], &self.body[..], &self.after[..]) {
                ([], [decl, actions @ .., close], []) => (decl, &[][..], actions, close),
                ([decl, options @ ..], actions, [close]) => (decl, options, actions, close),
                _ => return None,
            };
        let (h, init) = handle(*decl, "CURL", b)?;
        let (send, setters) = actions.split_last()?;
        if !invoke(init?, "curl_easy_init", b)?.is_empty() || expression(*send)? != node {
            return None;
        }
        action(*send, "curl_easy_perform", h, b)?;
        action(*close, "curl_easy_cleanup", h, b)?;
        // A fresh handle defaults to GET. URL alone doesn't restrict
        // the transfer to HTTP. All method overrides except GET fail closed.
        let (mut http, mut get, mut url) = (false, false, None);
        for stmt in options.iter().chain(setters) {
            let values = invoke(expression(*stmt)?, "curl_easy_setopt", b)?;
            let [target, option, value] = values.as_slice() else {
                return None;
            };
            let name = text(*option, b.bytes);
            if !same(*target, h, b) || !b.names.builtin(name) {
                return None;
            }
            match name {
                "CURLOPT_PROTOCOLS_STR" if !http => {
                    if !matches!(
                        literal(*value, b.bytes)?,
                        "http" | "https" | "http,https" | "https,http"
                    ) {
                        return None;
                    }
                    http = true;
                }
                "CURLOPT_HTTPGET" if !get && matches!(text(*value, b.bytes), "1L" | "1l") => {
                    get = true
                }
                "CURLOPT_URL" if url.is_none() && setters.contains(stmt) => url = Some(*value),
                _ => return None,
            }
        }
        let (shape, arg) = input(url?, b)?;
        (http && shape == Shape::CharPtr).then_some(arg)
    }

    pub(super) fn query(&self, node: Node<'t>, b: &Bindings<'_>) -> Option<Input> {
        let (decl, prepare, bind, step, reset, close) =
            match (&self.before[..], &self.body[..], &self.after[..]) {
                ([], [decl, prepare, bind, step, close], []) => {
                    (decl, prepare, bind, step, None, close)
                }
                ([decl, prepare], [bind, step, reset], [close]) => {
                    (decl, prepare, bind, step, Some(*reset), close)
                }
                _ => return None,
            };
        let (s, init) = handle(*decl, "sqlite3_stmt", b)?;
        let null = |n| matches!(text(n, b.bytes), "nullptr" | "NULL" | "0");
        if init.is_some_and(|v| !null(v)) || expression(*step)? != node {
            return None;
        }
        action(*step, "sqlite3_step", s, b)?;
        if let Some(reset) = reset {
            action(reset, "sqlite3_reset", s, b)?;
        }
        action(*close, "sqlite3_finalize", s, b)?;
        let args = invoke(expression(*prepare)?, "sqlite3_prepare_v2", b)?;
        let [db, sql, len, out, tail] = args.as_slice() else {
            return None;
        };
        if !matches!(input(*db, b)?, (Shape::Database, _))
            || text(*len, b.bytes) != "-1"
            || out.kind() != "pointer_expression"
            || !has(*out, "&")
            || !same(only(*out)?, s, b)
            || !null(*tail)
            || !matches!(
                sql::pdo_lookup(literal(*sql, b.bytes)?)?,
                Parameters::Positional(1)
            )
        {
            return None;
        }
        let setter = expression(*bind)?;
        let name = call(setter, b.bytes)?.leaf;
        let values = invoke(setter, name, b)?;
        let (target, slot, key, expected) = match (name, values.as_slice()) {
            ("sqlite3_bind_int" | "sqlite3_bind_int64", [stmt, slot, key]) => {
                (stmt, slot, key, Shape::Int)
            }
            ("sqlite3_bind_text", [stmt, slot, key, len, lifetime])
                if text(*len, b.bytes) == "-1"
                    && text(*lifetime, b.bytes) == "SQLITE_TRANSIENT"
                    && b.names.builtin("SQLITE_TRANSIENT") =>
            {
                (stmt, slot, key, Shape::CharPtr)
            }
            _ => return None,
        };
        let (shape, arg) = input(*key, b)?;
        (shape == expected && same(*target, s, b) && text(*slot, b.bytes) == "1").then_some(arg)
    }
}
