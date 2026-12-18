//! Accept a closed sequence of operations on one fresh local handle.
//! Setup and teardown can surround a loop or run once per item. Exact
//! sequences rule out intervening setters, escapes, pacing and cache hits.
use super::*;
use io::sql::{self, Parameters};

pub(super) struct Sequence<'t> {
    before: Vec<Node<'t>>,
    body: Vec<Node<'t>>,
    after: Vec<Node<'t>>,
}

fn statements(node: Node<'_>) -> Option<Vec<Node<'_>>> {
    if node.kind() != "compound_statement" {
        return Some(vec![node]);
    }
    (node.named_child_count() <= 16).then(|| children(node).collect())
}

fn declaration<'t>(stmt: Node<'t>, bytes: &[u8], ty: &str) -> Option<(Node<'t>, Option<Node<'t>>)> {
    let kind = stmt.child_by_field_name("type")?;
    let mut ptr = stmt.child_by_field_name("declarator")?;
    if stmt.kind() != "declaration"
        || text(kind, bytes) != ty
        || !children(stmt).all(|n| n == kind || n == ptr)
    {
        return None;
    }
    let value = if ptr.kind() == "init_declarator" {
        let rhs = peel(ptr.child_by_field_name("value")?);
        ptr = ptr.child_by_field_name("declarator")?;
        Some(rhs)
    } else {
        None
    };
    let name = only(ptr)?;
    (ptr.kind() == "pointer_declarator" && name.kind() == "identifier").then_some((name, value))
}

fn expression(stmt: Node<'_>) -> Option<Node<'_>> {
    (stmt.kind() == "expression_statement").then_some(peel(only(stmt)?))
}

fn invoke<'t>(stmt: Node<'t>, name: &str, bindings: &Bindings<'_>) -> Option<Vec<Node<'t>>> {
    let site = builtin(expression(stmt)?, bindings)?;
    if site.leaf != name {
        return None;
    }
    args(site.args)
}

fn same(a: Node<'_>, b: Node<'_>, bytes: &[u8]) -> bool {
    a.kind() == "identifier" && text(a, bytes) == text(b, bytes)
}

// A direct call on the exact handle declared by this sequence.
fn action(stmt: Node<'_>, name: &str, handle: Node<'_>, bindings: &Bindings<'_>) -> Option<()> {
    let values = invoke(stmt, name, bindings)?;
    matches!(&values[..], [v] if same(*v, handle, bindings.bytes)).then_some(())
}

fn literal<'a>(node: Node<'_>, bytes: &'a [u8]) -> Option<&'a str> {
    let raw = text(node, bytes);
    if node.kind() != "string_literal" || raw.contains('\\') {
        return None;
    }
    raw.strip_prefix('"')?.strip_suffix('"')
}

// In particular, curl_easy_setopt is variadic. A changing integer passed
// in the option's value position does not establish a changing URL.
fn string_value(node: Node<'_>, b: &Bindings<'_>) -> Option<()> {
    let n = if let Some(init) = b.initializer(node) {
        if b.declared(node)? != bindings::Shape::Text {
            return None;
        }
        peel(init)
    } else {
        node
    };
    let (base, required) = match n.kind() {
        "string_literal" => return Some(()),
        "identifier" => (n, 1),
        "subscript_expression" => (peel(n.child_by_field_name("argument")?), 2),
        _ => return None,
    };
    let (param, depth) = parameter(base, b)?;
    (depth == required && text(param.child_by_field_name("type")?, b.bytes) == "char").then_some(())
}

impl<'t> Sequence<'t> {
    pub(super) fn at(node: Node<'t>, bytes: &[u8], bindings: &Bindings<'_>) -> Option<Self> {
        let mut clause = None;
        let function = std::iter::successors(node.parent(), Node::parent).find(|n| {
            if n.kind() == "for_statement" {
                clause = Some(*n);
            }
            n.kind() == "function_definition"
        })?;
        let mut outer = statements(function.child_by_field_name("body")?)?;
        let (before, mut body, after) = if let Some(clause) = clause {
            let i = outer.iter().position(|&s| s == clause)?;
            let after = outer.split_off(i + 1);
            outer.pop();
            (
                outer,
                statements(clause.child_by_field_name("body")?)?,
                after,
            )
        } else {
            (vec![], outer, vec![])
        };
        // Permit one side-effect-free local alias before the read.
        if let Some(&first) = body.first()
            && first.kind() == "declaration"
            && first.child_by_field_name("type")?.kind() == "primitive_type"
            && let Some(alias) = first.child_by_field_name("declarator")
            && let Some(rhs) = alias.child_by_field_name("value")
            && children(first).all(|n| {
                n == alias
                    || n.kind() == "primitive_type"
                    || (n.kind() == "type_qualifier" && text(n, bytes) == "const")
            })
            && input(rhs, bytes, bindings).is_some()
        {
            body.remove(0);
        }
        Some(Self {
            before,
            body,
            after,
        })
    }

    pub(super) fn forwards(&self, node: Node<'_>) -> bool {
        self.before.is_empty()
            && self.after.is_empty()
            && matches!(&self.body[..], [stmt]
                if matches!(stmt.kind(), "return_statement" | "expression_statement")
                    && only(*stmt).map(peel) == Some(node))
    }

    pub(super) fn source(
        &self,
        node: Node<'_>,
        site: &Call<'_, 't>,
        bytes: &[u8],
        bindings: &Bindings<'_>,
    ) -> Option<(Kind, Input)> {
        let values = args(site.args)?;
        let (kind, key) = match (site.leaf, values.as_slice()) {
            ("fopen", [path, mode]) if matches!(literal(*mode, bytes)?, "r" | "rb") => {
                self.file(node, bytes, bindings)?;
                (Kind::CFile, *path)
            }
            ("curl_easy_perform", [h]) => (Kind::CHttp, self.http(node, *h, bytes, bindings)?),
            ("sqlite3_step", [s]) => (Kind::CQuery, self.query(node, *s, bytes, bindings)?),
            _ => return None,
        };
        if kind != Kind::CQuery {
            string_value(key, bindings)?;
        }
        Some((kind, input(key, bytes, bindings)?))
    }

    fn file(&self, node: Node<'t>, bytes: &[u8], bindings: &Bindings<'_>) -> Option<()> {
        let ([], [open, guard], []) = (&self.before[..], &self.body[..], &self.after[..]) else {
            return None;
        };
        let (file, value) = declaration(*open, bytes, "FILE")?;
        bindings.declared(file)?;
        if value? != node
            || guard.kind() != "if_statement"
            || guard.child_by_field_name("alternative").is_some()
            || !same(peel(guard.child_by_field_name("condition")?), file, bytes)
        {
            return None;
        }
        let body = statements(guard.child_by_field_name("consequence")?)?;
        match &body[..] {
            [close] => action(*close, "fclose", file, bindings),
            [read, close] => {
                action(*read, "fgetc", file, bindings)?;
                action(*close, "fclose", file, bindings)
            }
            _ => None,
        }
    }

    fn http(
        &self,
        node: Node<'t>,
        h: Node<'t>,
        bytes: &[u8],
        bindings: &Bindings<'_>,
    ) -> Option<Node<'t>> {
        let (init, options, actions, close) =
            match (&self.before[..], &self.body[..], &self.after[..]) {
                ([], [init, actions @ .., close], []) => (*init, &[][..], actions, *close),
                ([init, options @ ..], actions, [close]) => (*init, options, actions, *close),
                _ => return None,
            };
        let (handle, init) = declaration(init, bytes, "CURL")?;
        bindings.declared(handle)?;
        let init = builtin(init?, bindings)?;
        if !same(h, handle, bytes)
            || init.leaf != "curl_easy_init"
            || children(init.args).next().is_some()
        {
            return None;
        }
        action(close, "curl_easy_cleanup", handle, bindings)?;
        let (send, setters) = actions.split_last()?;
        if expression(*send)? != node {
            return None;
        }
        let (mut url, mut http, mut get) = (None, false, false);
        for stmt in options.iter().chain(setters) {
            let args = invoke(*stmt, "curl_easy_setopt", bindings)?;
            let [target, option, value] = args.as_slice() else {
                return None;
            };
            let name = text(*option, bytes);
            if !same(*target, h, bytes) || !bindings.names.builtin(name) {
                return None;
            }
            // A new easy handle defaults to GET. Do not infer an HTTP
            // transfer from CURLOPT_URL alone, since curl supports other protocols.
            match name {
                "CURLOPT_URL" if url.is_none() && setters.contains(stmt) => url = Some(*value),
                "CURLOPT_HTTPGET" if !get && matches!(text(*value, bytes), "1L" | "1l") => {
                    get = true
                }
                "CURLOPT_PROTOCOLS_STR"
                    if !http
                        && matches!(
                            literal(*value, bytes)?,
                            "http" | "https" | "http,https" | "https,http"
                        ) =>
                {
                    http = true
                }
                _ => return None,
            }
        }
        http.then_some(url?)
    }

    fn query(
        &self,
        node: Node<'t>,
        s: Node<'t>,
        bytes: &[u8],
        bindings: &Bindings<'_>,
    ) -> Option<Node<'t>> {
        let (decl, prepare, bind, step, close) =
            match (&self.before[..], &self.body[..], &self.after[..]) {
                ([], [decl, prepare, bind, step, close], []) => (decl, prepare, bind, step, close),
                ([decl, prepare], [bind, step, reset], [close]) => {
                    action(*reset, "sqlite3_reset", s, bindings)?;
                    (decl, prepare, bind, step, close)
                }
                _ => return None,
            };
        let (statement, init) = declaration(*decl, bytes, "sqlite3_stmt")?;
        bindings.declared(statement)?;
        let null = |n| matches!(text(n, bytes), "NULL" | "0");
        if !same(s, statement, bytes)
            || init.is_some_and(|n| !null(n))
            || expression(*step)? != node
        {
            return None;
        }
        action(*close, "sqlite3_finalize", s, bindings)?;
        let prep = invoke(*prepare, "sqlite3_prepare_v2", bindings)?;
        let [db, query, len, out, tail] = prep.as_slice() else {
            return None;
        };
        let (database, depth) = parameter(*db, bindings)?;
        if depth != 1
            || text(database.child_by_field_name("type")?, bytes) != "sqlite3"
            || text(*len, bytes) != "-1"
            || out.kind() != "pointer_expression"
            || !has(*out, "&")
            || !same(only(*out)?, s, bytes)
            || !null(*tail)
        {
            return None;
        }
        // One anonymous slot in a WHERE equality. No numbered, named,
        // partial, batched or pagination-only bindings.
        let Parameters::Positional(1) = sql::pdo_lookup(literal(*query, bytes)?)? else {
            return None;
        };
        let setter = builtin(expression(*bind)?, bindings)?;
        let values = args(setter.args)?;
        let (target, slot, key) = match (setter.leaf, values.as_slice()) {
            ("sqlite3_bind_int" | "sqlite3_bind_int64", [target, slot, key]) => (target, slot, key),
            ("sqlite3_bind_text", [target, slot, key, len, lifetime])
                if text(*len, bytes) == "-1"
                    && matches!(text(*lifetime, bytes), "SQLITE_STATIC" | "SQLITE_TRANSIENT")
                    && bindings.names.builtin(text(*lifetime, bytes)) =>
            {
                string_value(*key, bindings)?;
                (target, slot, key)
            }
            _ => return None,
        };
        (same(*target, s, bytes) && text(*slot, bytes) == "1").then_some(*key)
    }
}
