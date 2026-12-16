//! Resolve the inputs to Python reads using the application scanner's
//! lexical bindings. Keep the index and source expressions local to the file.

use super::repeated_http_client::{client_declaration, is_awaited};
use super::{Index, MAX_DEPTH, Origin, Resolved, ScopeKind, children, unwrap_parentheses};
use tree_sitter::Node;

pub(crate) struct PythonReads<'src, 'tree>(Index<'src, 'tree>);

impl<'src, 'tree> PythonReads<'src, 'tree> {
    pub(crate) fn new(root: Node<'tree>, bytes: &'src [u8]) -> Self {
        Self(Index::build(root, bytes, false))
    }
}

pub(crate) trait PythonReadSites<'tree> {
    fn blocking(&self, call: Node<'tree>) -> Option<&'static str>;
    fn async_file_read(&self, call: Node<'tree>) -> Option<Node<'tree>>;
    fn request(&self, call: Node<'tree>) -> Option<Vec<Node<'tree>>>;
    fn sqlite_execute(&self, call: Node<'tree>) -> Option<(&str, Node<'tree>)>;
    fn literal(&self, node: Node<'tree>) -> Option<&str>;
}

impl<'tree> PythonReadSites<'tree> for PythonReads<'_, 'tree> {
    fn blocking(&self, call: Node<'tree>) -> Option<&'static str> {
        self.0.blocking(call)
    }

    fn async_file_read(&self, call: Node<'tree>) -> Option<Node<'tree>> {
        self.0.async_file_read(call)
    }

    fn request(&self, call: Node<'tree>) -> Option<Vec<Node<'tree>>> {
        let index = &self.0;
        let site = unwrap_parentheses(call.child_by_field_name("function")?)?;
        if let Some(name) = site.child_by_field_name("attribute")
            && !matches!(index.text(name), "get" | "head" | "request")
        {
            return None;
        }
        let scope = index.read_scope(call)?;
        let qualified = index.qualified_api(site, scope)?;
        let (owner, method) = qualified.rsplit_once('.')?;
        if !matches!(method, "get" | "head" | "request")
            || (owner == "httpx.AsyncClient()") != is_awaited(call)
        {
            return None;
        }
        let arguments = match owner {
            "requests" | "requests.api" | "requests.Session()" => {
                let args = index.requests_arguments(call, site, &qualified, true)?;
                if index.requests_rejects_before_send(&args, scope) {
                    return None;
                }
                args
            }
            "httpx" | "httpx.Client()" | "httpx.AsyncClient()" => {
                index.httpx_arguments(call, owner == "httpx", method)?
            }
            _ => return None,
        };
        if method == "request" {
            let verb =
                index.literal_string(index.literal_binding_value(arguments.method?, scope)?)?;
            if !verb.eq_ignore_ascii_case("get") && !verb.eq_ignore_ascii_case("head") {
                return None;
            }
        }
        if arguments.has_competing_body()
            || arguments.json.is_some()
            || index.http_namespace_patched(site, owner)
        {
            return None;
        }
        let mut inputs = vec![arguments.url?];
        inputs.extend(arguments.params);
        Some(inputs)
    }

    fn sqlite_execute(&self, call: Node<'tree>) -> Option<(&str, Node<'tree>)> {
        let index = &self.0;
        let site = unwrap_parentheses(call.child_by_field_name("function")?)?;
        if index.text(site.child_by_field_name("attribute")?) != "execute" || is_awaited(call) {
            return None;
        }
        let scope = index.read_scope(call)?;
        let receiver = site.child_by_field_name("object")?;
        if !matches!(
            index.receiver_type(receiver, scope, 0)?,
            "sqlite3.Connection" | "sqlite3.Cursor"
        ) {
            return None;
        }
        let mut args = children(call.child_by_field_name("arguments")?).filter(|n| !n.is_extra());
        let sql = index.literal_string(index.literal_binding_value(args.next()?, scope)?)?;
        let binds = unwrap_parentheses(args.next()?)?;
        args.next().is_none().then_some((sql, binds))
    }

    fn literal(&self, node: Node<'tree>) -> Option<&str> {
        self.0.literal_string(unwrap_parentheses(node)?)
    }
}

impl<'tree> Index<'_, 'tree> {
    pub(super) fn qualified_api(&self, site: Node<'tree>, scope: usize) -> Option<String> {
        if let Some(Resolved::Qualified(name)) = self.resolve(site, scope, 0) {
            return Some(name);
        }
        let owner = self.receiver_type(site.child_by_field_name("object")?, scope, 0)?;
        let method = self.text(site.child_by_field_name("attribute")?);
        Some(format!("{owner}.{method}"))
    }

    pub(super) fn read_scope(&self, call: Node<'tree>) -> Option<usize> {
        if call.kind() != "call" || call.has_error() {
            return None;
        }
        let mut scope = None;
        for ancestor in std::iter::successors(call.parent(), Node::parent).take(MAX_DEPTH) {
            match ancestor.kind() {
                "lambda"
                | "generator_expression"
                | "class_definition"
                | "type"
                | "type_alias_statement" => return None,
                "function_definition" => {
                    if !ancestor
                        .child_by_field_name("body")?
                        .byte_range()
                        .contains(&call.start_byte())
                    {
                        return None;
                    }
                    let id = *self.scope_ids.get(&ancestor.id())?;
                    let ScopeKind::Function {
                        is_generator: false,
                        is_async,
                        ..
                    } = self.scopes[id].kind
                    else {
                        return None;
                    };
                    return (is_async || !is_awaited(call)).then_some(scope.unwrap_or(id));
                }
                _ if scope.is_none() => scope = self.scope_ids.get(&ancestor.id()).copied(),
                _ => {}
            }
        }
        None
    }

    /// Accept only a resolved constructor, a parameter annotated with a
    /// resolved class, or a cursor made by a known SQLite connection.
    fn receiver_type(
        &self,
        object: Node<'tree>,
        scope: usize,
        depth: usize,
    ) -> Option<&'static str> {
        if depth >= MAX_DEPTH {
            return None;
        }
        let object = unwrap_parentheses(object)?;
        let (name, scope) = match object.kind() {
            "identifier" => {
                let (owner, binding) =
                    self.binding(scope, self.text(object), object.start_byte())?;
                match binding.origin {
                    Origin::Alias(value) => return self.receiver_type(value, owner, depth + 1),
                    Origin::ClientInitializer(value) => {
                        let ty = self.receiver_type(value, owner, depth + 1)?;
                        client_declaration(value, object, ty == "httpx.AsyncClient()")?;
                        return Some(ty);
                    }
                    Origin::Parameter(Some(ty)) => {
                        (ty.named_child(0)?, self.scopes[owner].definition_scope?)
                    }
                    _ => return None,
                }
            }
            "call" => {
                let function = unwrap_parentheses(object.child_by_field_name("function")?)?;
                let mut args =
                    children(object.child_by_field_name("arguments")?).filter(|n| !n.is_extra());
                if function
                    .child_by_field_name("attribute")
                    .is_some_and(|n| self.text(n) == "cursor")
                {
                    let db = function.child_by_field_name("object")?;
                    return (args.next().is_none()
                        && self.receiver_type(db, scope, depth + 1)? == "sqlite3.Connection")
                        .then_some("sqlite3.Cursor");
                }
                // A custom connection factory can replace execute and cursor.
                if args.enumerate().any(|(i, arg)| match arg.kind() {
                    "list_splat" | "dictionary_splat" => true,
                    "keyword_argument" => arg
                        .child_by_field_name("name")
                        .is_some_and(|n| self.text(n) == "factory"),
                    _ => i >= 5,
                }) {
                    return None;
                }
                (function, scope)
            }
            _ => return None,
        };
        let Resolved::Qualified(ty) = self.resolve(name, scope, depth)? else {
            return None;
        };
        match ty.as_str() {
            "requests.Session" | "requests.sessions.Session" => Some("requests.Session()"),
            "requests.session" if object.kind() == "call" => Some("requests.Session()"),
            "httpx.Client" => Some("httpx.Client()"),
            "httpx.AsyncClient" => Some("httpx.AsyncClient()"),
            "sqlite3.connect" | "sqlite3.dbapi2.connect" if object.kind() == "call" => {
                Some("sqlite3.Connection")
            }
            "sqlite3.Connection" | "sqlite3.dbapi2.Connection" => Some("sqlite3.Connection"),
            "sqlite3.Cursor" | "sqlite3.dbapi2.Cursor" => Some("sqlite3.Cursor"),
            _ => None,
        }
    }
}
