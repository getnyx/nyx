//! Blocking Python coroutine calls and Requests calls with an unbounded timeout.

mod blocking;
mod execution;
mod reads;
mod repeated_http_args;
mod repeated_http_client;
mod repeated_http_control;
mod requests_validation;
mod work_patterns;

use super::{Confidence, Diag, diagnostic};
pub(crate) use reads::{PythonDatabase, PythonReadSites, PythonReads};
use std::cell::OnceCell;
use std::collections::{HashMap, HashSet};
use std::path::Path;
use tree_sitter::Node;

const SLEEP: &str = "perf.python.blocking_sleep";
const HTTP: &str = "perf.python.sync_http_in_async";
const TIMEOUT: &str = "perf.python.http_missing_timeout";
const MAX_DEPTH: usize = 128;
const SESSION_REQUEST_PARAMETERS: &[&str] = &[
    "method",
    "url",
    "params",
    "data",
    "headers",
    "cookies",
    "files",
    "auth",
    "timeout",
    "allow_redirects",
    "proxies",
    "hooks",
    "stream",
    "verify",
    "cert",
    "json",
];

pub(super) fn scan_auto(root: Node<'_>, bytes: &[u8], path: &Path, lang: &str) -> Vec<Diag> {
    if lang != "python" || root.has_error() {
        return Vec::new();
    }
    let Ok(source) = std::str::from_utf8(bytes) else {
        return Vec::new();
    };
    if !source.contains("sleep") || !source.contains("async") || !source.contains("time") {
        return Vec::new();
    }
    scan_checks(root, bytes, path, true)
}

pub(super) fn scan(root: Node<'_>, bytes: &[u8], path: &Path, lang: &str) -> Vec<Diag> {
    if lang != "python" {
        return Vec::new();
    }
    scan_checks(root, bytes, path, false)
}

fn scan_checks(root: Node<'_>, bytes: &[u8], path: &Path, auto: bool) -> Vec<Diag> {
    let has_async = auto || bytes.windows(5).any(|word| word == b"async");
    let has_work_patterns = !auto && work_patterns::has_candidate(bytes);
    if !has_async && !has_work_patterns {
        return Vec::new();
    }
    let index = Index::build(root, bytes, auto);
    if auto && index.sleep_uncertain {
        return Vec::new();
    }

    let calls: Vec<_> = index
        .scopes
        .iter()
        .enumerate()
        .map(|(scope, entry)| {
            let mut calls = Vec::new();
            let body = match entry.kind {
                ScopeKind::Module if has_work_patterns => Some(root),
                ScopeKind::Function {
                    node,
                    is_async,
                    is_generator,
                } if !auto || (is_async && !is_generator) => node.child_by_field_name("body"),
                _ => None,
            };
            if let Some(body) = body {
                index.calls(body, scope, &mut calls, 0);
            }
            calls
        })
        .collect();
    let summaries = (has_async && !auto).then(|| index.summarize(&calls));
    let mut findings = Vec::new();
    for (scope, (entry, calls)) in index.scopes.iter().zip(&calls).enumerate() {
        for call in calls {
            let point = call.site.start_position();
            if let Some(pattern) = &call.work_pattern {
                findings.push(pattern.diagnostic(path));
            }
            if let Some((api, timeout)) = &call.timeout {
                let detail = match timeout {
                    UnboundedTimeout::Omitted => "omits the timeout argument",
                    UnboundedTimeout::Disabled => "passes timeout=None",
                };
                findings.push(diagnostic(
                    path,
                    point.row + 1,
                    point.column + 1,
                    TIMEOUT,
                    Confidence::High,
                    format!(
                        "`{api}` {detail}. Set a connection and read timeout to bound waits for connection or response data."
                    ),
                ));
            }
            let Some(target) = call.target else {
                continue;
            };
            if !matches!(entry.kind, ScopeKind::Function { is_async: true, .. }) {
                continue;
            }
            let Some(guard) = index.blocking_guard(scope, call) else {
                continue;
            };
            let (categories, direct) = match target {
                Target::Blocking { category, api } => (category, Some(api)),
                Target::Helper(callee) => {
                    let Some(summaries) = &summaries else {
                        continue;
                    };
                    (
                        summaries[callee].categories(&index.invocation(scope, call, guard)),
                        None,
                    )
                }
            };
            for (category, id, action) in [
                (Blocking::SLEEP, SLEEP, "sleep"),
                (Blocking::HTTP, HTTP, "make an HTTP request"),
            ] {
                if categories.0 & category.0 == 0 {
                    continue;
                }
                let message = match direct {
                    Some("time.sleep") => "`time.sleep` can block the event loop. For an async delay, use `await asyncio.sleep(...)`.".to_owned(),
                    Some(api) => format!("`{api}` can block the event loop to {action}."),
                    None => format!("This synchronous helper can block the event loop to {action}."),
                };
                findings.push(diagnostic(
                    path,
                    point.row + 1,
                    point.column + 1,
                    id,
                    Confidence::High,
                    message,
                ));
            }
        }
    }
    if !auto {
        index.cached_definitions(path, &mut findings);
    }
    findings.sort_by(|a, b| (a.line, a.col, &a.id).cmp(&(b.line, b.col, &b.id)));
    findings
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
struct Blocking(u8);

impl Blocking {
    const SLEEP: Self = Self(1);
    const HTTP: Self = Self(2);
}

#[derive(Clone, Copy)]
enum Target {
    Blocking {
        category: Blocking,
        api: &'static str,
    },
    Helper(usize),
}

struct Call<'tree> {
    site: Node<'tree>,
    target: Option<Target>,
    timeout: Option<(String, UnboundedTimeout)>,
    work_pattern: Option<work_patterns::WorkPattern<'tree>>,
}

#[derive(Default)]
struct HttpArguments<'tree> {
    method: Option<Node<'tree>>,
    url: Option<Node<'tree>>,
    params: Option<Node<'tree>>,
    headers: Option<Node<'tree>>,
    auth: Option<Node<'tree>>,
    timeout: Option<Node<'tree>>,
    json: Option<Node<'tree>>,
    content: Option<Node<'tree>>,
    data: Option<Node<'tree>>,
    files: Option<Node<'tree>>,
}

impl<'tree> HttpArguments<'tree> {
    fn record(&mut self, parameter: &str, value: Node<'tree>) {
        match parameter {
            "method" => self.method = Some(value),
            "url" => self.url = Some(value),
            "params" => self.params = Some(value),
            "headers" => self.headers = Some(value),
            "auth" => self.auth = Some(value),
            "timeout" => self.timeout = Some(value),
            "json" => self.json = Some(value),
            "content" => self.content = Some(value),
            "data" => self.data = Some(value),
            "files" => self.files = Some(value),
            _ => {}
        }
    }

    fn has_competing_body(&self) -> bool {
        [self.content, self.data, self.files]
            .into_iter()
            .flatten()
            .any(|value| unwrap_parentheses(value).is_none_or(|node| node.kind() != "none"))
    }

    fn unbounded_timeout(&self) -> Option<UnboundedTimeout> {
        match self.timeout {
            None => Some(UnboundedTimeout::Omitted),
            Some(value) if unwrap_parentheses(value)?.kind() == "none" => {
                Some(UnboundedTimeout::Disabled)
            }
            Some(_) => None,
        }
    }
}

enum UnboundedTimeout {
    Omitted,
    Disabled,
}

#[derive(Clone, Copy)]
enum ScopeKind<'tree> {
    Module,
    Class,
    Comprehension,
    Function {
        node: Node<'tree>,
        is_async: bool,
        is_generator: bool,
    },
}

#[derive(Clone, Copy)]
enum Origin<'src, 'tree> {
    Unknown,
    Parameter(Option<Node<'tree>>),
    LoopItem(Node<'tree>),
    Import {
        module: &'src str,
        item: Option<&'src str>,
    },
    Alias(Node<'tree>),
    KeywordArguments,
    ClientInitializer(Node<'tree>),
    Helper(usize),
}

#[derive(Clone, Copy)]
struct Binding<'src, 'tree> {
    available_from: usize,
    origin: Origin<'src, 'tree>,
}

struct Scope<'src, 'tree> {
    parent: Option<usize>,
    definition_scope: Option<usize>,
    kind: ScopeKind<'tree>,
    bindings: HashMap<&'src str, Binding<'src, 'tree>>,
    time_aliases: HashMap<&'src str, Vec<TimeAlias<'src>>>,
    wildcard_import: bool,
}

enum TimeAlias<'src> {
    Import,
    Name(&'src str),
}

impl<'src, 'tree> Scope<'src, 'tree> {
    fn new(parent: Option<usize>, kind: ScopeKind<'tree>) -> Self {
        Self {
            parent,
            definition_scope: parent,
            kind,
            bindings: HashMap::new(),
            time_aliases: HashMap::new(),
            wildcard_import: false,
        }
    }

    fn bind(&mut self, name: &'src str, from: usize, origin: Origin<'src, 'tree>) {
        self.bindings
            .entry(name)
            .and_modify(|binding| binding.origin = Origin::Unknown)
            .or_insert(Binding {
                available_from: from,
                origin,
            });
    }
}

struct Index<'src, 'tree> {
    bytes: &'src [u8],
    auto: bool,
    sleep_uncertain: bool,
    scopes: Vec<Scope<'src, 'tree>>,
    scope_ids: HashMap<usize, usize>,
    mutations: Vec<Mutation<'src, 'tree>>,
    http_client_references: OnceCell<repeated_http_client::References<'src, 'tree>>,
    http_namespace_mutations: u8,
}

struct Mutation<'src, 'tree> {
    scope: usize,
    name: &'src str,
    target: MutationTarget<'tree>,
}

enum MutationTarget<'tree> {
    Binding,
    Attribute(Node<'tree>),
    Item,
}

impl<'src, 'tree> Index<'src, 'tree> {
    fn build(root: Node<'tree>, bytes: &'src [u8], auto: bool) -> Self {
        let mut index = Self {
            bytes,
            auto,
            sleep_uncertain: false,
            scopes: vec![Scope::new(None, ScopeKind::Module)],
            scope_ids: HashMap::new(),
            mutations: Vec::new(),
            http_client_references: OnceCell::new(),
            http_namespace_mutations: 0,
        };
        index.index(root, 0, true, 0);
        index.invalidate_mutations();
        index
    }

    fn text(&self, node: Node<'tree>) -> &'src str {
        node.utf8_text(self.bytes).unwrap_or_default()
    }

    fn lexical_scope(
        &mut self,
        node: Node<'tree>,
        enclosing: usize,
        kind: ScopeKind<'tree>,
    ) -> usize {
        // Methods and comprehensions do not close over the surrounding class namespace.
        let parent = if matches!(self.scopes[enclosing].kind, ScopeKind::Class) {
            self.scopes[enclosing].parent
        } else {
            Some(enclosing)
        };
        let id = self.scopes.len();
        let mut scope = Scope::new(parent, kind);
        scope.definition_scope = Some(enclosing);
        self.scopes.push(scope);
        self.scope_ids.insert(node.id(), id);
        id
    }

    fn index(&mut self, node: Node<'tree>, scope: usize, direct: bool, depth: usize) {
        if depth >= MAX_DEPTH || node.is_error() || node.is_missing() {
            self.sleep_uncertain = true;
            return;
        }
        let depth = depth + 1;
        match node.kind() {
            "import_statement" | "import_from_statement" => self.import(node, scope, direct),
            "function_definition" | "class_definition" => {
                self.definition(node, scope, direct, depth)
            }
            "lambda" => {
                for default in parameter_defaults(node) {
                    self.index(default, scope, false, depth);
                }
            }
            "list_comprehension"
            | "set_comprehension"
            | "dictionary_comprehension"
            | "generator_expression" => self.index_comprehension(node, scope, depth),
            "global_statement" | "nonlocal_statement" => {
                for name in children(node).filter(|child| child.kind() == "identifier") {
                    let name = self.text(name);
                    self.scopes[scope].bind(name, 0, Origin::Unknown);
                    if node.kind() == "global_statement" {
                        self.scopes[0].bind(name, 0, Origin::Unknown);
                    } else if let Some(parent) = self.scopes[scope].parent {
                        self.mutations.push(Mutation {
                            scope: parent,
                            name,
                            target: MutationTarget::Binding,
                        });
                    }
                }
            }
            _ => {
                if node.kind() == "call" && self.may_patch_sleep(node, scope) {
                    self.sleep_uncertain = true;
                }
                self.index_binding(node, scope, direct, depth);
                let direct = direct
                    && matches!(
                        node.kind(),
                        "module" | "block" | "expression_statement" | "decorated_definition"
                    );
                for child in children(node) {
                    self.index(child, scope, direct, depth);
                }
            }
        }
    }

    fn index_binding(&mut self, node: Node<'tree>, scope: usize, direct: bool, depth: usize) {
        let (target, scope) = match node.kind() {
            "assignment" | "augmented_assignment" | "for_statement" | "type_alias_statement" => {
                (node.child_by_field_name("left"), scope)
            }
            "named_expression" => {
                let mut enclosing = scope;
                while matches!(self.scopes[enclosing].kind, ScopeKind::Comprehension) {
                    enclosing = self.scopes[enclosing].parent.expect("comprehension parent");
                }
                (node.child_by_field_name("name"), enclosing)
            }
            "as_pattern" | "except_clause" => (node.child_by_field_name("alias"), scope),
            "delete_statement" => (node.named_child(0), scope),
            "case_clause" => {
                // A bare name in a case pattern is a capture. Treat more complex
                // patterns conservatively where their grammar can bind names.
                for pattern in children(node).filter(|child| child.kind() == "case_pattern") {
                    self.pattern_binding(pattern, scope, depth);
                }
                return;
            }
            _ => return,
        };
        if let Some(target) = target {
            if !self.auto
                && node.kind() == "for_statement"
                && target.kind() == "identifier"
                && let Some(body) = node.child_by_field_name("body")
            {
                self.bind_target(
                    target,
                    scope,
                    body.start_byte(),
                    Origin::LoopItem(node),
                    depth,
                );
                return;
            }
            if !self.auto && self.index_http_client_initializer(node, target, scope, direct, depth)
            {
                return;
            }
            let origin = if direct && node.kind() == "assignment" && target.kind() == "identifier" {
                node.child_by_field_name("right")
                    .map_or(Origin::Unknown, Origin::Alias)
            } else {
                Origin::Unknown
            };
            if self.auto && target.kind() == "identifier" {
                let mut value = match node.kind() {
                    "assignment" => node.child_by_field_name("right"),
                    "named_expression" => node.child_by_field_name("value"),
                    _ => None,
                };
                while let Some(assignment) = value.filter(|value| value.kind() == "assignment") {
                    value = assignment.child_by_field_name("right");
                }
                if let Some(value) = value
                    .and_then(unwrap_parentheses)
                    .filter(|value| value.kind() == "identifier")
                {
                    let name = self.text(target);
                    let alias = TimeAlias::Name(self.text(value));
                    self.scopes[scope]
                        .time_aliases
                        .entry(name)
                        .or_default()
                        .push(alias);
                }
            }
            self.bind_target(target, scope, node.end_byte(), origin, depth);
        }
    }

    fn pattern_binding(&mut self, pattern: Node<'tree>, scope: usize, depth: usize) {
        if !crate::performance::python_captures(
            pattern,
            MAX_DEPTH.saturating_sub(depth),
            &mut |name| {
                self.bind_target(name, scope, 0, Origin::Unknown, depth);
            },
        ) {
            self.sleep_uncertain = true;
        }
    }

    fn bind_target(
        &mut self,
        target: Node<'tree>,
        scope: usize,
        at: usize,
        origin: Origin<'src, 'tree>,
        depth: usize,
    ) {
        if depth >= MAX_DEPTH {
            return;
        }
        match target.kind() {
            "identifier" => {
                let name = self.text(target);
                self.scopes[scope].bind(name, at, origin);
            }
            "attribute" | "subscript" => {
                let mut receiver = target;
                while let Some(object) = receiver
                    .child_by_field_name("object")
                    .or_else(|| receiver.child_by_field_name("value"))
                    .and_then(unwrap_parentheses)
                {
                    receiver = object;
                }
                if receiver.kind() == "identifier" {
                    let kind = match target.kind() {
                        "attribute" => MutationTarget::Attribute(target),
                        "subscript"
                            if target
                                .child_by_field_name("value")
                                .and_then(unwrap_parentheses)
                                == Some(receiver) =>
                        {
                            MutationTarget::Item
                        }
                        _ => MutationTarget::Binding,
                    };
                    self.mutations.push(Mutation {
                        scope,
                        name: self.text(receiver),
                        target: kind,
                    });
                }
            }
            "as_pattern_target"
            | "tuple"
            | "list"
            | "tuple_pattern"
            | "list_pattern"
            | "pattern_list"
            | "list_splat_pattern"
            | "dictionary_splat_pattern"
            | "parenthesized_expression"
            | "expression_list"
            | "type" => {
                for child in children(target) {
                    self.bind_target(child, scope, at, Origin::Unknown, depth + 1);
                }
            }
            _ => {}
        }
    }

    fn invalidate_mutations(&mut self) {
        let mut mutations = std::mem::take(&mut self.mutations);
        // Mutating a module through an alias also changes time.sleep at
        // sites that use the original import. Resolve before invalidation.
        self.sleep_uncertain |= mutations.iter().any(|mutation| {
            matches!(mutation.target, MutationTarget::Attribute(target)
                if target.child_by_field_name("attribute").is_some_and(|name| self.text(name) == "sleep")
                && (matches!(self.resolve(target, mutation.scope, 0),
                    Some(Resolved::Qualified(name)) if name == "time.sleep")
                    || self.auto && target.child_by_field_name("object")
                        .and_then(unwrap_parentheses)
                        .is_some_and(|receiver| receiver.kind() == "identifier"
                            && self.may_alias_time(mutation.scope, self.text(receiver), &mut HashSet::new(), 0))))
        });
        if !self.auto {
            mutations.retain(|mutation| !self.only_requests_auth_lookup(mutation));
            self.http_namespace_mutations = self.http_namespace_mutations(&mutations);
        }
        for Mutation {
            scope,
            name,
            target,
        } in mutations
        {
            let mut current = Some(scope);
            while let Some(scope) = current {
                if let Some(binding) = self.scopes[scope].bindings.get_mut(name) {
                    if !matches!(target, MutationTarget::Item)
                        || !(matches!(binding.origin, Origin::KeywordArguments)
                            || matches!(
                                binding.origin,
                                Origin::Alias(value)
                                    if unwrap_parentheses(value).is_some_and(|n| {
                                        matches!(n.kind(), "dictionary" | "dictionary_comprehension")
                                    })
                            ))
                    {
                        binding.origin = Origin::Unknown;
                    }
                    break;
                }
                current = self.scopes[scope].parent;
            }
        }
    }

    fn may_alias_time(
        &self,
        mut scope: usize,
        name: &'src str,
        visited: &mut HashSet<(usize, &'src str)>,
        depth: usize,
    ) -> bool {
        if depth >= MAX_DEPTH {
            return true;
        }
        loop {
            let entry = &self.scopes[scope];
            if entry.bindings.contains_key(name) {
                return visited.insert((scope, name))
                    && entry.time_aliases.get(name).is_some_and(|aliases| {
                        aliases.iter().any(|alias| match alias {
                            TimeAlias::Import => true,
                            TimeAlias::Name(name) => {
                                self.may_alias_time(scope, name, visited, depth + 1)
                            }
                        })
                    });
            }
            let Some(parent) = entry.parent else {
                return false;
            };
            scope = parent;
        }
    }

    fn import(&mut self, node: Node<'tree>, scope: usize, direct: bool) {
        if node.has_error() {
            return;
        }
        if children(node).any(|child| child.kind() == "wildcard_import") {
            self.scopes[scope].wildcard_import = true;
            return;
        }
        let module = node
            .child_by_field_name("module_name")
            .map(|node| self.text(node));
        let mut cursor = node.walk();
        for item in node.children_by_field_name("name", &mut cursor) {
            let (name, alias) = if item.kind() == "aliased_import" {
                let Some(name) = item.child_by_field_name("name") else {
                    continue;
                };
                (
                    self.text(name),
                    item.child_by_field_name("alias")
                        .map(|name| self.text(name)),
                )
            } else {
                (self.text(item), None)
            };
            let (bound, origin) = if let Some(module) = module {
                (
                    alias.unwrap_or(name),
                    Origin::Import {
                        module,
                        item: Some(name),
                    },
                )
            } else {
                let package = name.split('.').next().unwrap_or(name);
                let origin = match name {
                    "pathlib"
                    | "asyncio.threads"
                    | "psycopg"
                    | "psycopg2"
                    | "psycopg2.extensions"
                        if !self.auto =>
                    {
                        Origin::Import {
                            module: if alias.is_some() { name } else { package },
                            item: None,
                        }
                    }
                    "functools" | "json" | "time" | "requests" | "requests.api"
                    | "requests.sessions" | "httpx" | "sqlite3" | "sqlite3.dbapi2"
                    | "urllib.request" | "asyncio" | "mock" | "unittest" | "unittest.mock"
                    | "pytest" | "asyncio.tasks" | "anyio" | "trio" | "curio" | "gevent"
                    | "eventlet" | "itertools" | "tenacity" | "tenacity.asyncio"
                    | "tenacity.nap" | "stamina" | "polling" | "polling2" => Origin::Import {
                        module: if alias.is_some() { name } else { package },
                        item: None,
                    },
                    _ => Origin::Unknown,
                };
                (alias.unwrap_or(package), origin)
            };
            if self.auto && module.is_none() && name == "time" {
                self.scopes[scope]
                    .time_aliases
                    .entry(bound)
                    .or_default()
                    .push(TimeAlias::Import);
            }
            let sleep_alias = alias.is_some() && matches!(bound, "time" | "sleep");
            let origin = if direct && !(self.auto && sleep_alias) {
                origin
            } else {
                Origin::Unknown
            };
            self.scopes[scope].bind(bound, node.end_byte(), origin);
        }
    }

    fn definition(&mut self, node: Node<'tree>, enclosing: usize, direct: bool, depth: usize) {
        let kind = if node.kind() == "class_definition" {
            ScopeKind::Class
        } else {
            let is_async = node.child(0).is_some_and(|child| child.kind() == "async");
            ScopeKind::Function {
                node,
                is_async,
                is_generator: (!self.auto || is_async)
                    && node
                        .child_by_field_name("body")
                        .is_some_and(|body| has_yield(body, depth)),
            }
        };
        let scope = self.lexical_scope(node, enclosing, kind);
        if let Some(name) = node.child_by_field_name("name") {
            let decorated = node
                .parent()
                .is_some_and(|parent| parent.kind() == "decorated_definition");
            let origin = if direct
                && !decorated
                && matches!(
                    kind,
                    ScopeKind::Function {
                        is_async: false,
                        is_generator: false,
                        ..
                    }
                ) {
                Origin::Helper(scope)
            } else {
                Origin::Unknown
            };
            let name = self.text(name);
            self.scopes[enclosing].bind(name, node.end_byte(), origin);
        }
        if let Some(parameters) = node.child_by_field_name("parameters") {
            for parameter in children(parameters) {
                let target = parameter.child_by_field_name("name").or_else(|| {
                    if parameter.kind() == "typed_parameter" {
                        parameter.named_child(0)
                    } else {
                        Some(parameter)
                    }
                });
                let Some(target) = target else {
                    continue;
                };
                let (target, origin) = if target.kind() == "dictionary_splat_pattern" {
                    let Some(name) = children(target).find(|child| child.kind() == "identifier")
                    else {
                        continue;
                    };
                    (name, Origin::KeywordArguments)
                } else {
                    (
                        target,
                        Origin::Parameter(parameter.child_by_field_name("type")),
                    )
                };
                self.bind_target(target, scope, 0, origin, depth);
            }
        }
        for default in parameter_defaults(node) {
            self.index(default, enclosing, false, depth);
        }
        if let Some(bases) = node.child_by_field_name("superclasses") {
            self.index(bases, enclosing, false, depth);
        }
        if let Some(body) = node.child_by_field_name("body") {
            self.index(body, scope, true, depth);
        }
    }

    fn index_comprehension(&mut self, node: Node<'tree>, enclosing: usize, depth: usize) {
        let scope = self.lexical_scope(node, enclosing, ScopeKind::Comprehension);
        let mut first = true;
        for child in children(node) {
            if child.kind() == "for_in_clause" {
                let iterable_scope = if first { enclosing } else { scope };
                let mut cursor = child.walk();
                for expr in child.children_by_field_name("right", &mut cursor) {
                    self.index(expr, iterable_scope, false, depth);
                }
                if let Some(target) = child.child_by_field_name("left") {
                    let origin = if !self.auto && first && node.kind() == "list_comprehension" {
                        Origin::LoopItem(child)
                    } else {
                        Origin::Unknown
                    };
                    self.bind_target(target, scope, 0, origin, depth);
                }
                first = false;
            } else {
                self.index(child, scope, false, depth);
            }
        }
    }

    fn resolve(&self, node: Node<'tree>, scope: usize, depth: usize) -> Option<Resolved> {
        if depth >= MAX_DEPTH {
            return None;
        }
        match node.kind() {
            "identifier" => {
                let (index, binding) = self.binding(scope, self.text(node), node.start_byte())?;
                match binding.origin {
                    Origin::Unknown
                    | Origin::LoopItem(_)
                    | Origin::KeywordArguments
                    | Origin::ClientInitializer(_)
                    | Origin::Parameter(_) => None,
                    Origin::Import { module, item } => Some(Resolved::Qualified(
                        item.map_or_else(|| module.to_owned(), |item| format!("{module}.{item}")),
                    )),
                    Origin::Alias(value) => self.resolve(value, index, depth + 1),
                    Origin::Helper(target) => Some(Resolved::Helper(target)),
                }
            }
            "attribute" => {
                let object = node.child_by_field_name("object")?;
                let attribute = self.text(node.child_by_field_name("attribute")?);
                let mut qualified = match self.resolve(object, scope, depth + 1)? {
                    Resolved::Qualified(value) => value,
                    Resolved::Client(kind) => kind.to_owned(),
                    Resolved::Helper(_) => return None,
                };
                qualified.push('.');
                qualified.push_str(attribute);
                Some(Resolved::Qualified(qualified))
            }
            "parenthesized_expression" => self.resolve(node.named_child(0)?, scope, depth + 1),
            "call" => {
                let function = node.child_by_field_name("function")?;
                if let Resolved::Qualified(name) = self.resolve(function, scope, depth + 1)? {
                    match name.as_str() {
                        "requests.Session" | "requests.session" | "requests.sessions.Session" => {
                            Some(Resolved::Client("requests.Session()"))
                        }
                        "httpx.Client" => Some(Resolved::Client("httpx.Client()")),
                        _ => None,
                    }
                } else {
                    None
                }
            }
            _ => None,
        }
    }

    fn binding(
        &self,
        mut scope: usize,
        name: &str,
        mut position: usize,
    ) -> Option<(usize, Binding<'src, 'tree>)> {
        loop {
            let entry = &self.scopes[scope];
            if entry.wildcard_import {
                return None;
            }
            if let Some(&binding) = entry.bindings.get(name) {
                return (binding.available_from <= position).then_some((scope, binding));
            }
            if matches!(entry.kind, ScopeKind::Function { .. }) {
                position = usize::MAX;
            }
            scope = entry.parent?;
        }
    }

    fn direct_sleep(&self, call: Node<'tree>, scope: usize) -> Option<Call<'tree>> {
        let site = call.child_by_field_name("function")?;
        let (name, item) = match site.kind() {
            "identifier" if self.text(site) == "sleep" => ("sleep", Some("sleep")),
            "attribute" if self.text(site.child_by_field_name("attribute")?) == "sleep" => {
                let object = site.child_by_field_name("object")?;
                if object.kind() != "identifier" || self.text(object) != "time" {
                    return None;
                }
                ("time", None)
            }
            _ => return None,
        };
        let (_, binding) = self.binding(scope, name, site.start_byte())?;
        if binding.available_from > site.start_byte()
            || !matches!(binding.origin, Origin::Import { module: "time", item: imported } if imported == item)
            || self.sleep_patched(site)
        {
            return None;
        }

        // A zero delay can be an intentional yield and negative values raise.
        // Leave dynamic durations and argument expansion to the full review.
        let mut args =
            children(call.child_by_field_name("arguments")?).filter(|arg| !arg.is_extra());
        let duration = unwrap_parentheses(args.next()?)?;
        if args.next().is_some() || !matches!(duration.kind(), "integer" | "float") {
            return None;
        }
        let seconds = self.text(duration).replace('_', "").parse::<f64>().ok()?;
        if !seconds.is_finite() || seconds <= 0.0 {
            return None;
        }
        Some(Call {
            site,
            target: blocking_api("time.sleep"),
            timeout: None,
            work_pattern: None,
        })
    }

    fn calls(&self, node: Node<'tree>, scope: usize, output: &mut Vec<Call<'tree>>, depth: usize) {
        if depth >= MAX_DEPTH || node.is_error() || node.is_missing() {
            return;
        }
        let depth = depth + 1;
        match node.kind() {
            "call" if self.auto => {
                if let Some(call) = self.direct_sleep(node, scope) {
                    output.push(call);
                }
            }
            "call" if !node.has_error() => {
                let Some(site) = node.child_by_field_name("function") else {
                    return;
                };
                let client = self.tracked_http_client(site, scope, None);
                let resolved = match client {
                    Some((client, method)) => {
                        Some(Resolved::Qualified(format!("{}.{method}", client.owner())))
                    }
                    None => self.resolve(site, scope, 0).filter(|target| {
                        !matches!(target, Resolved::Qualified(name)
                            if self.direct_http_call_is_patched(site, scope, name) || (name == "time.sleep" && self.sleep_patched(site)))
                    }),
                };
                let requests_arguments = match resolved.as_ref() {
                    Some(Resolved::Qualified(name)) => {
                        self.requests_arguments(node, site, name, client.is_some())
                    }
                    _ => None,
                };
                if requests_arguments
                    .as_ref()
                    .is_some_and(|arguments| self.requests_rejects_before_send(arguments, scope))
                    && !self.lexical_patch_matches(site, |target| target.starts_with("requests."))
                {
                    // The arguments can still contain calls that run before Requests validates them.
                    for child in children(node) {
                        self.calls(child, scope, output, depth);
                    }
                    return;
                }
                let work_pattern = self.work_pattern(
                    node,
                    site,
                    scope,
                    resolved.as_ref(),
                    client.is_some(),
                    requests_arguments.as_ref(),
                );
                let (target, timeout) = match resolved {
                    Some(Resolved::Qualified(name)) => {
                        let timeout = requests_arguments
                            .as_ref()
                            .and_then(HttpArguments::unbounded_timeout);
                        (blocking_api(&name), timeout.map(|timeout| (name, timeout)))
                    }
                    Some(Resolved::Helper(target)) => (Some(Target::Helper(target)), None),
                    _ => (None, None),
                };
                if target.is_some() || timeout.is_some() || work_pattern.is_some() {
                    output.push(Call {
                        site,
                        target,
                        timeout,
                        work_pattern,
                    });
                }
            }
            "conditional_expression" if !node.has_error() => {
                if !self.auto
                    && let Some(pattern) = self.repeated_dict_lookup(node, scope)
                {
                    output.push(Call {
                        site: node,
                        target: None,
                        timeout: None,
                        work_pattern: Some(pattern),
                    });
                }
                let mut choices = children(node).filter(|child| !child.is_extra());
                if let (Some(yes), Some(condition), Some(no)) =
                    (choices.next(), choices.next(), choices.next())
                    && let Some(truth) = self.literal_truth(condition, 0)
                {
                    self.calls(condition, scope, output, depth);
                    self.calls(if truth { yes } else { no }, scope, output, depth);
                    return;
                }
            }
            "boolean_operator" if !node.has_error() => {
                if let (Some(left), Some(operator)) = (
                    node.child_by_field_name("left"),
                    node.child_by_field_name("operator"),
                ) && matches!(
                    (operator.kind(), self.literal_truth(left, 0)),
                    ("and", Some(false)) | ("or", Some(true))
                ) {
                    self.calls(left, scope, output, depth);
                    return;
                }
            }
            "function_definition" | "lambda" | "class_definition" => {
                if self.auto {
                    return;
                }
                for default in parameter_defaults(node) {
                    self.calls(default, scope, output, depth);
                }
                if let Some(bases) = node.child_by_field_name("superclasses") {
                    self.calls(bases, scope, output, depth);
                }
                if node.kind() == "class_definition"
                    && let Some(body) = node.child_by_field_name("body")
                    && let Some(&inner) = self.scope_ids.get(&node.id())
                {
                    self.calls(body, inner, output, depth);
                }
                return;
            }
            "list_comprehension"
            | "set_comprehension"
            | "dictionary_comprehension"
            | "generator_expression" => {
                if !self.auto {
                    self.comprehension_calls(node, scope, output, depth);
                }
                return;
            }
            "if_statement" | "while_statement" | "elif_clause" if !node.has_error() => {
                self.branch_calls(node, scope, output, depth);
                return;
            }
            "for_statement" if self.for_iterations(node, scope) == Some(0) => {
                if let Some(iterable) = node.child_by_field_name("right") {
                    self.calls(iterable, scope, output, depth);
                }
                if let Some(alternative) = node.child_by_field_name("alternative") {
                    self.calls(alternative, scope, output, depth);
                }
                return;
            }
            // Annotations need not be evaluated when the function runs.
            "type" | "type_parameter" | "type_alias_statement" => return,
            _ => {}
        }
        for child in children(node) {
            self.calls(child, scope, output, depth);
            if matches!(node.kind(), "block" | "module") && self.exits_block(child, depth) {
                break;
            }
        }
    }

    // A single unconditional branch can terminate the enclosing block.
    // Require every feasible arm to exit when the condition is unknown.
    fn exits_block(&self, node: Node<'tree>, depth: usize) -> bool {
        if depth >= MAX_DEPTH {
            return false;
        }
        match node.kind() {
            "return_statement" | "raise_statement" | "break_statement" | "continue_statement" => {
                true
            }
            "block" => children(node).any(|s| self.exits_block(s, depth + 1)),
            "try_statement" if !node.has_error() => children(node)
                .filter(|c| c.kind() == "finally_clause")
                .flat_map(children)
                .any(|c| c.kind() == "block" && self.exits_block(c, depth + 1)),
            "if_statement" if !node.has_error() => {
                let mut walk = node.walk();
                for arm in std::iter::once(node)
                    .chain(node.children_by_field_name("alternative", &mut walk))
                {
                    let truth = if arm.kind() == "else_clause" {
                        Some(true)
                    } else {
                        arm.child_by_field_name("condition")
                            .and_then(|c| self.literal_truth(c, 0))
                    };
                    if truth == Some(false) {
                        continue;
                    }
                    if !arm
                        .child_by_field_name("consequence")
                        .or_else(|| arm.child_by_field_name("body"))
                        .is_some_and(|body| self.exits_block(body, depth + 1))
                    {
                        return false;
                    }
                    if truth == Some(true) {
                        return true;
                    }
                }
                false
            }
            _ => false,
        }
    }

    fn branch_calls(
        &self,
        node: Node<'tree>,
        scope: usize,
        output: &mut Vec<Call<'tree>>,
        depth: usize,
    ) {
        let Some(condition) = node.child_by_field_name("condition") else {
            return;
        };
        self.calls(condition, scope, output, depth);
        let truth = self.literal_truth(condition, 0);
        if truth != Some(false)
            && let Some(body) = node
                .child_by_field_name("consequence")
                .or_else(|| node.child_by_field_name("body"))
        {
            self.calls(body, scope, output, depth);
        }
        if truth != Some(true) {
            let mut cursor = node.walk();
            for alternative in node.children_by_field_name("alternative", &mut cursor) {
                self.calls(alternative, scope, output, depth);
                if alternative
                    .child_by_field_name("condition")
                    .and_then(|condition| self.literal_truth(condition, 0))
                    == Some(true)
                {
                    break;
                }
            }
        }
    }

    fn requests_arguments(
        &self,
        call: Node<'tree>,
        site: Node<'tree>,
        name: &str,
        tracked_client: bool,
    ) -> Option<HttpArguments<'tree>> {
        let (owner, method) = name.rsplit_once('.')?;
        let session = match owner {
            "requests" | "requests.api" => false,
            "requests.Session()" if tracked_client || fresh_receiver(site) => true,
            _ => return None,
        };
        // Module functions forward keyword arguments. Session.request also
        // accepts a positional timeout after its other request arguments.
        let parameters: &[&str] = match (session, method) {
            (true, "request") => SESSION_REQUEST_PARAMETERS,
            (false, "request") => &SESSION_REQUEST_PARAMETERS[..2],
            (false, "get") => &["url", "params"],
            (_, "post") => &["url", "data", "json"],
            (_, "put" | "patch") => &["url", "data"],
            (_, "get" | "options" | "head" | "delete") => &["url"],
            _ => return None,
        };
        let arguments = call.child_by_field_name("arguments")?;
        if arguments.kind() != "argument_list" {
            return None;
        }
        let mut keywords = HashSet::new();
        let mut positional = 0;
        let mut bound = HttpArguments::default();
        for argument in children(arguments) {
            let (parameter, value) = match argument.kind() {
                "list_splat" | "dictionary_splat" => return None,
                "comment" => continue,
                "keyword_argument" => {
                    let parameter = self.text(argument.child_by_field_name("name")?);
                    if (!parameters.contains(&parameter)
                        && !SESSION_REQUEST_PARAMETERS[2..].contains(&parameter))
                        || parameters[..positional].contains(&parameter)
                        || !keywords.insert(parameter)
                    {
                        return None;
                    }
                    (parameter, argument.child_by_field_name("value")?)
                }
                _ if keywords.is_empty() => {
                    let parameter = *parameters.get(positional)?;
                    positional += 1;
                    (parameter, argument)
                }
                _ => return None,
            };
            bound.record(parameter, value);
        }
        let required = if method == "request" { 2 } else { 1 };
        if parameters[..required]
            .iter()
            .enumerate()
            .any(|(index, parameter)| index >= positional && !keywords.contains(parameter))
        {
            return None;
        }
        Some(bound)
    }

    fn comprehension_calls(
        &self,
        node: Node<'tree>,
        enclosing: usize,
        output: &mut Vec<Call<'tree>>,
        depth: usize,
    ) {
        let Some(&scope) = self.scope_ids.get(&node.id()) else {
            return;
        };
        let generator = node.kind() == "generator_expression";
        let mut first = true;
        for child in children(node) {
            if child.kind() == "for_in_clause" {
                let iterable_scope = if first { enclosing } else { scope };
                let mut cursor = child.walk();
                for expr in child.children_by_field_name("right", &mut cursor) {
                    self.calls(expr, iterable_scope, output, depth);
                }
                if generator {
                    return;
                }
                first = false;
            } else if !generator {
                self.calls(child, scope, output, depth);
            }
        }
    }
}

enum Resolved {
    Qualified(String),
    Client(&'static str),
    Helper(usize),
}

fn unwrap_parentheses(mut node: Node<'_>) -> Option<Node<'_>> {
    while node.kind() == "parenthesized_expression" {
        node = children(node).find(|child| child.kind() != "comment")?;
    }
    Some(node)
}

fn fresh_receiver(site: Node<'_>) -> bool {
    unwrap_parentheses(site)
        .and_then(|site| site.child_by_field_name("object"))
        .and_then(unwrap_parentheses)
        .filter(|receiver| receiver.kind() == "call")
        .and_then(|receiver| receiver.child_by_field_name("arguments"))
        .is_some_and(|arguments| {
            arguments.kind() == "argument_list"
                && children(arguments).all(|child| child.kind() == "comment")
        })
}

fn children(node: Node<'_>) -> impl Iterator<Item = Node<'_>> {
    let mut cursor = node.walk();
    let mut has_child = cursor.goto_first_child();
    std::iter::from_fn(move || {
        while has_child {
            let child = cursor.node();
            has_child = cursor.goto_next_sibling();
            if child.is_named() {
                return Some(child);
            }
        }
        None
    })
}

fn parameter_defaults(node: Node<'_>) -> impl Iterator<Item = Node<'_>> {
    node.child_by_field_name("parameters")
        .into_iter()
        .flat_map(children)
        .filter_map(|parameter| parameter.child_by_field_name("value"))
}

fn has_yield(node: Node<'_>, depth: usize) -> bool {
    if depth >= MAX_DEPTH {
        return true;
    }
    match node.kind() {
        "yield" => true,
        "function_definition" | "class_definition" | "lambda" => false,
        _ => children(node).any(|child| has_yield(child, depth + 1)),
    }
}

fn blocking_api(name: &str) -> Option<Target> {
    let (category, api) = match name {
        "time.sleep" => (Blocking::SLEEP, "time.sleep"),
        "urllib.request.urlopen" => (Blocking::HTTP, "urllib.request.urlopen"),
        _ => {
            let (owner, method) = name.rsplit_once('.')?;
            if !matches!(
                method,
                "request" | "get" | "options" | "head" | "post" | "put" | "patch" | "delete"
            ) && !(method == "send" && matches!(owner, "httpx.Client()" | "requests.Session()"))
            {
                return None;
            }
            let api = match owner {
                "requests" | "requests.api" => "requests",
                "requests.Session()" => "requests.Session",
                "httpx" => "httpx",
                "httpx.Client()" => "httpx.Client",
                _ => return None,
            };
            (Blocking::HTTP, api)
        }
    };
    Some(Target::Blocking { category, api })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn review(source: &str) -> Vec<Diag> {
        scan_source(source, false)
    }

    fn scan_source(source: &str, auto: bool) -> Vec<Diag> {
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_python::LANGUAGE.into())
            .unwrap();
        let tree = parser.parse(source, None).unwrap();
        assert!(!tree.root_node().has_error(), "invalid test fixture");
        let scanner = if auto { scan_auto } else { scan };
        scanner(
            tree.root_node(),
            source.as_bytes(),
            Path::new("service.py"),
            "python",
        )
    }

    fn coordinates(findings: &[Diag]) -> Vec<(&str, usize, usize)> {
        findings
            .iter()
            .filter(|finding| finding.id != TIMEOUT)
            .map(|finding| (finding.id.as_str(), finding.line, finding.col))
            .collect()
    }

    fn timeout_lines(findings: &[Diag]) -> Vec<usize> {
        findings
            .iter()
            .filter(|finding| finding.id == TIMEOUT)
            .map(|finding| finding.line)
            .collect()
    }

    #[test]
    fn automatic_sleeps_are_direct_and_identical_to_the_full_findings() {
        let source = "import time
from time import sleep
import requests
def pause():
    time.sleep(1)
async def job(ready):
    time.sleep(1)
    if ready:
        sleep(0.25)
    pause()
    requests.get('https://example.test/')
async def local():
    import time
    time.sleep(1e-3)
";
        let automatic = scan_source(source, true);
        assert_eq!(
            coordinates(&automatic),
            [(SLEEP, 7, 5), (SLEEP, 9, 9), (SLEEP, 14, 5)]
        );
        assert_eq!(automatic.len(), 3);
        assert!(automatic.iter().all(|finding| {
            finding
                .message
                .as_deref()
                .unwrap()
                .contains("await asyncio.sleep(")
        }));
        let full = review(source);
        assert!(
            full.iter()
                .any(|finding| finding.line == 10 && finding.id == SLEEP)
        );
        assert!(full.iter().any(|finding| finding.id == HTTP));
        for finding in automatic {
            let expected = serde_json::to_value(&finding).unwrap();
            assert_eq!(
                full.iter()
                    .filter(|other| serde_json::to_value(other).unwrap() == expected)
                    .count(),
                1
            );
        }
    }

    #[test]
    fn automatic_sleeps_require_local_evidence_of_a_blocking_delay() {
        let source = "import time
import time as clock
from time import sleep as wait
async def job(delay):
    clock.sleep(1)
    wait(1)
    alias = time
    alias.sleep(1)
    sleep = time.sleep
    sleep(1)
    time.sleep(0)
    time.sleep(0.0)
    time.sleep(-1)
    time.sleep(delay)
    time.sleep()
    time.sleep(1, 2)
    time.sleep(*[1])
    time.sleep(seconds=1)
    time.sleep('1')
    time.sleep(1e9999)
";
        assert!(scan_source(source, true).is_empty());
        assert!(!review(source).is_empty());
    }

    #[test]
    fn automatic_sleeps_exclude_shadowed_unreachable_and_deferred_calls() {
        let source = "import time
async def param(time):
    time.sleep(1)
async def rebound():
    time.sleep(1)
    time = proxy
async def conditional(enabled):
    if enabled:
        import time
    time.sleep(1)
async def relative():
    from .time import sleep
    sleep(1)
async def job(delay=time.sleep(1)):
    def lazy():
        time.sleep(1)
    schedule(lambda: time.sleep(1))
    schedule(time.sleep, 1)
    pending = (time.sleep(1) for _ in items)
    if False:
        time.sleep(1)
    False and time.sleep(1)
    for _ in range(0):
        time.sleep(1)
    return
    time.sleep(1)
";
        assert!(scan_source(source, true).is_empty());
    }

    #[test]
    fn sleep_resolution_respects_matching_aliases_mock_scopes_and_proven_exits() {
        for body in [
            "match arg:\n        case _ as time:\n            time.sleep(1)",
            "match arg:\n        case (1, _ as time):\n            time.sleep(1)",
            "match arg:\n        case 1, time:\n            time.sleep(1)",
            "clock = time\n    clock.sleep = arg\n    time.sleep(1)",
            "try: pass\n    finally: return\n    time.sleep(1)",
            "with patch(f'{__name__}.time'):\n        time.sleep(1)",
            "with patch.dict(time.__dict__, sleep=lambda x:None):\n        time.sleep(1)",
            "with arg as (time, msg):\n        time.sleep(1)",
            "with arg as [time, msg]:\n        time.sleep(1)",
            "if True: return\n    time.sleep(1)",
            "if arg: return\n    else: raise ValueError()\n    time.sleep(1)",
            "with patch('app.time'):\n        time.sleep(1)",
            "with patch('app.sleep'):\n        sleep(1)",
            "with patch.multiple(time, sleep=lambda _: None):\n        time.sleep(1)",
            "with patch.multiple('time', sleep=lambda _: None):\n        time.sleep(1)",
        ] {
            let source = format!(
                "import time\nfrom time import sleep\nfrom unittest.mock import patch\nasync def run(arg):\n    {body}\n"
            );
            for auto in [true, false] {
                let result = scan_source(&source, auto);
                assert!(result.is_empty(), "{body}, auto={auto}, {result:?}");
            }
        }
        for auto in [true, false] {
            let source = "import time\nfrom unittest.mock import patch\nNAME = 'time.sleep'\npatch(NAME).start()\nasync def run():\n    time.sleep(1)\n";
            assert!(scan_source(source, auto).is_empty());
            let source = "import time\nfrom time import sleep\nfrom unittest.mock import patch\nasync def run():\n    with patch.multiple(time, sleep=lambda _: None):\n        time.sleep(1)\n        sleep(1)\n    with patch('time.sleep'):\n        sleep(1)\n    time.sleep(1)\n";
            assert_eq!(
                coordinates(&scan_source(source, auto)),
                [(SLEEP, 7, 9), (SLEEP, 9, 9), (SLEEP, 10, 5)]
            );
        }
    }

    #[test]
    fn automatic_sleeps_exclude_replaced_apis() {
        for patch in [
            "time.sleep = replacement",
            "clock = time\nclock.sleep = replacement",
            "import time as clock\nclock.sleep = replacement",
            "clock = other\nif enabled:\n    clock = time\nalias = clock\ndel alias.sleep",
            "setattr(time, 'sleep', replacement)",
            "monkeypatch.setattr('time.sleep', replacement)",
            "mock.patch('time.sleep').start()",
            "mock.patch.object(time, 'sleep').start()",
            "from unittest.mock import patch as replace\nreplace('time.sleep').start()",
            "gevent.monkey.patch_all()",
            "from external import *",
            "time = fake_time",
        ] {
            let source = format!("import time\n{patch}\nasync def job():\n    time.sleep(1)\n");
            assert!(scan_source(&source, true).is_empty(), "{patch}");
        }
        let source = "import time
from unittest.mock import patch
async def job():
    with patch('time.sleep'):
        time.sleep(1)
    time.sleep(1)
";
        assert_eq!(coordinates(&scan_source(source, true)), [(SLEEP, 6, 5)]);
        let late_import = "async def job():\n    time.sleep(1)\nimport time\n";
        assert!(scan_source(late_import, true).is_empty());
        assert_eq!(coordinates(&review(late_import)), [(SLEEP, 2, 5)]);
    }

    #[test]
    fn unrelated_sleep_attributes_preserve_automatic_suggestions() {
        let source = "import time
from time import sleep

class Scheduler:
    def setup(self):
        self.sleep = replacement
    def setup_local(self, time):
        alias = time
        alias.sleep = replacement

async def job():
    time.sleep(1)
    sleep(1)
";
        let expected = [(SLEEP, 12, 5), (SLEEP, 13, 5)];
        assert_eq!(coordinates(&scan_source(source, true)), expected);
        assert_eq!(coordinates(&review(source)), expected);
    }

    #[test]
    fn requests_timeouts_are_checked_in_module_and_synchronous_scopes() {
        let source = "import requests as http
from requests import get as download
from requests.api import post

http.options(location)
download(url=location)

class App:
    response = post(location, payload)

    def form(self):
        return http.request(method='GET', url='https://private.example.test/')

def worker():
    send = http.put
    return send(location, payload)
";
        let findings = review(source);
        assert_eq!(timeout_lines(&findings), [5, 6, 9, 12, 16]);
        assert!(coordinates(&findings).is_empty());
        assert!(findings.iter().all(|diag| {
            diag.confidence == Some(Confidence::High)
                && diag
                    .message
                    .as_deref()
                    .unwrap()
                    .contains("omits the timeout")
        }));
        assert!(
            !serde_json::to_string(&findings)
                .unwrap()
                .contains("private.example.test")
        );
    }

    #[test]
    fn requests_timeouts_distinguish_none_from_known_and_unknown_configuration() {
        let source = "import requests
import httpx
import urllib.request

def worker(url, timeout, options, args):
    requests.get(url, timeout=((None)))
    requests.get(url, timeout=5)
    requests.get(url, timeout=(3.05, 10))
    requests.get(url, timeout=timeout)
    requests.get(url, timeout=config.read_timeout)
    requests.get(url, **options)
    requests.get(url, timeout=None, **options)
    requests.get(*args)
    requests.get(timeout=None)
    requests.request('GET', timeout=None)
    requests.post(url, None, None, 10)
    requests.get(url, default_timeout=timeout)
    httpx.get(url)
    urllib.request.urlopen(url)
";
        let findings = review(source);
        assert_eq!(timeout_lines(&findings), [6]);
        assert!(
            findings[0]
                .message
                .as_deref()
                .unwrap()
                .contains("passes timeout=None")
        );
    }

    #[test]
    fn requests_timeouts_understand_positional_arguments_and_skip_custom_adapters() {
        let source = "import requests
from requests.sessions import Session as Client

def worker(url, options, adapter):
    Client().get(url)
    requests.session().request('GET', url, None, None, None, None, None, None, None)
    requests.Session().request('GET', url, None, None, None, None, None, None, 5)
    requests.Session().request('GET', url, None, None, None, None, None, None, options)
    requests.Session().get(url, **options)
    configured = Client()
    configured.mount('https://', adapter)
    configured.get(url)
    Client(timeout=10).get(url)
    Client().send(prepared_request)
";
        assert_eq!(timeout_lines(&review(source)), [5, 6]);
    }

    #[test]
    fn requests_pre_send_validation_preserves_other_calls_and_async_effects() {
        let source = r#"import pytest
import requests

def rejected():
    requests.get("localhost:3128")
    requests.head("http://.example.test")
    requests.get("https://")

async def handler(url):
    rejected()
    with pytest.raises(Exception):
        requests.get(url)
    requests.get("not an absolute URL", params=requests.get(url))
    requests.get(" https://example.test")
    for _ in range(2):
        requests.get("/relative")
    requests.get(url, headers={"x-key": "line\r\nbreak"})
    requests.get(url, headers={"x-key": "trailing-line-feed\n"})
    requests.get(url, headers={" Bad": None})
    requests.get(url, headers={"x-key": 3, "X-KEY": "valid"})
    requests.get(url, headers={"x-key": " valid"})
"#;
        let findings = review(source);
        assert_eq!(timeout_lines(&findings), [12, 13, 14, 18, 19, 20]);
        assert_eq!(
            coordinates(&findings),
            [
                (HTTP, 12, 9),
                (HTTP, 13, 48),
                (HTTP, 14, 5),
                (HTTP, 18, 5),
                (HTTP, 19, 5),
                (HTTP, 20, 5),
            ]
        );
    }

    #[test]
    fn requests_auth_can_rewrite_a_url_before_adapter_selection() {
        let source = r#"import requests

def route(request):
    request.url = "https://example.test/"
    return request

async def fetch():
    captured = route
    requests.get("service://backend", auth=captured)
    requests.get("service://backend", auth=lambda request: route(request))
    requests.Session().request("GET", "service://backend", None, None, None, None, None, captured)
    requests.get("service://backend")
    requests.get("service://backend", auth=None)
    requests.get("service://backend", auth=False)
    requests.get("service://backend", auth=("user", "password"))
    requests.get("https://", auth=captured)
    requests.get("missing scheme", auth=captured)
    requests.get("service://backend", auth=captured, headers={"x-key": " invalid"})
    requests.post("service://backend", auth=captured, files=["bad file data"])
"#;
        let findings = review(source);
        assert_eq!(timeout_lines(&findings), [9, 10, 11]);
        assert_eq!(
            coordinates(&findings),
            [(HTTP, 9, 5), (HTTP, 10, 5), (HTTP, 11, 5)]
        );
    }

    #[test]
    fn requests_validate_all_proven_pytest_inputs_before_suppressing() {
        let source = r#"import pytest as pt
import requests
from requests.exceptions import InvalidURL

@pt.mark.parametrize("exception, url", [(InvalidURL, "http://"), (InvalidURL, "https://.example.test")])
def test_bad_url(exception, url):
    with pt.raises(exception):
        requests.get(url)

@pt.mark.parametrize("headers", ({"x-key": 3}, {"x-key": "line\rbreak"}, {" x-key": "value"}))
def test_bad_headers(headers):
    requests.get(endpoint, headers=headers)

@pt.mark.parametrize("url", ["http://", "https://example.test"])
def test_mixed_urls(url):
    requests.get(url)

@pt.mark.parametrize("headers", ({"x-key": 3},))
def test_overridden_headers(headers):
    headers["x-key"] = "valid"
    requests.get(endpoint, headers=headers)

@pt.mark.parametrize("url", unknown_cases)
def test_unknown_urls(url):
    requests.get(url)
"#;
        assert_eq!(timeout_lines(&review(source)), [16, 21, 25]);
    }

    #[test]
    fn requests_nonfinite_json_requires_an_unmodified_payload_and_no_competing_body() {
        let source = r#"import requests

def worker(url, data):
    payload = {"items": [float("NaN")]}
    requests.post(url, json=payload)
    requests.post(url, None, json={"x": float("+Infinity")})
    requests.post(url, data=data, json={"x": float("nan")})
    requests.post(url, json={"x": float("nan"), "x": 1})
    changed = {"x": float("nan")}
    changed["x"] = 1
    requests.post(url, json=changed)
    escaped = {"x": float("nan")}
    clean(escaped)
    requests.post(url, json=escaped)

def custom_float(url, float):
    requests.post(url, json={"x": float("nan")})
"#;
        assert_eq!(timeout_lines(&review(source)), [7, 8, 11, 14, 17]);
    }

    #[test]
    fn requests_multipart_validation_preserves_uploads_with_valid_or_unknown_inputs() {
        let source = r#"import requests

async def upload(url, stream, files):
    requests.post(url, files=["bad file data"])
    requests.post(url, files=("bad file data",))
    requests.post(url, data="nonempty", files={"name": stream})
    requests.post(url, files=[("name", stream)])
    requests.post(url, data="", files={"name": stream})
    requests.post(url, data="nonempty", files={})
    requests.post(url, data="nonempty", files=files)
    requests.post(url, files=["éx"])
"#;
        let findings = review(source);
        assert_eq!(timeout_lines(&findings), [7, 8, 9, 10, 11]);
        assert_eq!(
            coordinates(&findings),
            [
                (HTTP, 7, 5),
                (HTTP, 8, 5),
                (HTTP, 9, 5),
                (HTTP, 10, 5),
                (HTTP, 11, 5)
            ]
        );
    }

    #[test]
    fn tracks_default_requests_sessions_and_httpx_clients_in_with_blocks() {
        let source = "import json
import requests
import httpx

async def handler(url, payload, adapter):
    with requests.Session() as session:
        session.get(url)
        session.post(url, json=json.dumps(payload), timeout=5)
    with requests.Session() as customized:
        customized.mount('https://', adapter)
        customized.get(url)
    with httpx.Client() as sync_client:
        sync_client.head(url)
    async with httpx.AsyncClient() as async_client:
        await async_client.post(url, json=json.dumps(payload))
        async_client.post(url, json=json.dumps(payload))
    local = requests.Session()
    local.get(url, timeout=None)
";
        let findings = review(source);
        assert_eq!(timeout_lines(&findings), [7, 18]);
        assert_eq!(
            findings
                .iter()
                .filter(|diag| diag.id == HTTP)
                .map(|diag| diag.line)
                .collect::<Vec<_>>(),
            [7, 8, 13, 18]
        );
        assert_eq!(
            findings
                .iter()
                .filter(|diag| diag.id == "perf.python.http_json_double_encode")
                .map(|diag| diag.line)
                .collect::<Vec<_>>(),
            [8, 15]
        );
    }

    #[test]
    fn requests_timeouts_preserve_shadowing_and_independent_async_diagnostics() {
        let source = "import requests
from requests import get as download

async def handler(url):
    requests.get(url)
    download(url, timeout=(1, 3))

def shadowed(requests):
    requests.get(url)

def relative_import():
    from . import requests
    requests.get(url)

def rebound():
    import requests as client
    client.get = wrapped_get
    client.get(url)
";
        let findings = review(source);
        assert_eq!(timeout_lines(&findings), [5]);
        assert_eq!(coordinates(&findings), [(HTTP, 5, 5), (HTTP, 6, 5)]);
    }

    #[test]
    fn proven_direct_and_aliased_apis_match() {
        let source = "import time as clock
import requests as web
import urllib.request
from requests import post as upload
from httpx import Client as SyncClient, AsyncClient

async def endpoint(url):
    await upload(url)
    clock.sleep(1)
    downloader = web.get
    downloader(url)
    urllib.request.urlopen(url)
    python_http = SyncClient()
    python_http.get(url)
    web.Session().send(url)
    async_client = AsyncClient()
    await async_client.get(url)
    SyncClient().build_request('GET', url)
";
        assert_eq!(
            coordinates(&review(source)),
            [
                (HTTP, 8, 11),
                (SLEEP, 9, 5),
                (HTTP, 11, 5),
                (HTTP, 12, 5),
                (HTTP, 14, 5),
                (HTTP, 15, 5),
            ]
        );
    }

    #[test]
    fn comprehension_items_do_not_inherit_the_shadowed_argument() {
        let source = "import time
def work(seconds):
    return [time.sleep(seconds) for seconds in (1,)]
def forward(seconds):
    return [time.sleep(seconds) for item in (1,)]
async def run():
    work(0)
    forward(0)
    forward(1)
";
        assert_eq!(coordinates(&review(source)), [(SLEEP, 7, 5), (SLEEP, 9, 5)]);
    }

    #[test]
    fn synchronous_helpers_are_summarized_through_direct_calls_and_cycles() {
        let source = "from time import sleep
from urllib.request import urlopen

def intermediate():
    around()
    sleep(1)

def around():
    intermediate()
    urlopen('https://example.test/')

async def endpoint():
    around()
    alias = intermediate
    alias()
";
        assert_eq!(
            coordinates(&review(source)),
            [(SLEEP, 13, 5), (HTTP, 13, 5), (SLEEP, 15, 5), (HTTP, 15, 5)]
        );
    }

    #[test]
    fn callable_arguments_are_deferred_but_call_arguments_are_eager() {
        let source = "import asyncio
import requests
from time import sleep

def blocking():
    sleep(1)

async def endpoint(loop, url):
    await asyncio.to_thread(blocking)
    await asyncio.to_thread(sleep, 1)
    await loop.run_in_executor(None, requests.get, url)
    await loop.run_in_executor(None, lambda: requests.get(url))
    await asyncio.to_thread(blocking())
    await asyncio.to_thread(requests.get(url))
    await asyncio.sleep(1)
";
        assert_eq!(
            coordinates(&review(source)),
            [(SLEEP, 13, 29), (HTTP, 14, 29)]
        );
    }

    #[test]
    fn parameters_locals_class_bodies_and_relative_imports_do_not_leak() {
        let source = "import time
import requests

class View:
    requests = proxy
    async def function(self, time):
        time.sleep(1)
        requests.get('https://example.test/')

async def shadowed(url):
    requests = AsyncClient()
    await requests.get(url)

async def local(url):
    from . import requests
    await requests.get(url)

async def conditional(url, switch):
    if switch:
        import httpx
    else:
        httpx = local_proxy
    await httpx.get(url)

async def factory(url):
    def lazy():
        time.sleep(1)
    def local(value=time.sleep(1)):
        return value
    local()

def worker(url):
    requests.get(url)
";
        assert_eq!(
            coordinates(&review(source)),
            [(HTTP, 8, 9), (SLEEP, 28, 21)]
        );
    }

    #[test]
    fn scopes_account_for_comprehension_targets_and_generator_laziness() {
        let source = "import requests
import time

async def endpoint(url, clients):
    [requests.get(url) for requests in clients]
    [requests.get(url) for item in clients]
    (requests.get(url) for item in clients)
    (item for item in requests.get(url))
    if False:
        time.sleep(1)
    return url
    time.sleep(1)
";
        assert_eq!(coordinates(&review(source)), [(HTTP, 6, 6), (HTTP, 8, 23)]);
    }

    #[test]
    fn skips_proven_unreachable_calls_but_keeps_possible_paths() {
        let source = "import requests
from time import sleep

def helper(url):
    if (False):
        sleep(1)
    False and requests.get(url)
    True or requests.get(url)
    return requests.get(url) if False else 0

async def endpoint(url, choice):
    helper(url)
    if choice:
        sleep(1)
    elif not False:
        requests.get(url)
    else:
        sleep(1)
    while (0):
        requests.get(url)
    else:
        sleep(1)
    choice and requests.get(url)
    return sleep(1) if True else requests.get(url)
";
        let findings = review(source);
        assert_eq!(timeout_lines(&findings), [16, 23]);
        assert_eq!(
            coordinates(&findings),
            [
                (SLEEP, 14, 9),
                (HTTP, 16, 9),
                (SLEEP, 22, 9),
                (HTTP, 23, 16),
                (SLEEP, 24, 12)
            ]
        );
    }

    #[test]
    fn skips_dynamic_wrappers_generator_helpers_and_unavailable_bindings() {
        let source = "import time
import requests

@run_in_thread
def wrapped(url):
    return requests.get(url)

def lazy():
    time.sleep(1)
    yield 1

async def endpoint(url, other, delay=time.sleep(1)):
    lazy()
    wrapped(url)
    other.get(url)
    time.sleep(2)
    time = other

async def local():
    from time import sleep as wait
    wait(1)
";
        assert_eq!(coordinates(&review(source)), [(SLEEP, 21, 5)]);
    }

    #[test]
    fn imports_after_definition_and_user_helpers_follow_python_binding_rules() {
        let source = "async def main(url, proxy):
    with proxy as requests:
        requests.get(url)
    nested()

def nested():
    waits()
    http.get('https://example.test/')

import requests as http
from time import sleep as waits
";
        assert_eq!(coordinates(&review(source)), [(SLEEP, 4, 5), (HTTP, 4, 5)]);
    }

    #[test]
    fn explicit_rebinding_and_monkeypatches_remove_binding_proof() {
        let source = "import requests
import time

requests.get = proxy

async def endpoint(url):
    requests.get(url)
    time.sleep(1)
    with proxy as time:
        time.sleep(1)
";
        assert!(review(source).is_empty());
    }

    #[test]
    fn replacing_netrc_lookup_preserves_requests_api_proof() {
        for target in [
            "requests.sessions.get_netrc_auth",
            "(requests.sessions).get_netrc_auth",
            "session_namespace.get_netrc_auth",
            "alias.get_netrc_auth",
        ] {
            let source = format!(
                "import requests\nfrom requests import sessions as session_namespace\n\n\
                 alias = requests.sessions\n\n\
                 def replace_auth():\n    {target} = custom_auth\n\n\
                 async def fetch(url):\n    requests.get(url)\n"
            );
            let found = review(&source);
            assert_eq!(timeout_lines(&found), [10], "{target}");
            assert_eq!(coordinates(&found), [(HTTP, 10, 5)], "{target}");
        }
    }

    #[test]
    fn replacing_requests_apis_or_namespace_prefixes_still_invalidates_proof() {
        for target in [
            "requests.get",
            "requests.sessions",
            "(requests).sessions",
            "requests.sessions.Session",
            "requests.sessions.get_netrc_auth.__code__",
            "requests",
        ] {
            let source = format!("import requests\n{target} = replacement\nrequests.get(url)\n");
            assert!(review(&source).is_empty(), "{target}");
        }
    }

    #[test]
    fn scoped_module_http_patches_preserve_other_calls_and_captured_aliases() {
        let findings = review(
            r#"import requests as client
from requests import get as captured_get, api as captured_api
from unittest.mock import patch as replace

GET_TARGET = "requests.get"
GET_MEMBER = "get"

async def mixed(url, unknown, mock):
    client.get(url)
    with replace(GET_TARGET) as stub:
        client.get(url)
        captured_get(url)
        client.head(url)
        def deferred():
            client.get(url)
    with replace.object(client, GET_MEMBER, new=stub):
        client.get(url)
    with replace("requests.api"):
        client.api.get(url)
        captured_api.get(url)
    with replace(unknown):
        client.get(url)
    with replace.object(client, unknown):
        client.get(url)
    with mock.patch("requests.get"):
        client.get(url)
    client.get(url, timeout=4)
"#,
        );
        assert_eq!(timeout_lines(&findings), [9, 12, 13, 15, 20, 22, 24, 26]);
        assert_eq!(
            findings
                .iter()
                .filter(|finding| finding.id == HTTP)
                .map(|finding| finding.line)
                .collect::<Vec<_>>(),
            [9, 12, 13, 20, 22, 24, 26, 27]
        );
    }

    #[test]
    fn patch_contexts_take_effect_after_entering_their_context_item() {
        let findings = review(
            r#"import requests
import unittest.mock

def mixed(url):
    with (use(requests.get(url)), unittest.mock.patch("requests.get"), use(requests.get(url))):
        requests.get(url)
        requests.head(url)
    requests.get(url)
"#,
        );
        assert_eq!(timeout_lines(&findings), [5, 7, 8]);
    }

    #[test]
    fn mock_wrappers_that_call_the_original_keep_http_evidence() {
        let findings = review(
            r#"import requests
from requests import get as original
from unittest import mock

def wrapped(url):
    with mock.patch("requests.get", wraps=requests.get):
        requests.get(url)
    with mock.patch.object(requests, "get", original):
        requests.get(url)
    with mock.patch.object(requests, "get", side_effect=original):
        requests.get(url)
"#,
        );
        assert_eq!(timeout_lines(&findings), [7, 9, 11]);
    }

    #[test]
    fn match_captures_shadow_imports_including_rest_bindings() {
        let source = "import requests
import time

async def endpoint(value):
    match value:
        case {'client': requests, **time}:
            requests.get(value)
            time.sleep(1)
";
        assert!(review(source).is_empty());
    }
}
