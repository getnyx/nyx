//! Receiver provenance for requests made through a reused client.

use super::{
    Index, Mutation, MutationTarget, Origin, Resolved, ScopeKind, children, unwrap_parentheses,
};
use std::cell::RefCell;
use std::collections::HashMap;
use tree_sitter::Node;

const REQUESTS_AUTH_MODULE: &str = "requests.sessions";
const REQUESTS_AUTH_HELPER: &str = "get_netrc_auth";

struct DynamicPatch<'tree> {
    target: Node<'tree>,
    member: Option<Node<'tree>>,
    removes_attribute: bool,
}

pub(super) struct References<'src, 'tree> {
    identifiers: HashMap<&'src str, Vec<Node<'tree>>>,
    patched_namespaces: u8,
    first_unsafe_use: RefCell<HashMap<(usize, bool), Option<usize>>>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum ClientKind {
    RequestsSession,
    HttpxClient,
    HttpxAsyncClient,
}

impl ClientKind {
    pub(super) fn label(self) -> &'static str {
        match self {
            Self::RequestsSession => "Requests Session",
            Self::HttpxClient => "HTTPX Client",
            Self::HttpxAsyncClient => "HTTPX AsyncClient",
        }
    }

    pub(super) fn owner(self) -> &'static str {
        match self {
            Self::RequestsSession => "requests.Session()",
            Self::HttpxClient => "httpx.Client()",
            Self::HttpxAsyncClient => "httpx.AsyncClient()",
        }
    }

    fn is_async(self) -> bool {
        self == Self::HttpxAsyncClient
    }

    fn call_matches(self, call: Node<'_>, repeated: bool) -> bool {
        if self.is_async() {
            is_awaited(call)
        } else {
            !repeated || !is_awaited(call)
        }
    }
}

impl<'src, 'tree> Index<'src, 'tree> {
    pub(super) fn index_http_client_initializer(
        &mut self,
        node: Node<'tree>,
        target: Node<'tree>,
        scope: usize,
        direct: bool,
        depth: usize,
    ) -> bool {
        let (value, name) = match node.kind() {
            "assignment" if !direct && target.kind() == "identifier" => {
                (node.child_by_field_name("right"), Some(target))
            }
            "as_pattern" if with_statement(node).is_some() => (
                children(node).find(|child| !child.is_extra()),
                context_alias(target),
            ),
            _ => return false,
        };
        let (Some(value), Some(name)) = (value, name) else {
            return false;
        };
        // The repeated-client checks require a default client at the use
        // site. Retain other calls too for configured clients and databases.
        if !unwrap_parentheses(value).is_some_and(|value| value.kind() == "call")
            && self.awaited_connect(value).is_none()
        {
            return false;
        }
        self.bind_target(
            name,
            scope,
            node.end_byte(),
            Origin::ClientInitializer(value),
            depth,
        );
        true
    }

    pub(super) fn only_requests_auth_lookup(&self, mutation: &Mutation<'_, 'tree>) -> bool {
        let MutationTarget::Attribute(target) = mutation.target else {
            return false;
        };
        let Some((outer, assignment)) = parent_expression(target) else {
            return false;
        };
        if assignment.kind() != "assignment"
            || assignment.child_by_field_name("left") != Some(outer)
        {
            return false;
        }
        target
            .child_by_field_name("attribute")
            .is_some_and(|member| self.text(member) == REQUESTS_AUTH_HELPER)
            && target
                .child_by_field_name("object")
                .and_then(|object| self.resolve(object, mutation.scope, 0))
                .is_some_and(|target| {
                    matches!(target, Resolved::Qualified(name) if name == REQUESTS_AUTH_MODULE)
                })
    }

    pub(super) fn http_namespace_mutations(&self, mutations: &[Mutation<'_, 'tree>]) -> u8 {
        mutations.iter().fold(0, |modules, mutation| {
            let Some((owner, binding)) = self.binding(mutation.scope, mutation.name, usize::MAX)
            else {
                return modules;
            };
            modules
                | match binding.origin {
                    Origin::Import { module, .. } => http_namespace(module),
                    Origin::Alias(value) => self.resolved_http_namespace(value, owner),
                    _ => 0,
                }
        })
    }

    pub(super) fn tracked_http_client(
        &self,
        site: Node<'tree>,
        scope: usize,
        loop_node: Option<Node<'tree>>,
    ) -> Option<(ClientKind, &'src str)> {
        let site = unwrap_parentheses(site)?;
        let repeated = loop_node.is_some();
        let (receiver, call, method) = self.http_method_call(site, repeated)?;
        let anchor = loop_node.unwrap_or(call);
        let name = self.text(receiver);
        let (owner, binding) = self.binding(scope, name, receiver.start_byte())?;
        if scope != owner {
            return None;
        }
        let value = match binding.origin {
            Origin::Alias(value) | Origin::ClientInitializer(value) => value,
            _ => return None,
        };
        let constructor = zero_arg_call(value)?;
        let Resolved::Qualified(qualified) =
            self.resolve(constructor.child_by_field_name("function")?, scope, 0)?
        else {
            return None;
        };
        let client = match qualified.as_str() {
            "requests.Session" | "requests.session" | "requests.sessions.Session" => {
                ClientKind::RequestsSession
            }
            "httpx.Client" => ClientKind::HttpxClient,
            "httpx.AsyncClient" => ClientKind::HttpxAsyncClient,
            _ => return None,
        };
        let namespace = http_namespace(&qualified);
        if self.http_namespace_mutations & namespace != 0 {
            return None;
        }
        let root = outermost(site);
        let body = match self.scopes[scope].kind {
            ScopeKind::Module if !client.is_async() => root,
            ScopeKind::Function { node, is_async, .. } if !client.is_async() || is_async => {
                node.child_by_field_name("body")?
            }
            _ => return None,
        };
        if !client.call_matches(call, repeated) || !contains(body, anchor) {
            return None;
        }
        let declaration = client_declaration(value, anchor, client.is_async())?;
        let references = self
            .http_client_references
            .get_or_init(|| self.reference_index(root));
        if references.patched_namespaces & namespace != 0 {
            return None;
        }
        let uses = references.identifiers.get(name)?;
        let mut horizon = match loop_node {
            Some(loop_node) => loop_node.child_by_field_name("body")?,
            None => call,
        };
        let mut ancestor = anchor.parent();
        while let Some(node) = ancestor.filter(|node| *node != body) {
            // An outer loop can reach a mutation after this loop and then reenter it.
            if matches!(node.kind(), "for_statement" | "while_statement")
                && let Some(outer_body) = node.child_by_field_name("body")
                && contains(outer_body, anchor)
                && !contains(outer_body, declaration)
            {
                horizon = outer_body;
            }
            ancestor = node.parent();
        }
        let first_unsafe = *references
            .first_unsafe_use
            .borrow_mut()
            .entry((declaration.id(), repeated))
            .or_insert_with(|| {
                let start = uses.partition_point(|node| node.start_byte() < body.start_byte());
                let end = uses.partition_point(|node| node.start_byte() < body.end_byte());
                uses[start..end].iter().find_map(|&identifier| {
                    let safe = identifier == declaration
                        || self.name_is_shadowed(identifier, body, name)
                        || parent_expression(identifier).is_some_and(|(_, member)| {
                            self.http_method_call(member, repeated).is_some_and(
                                |(receiver, call, _)| {
                                    receiver == identifier && client.call_matches(call, repeated)
                                },
                            )
                        });
                    (!safe).then(|| identifier.start_byte())
                })
            });
        first_unsafe
            .is_none_or(|position| position >= horizon.end_byte())
            .then_some((client, method))
    }

    fn http_method_call(
        &self,
        member: Node<'tree>,
        repeated: bool,
    ) -> Option<(Node<'tree>, Node<'tree>, &'src str)> {
        if member.kind() != "attribute" {
            return None;
        }
        let receiver = unwrap_parentheses(member.child_by_field_name("object")?)?;
        let method = self.text(member.child_by_field_name("attribute")?);
        if receiver.kind() != "identifier"
            || (repeated && !matches!(method, "get" | "head"))
            || !matches!(
                method,
                "get"
                    | "head"
                    | "request"
                    | "options"
                    | "post"
                    | "put"
                    | "patch"
                    | "delete"
                    | "send"
            )
        {
            return None;
        }
        let (function, call) = parent_expression(member)?;
        (call.kind() == "call" && call.child_by_field_name("function") == Some(function))
            .then_some((receiver, call, method))
    }

    fn reference_index(&self, root: Node<'tree>) -> References<'src, 'tree> {
        let mut references = References {
            identifiers: HashMap::new(),
            patched_namespaces: 0,
            first_unsafe_use: RefCell::new(HashMap::new()),
        };
        let mut cursor = root.walk();
        loop {
            let node = cursor.node();
            if node.kind() == "identifier"
                && !matches!(cursor.field_name(), Some("attribute"))
                && !node.parent().is_some_and(|parent| {
                    parent.kind() == "keyword_argument"
                        && parent.child_by_field_name("name") == Some(node)
                })
            {
                references
                    .identifiers
                    .entry(self.text(node))
                    .or_default()
                    .push(node);
            } else if node.kind() == "call" {
                references.patched_namespaces |= self.patched_http_namespace(node);
            }
            if cursor.goto_first_child() || cursor.goto_next_sibling() {
                continue;
            }
            loop {
                if !cursor.goto_parent() {
                    return references;
                }
                if cursor.goto_next_sibling() {
                    break;
                }
            }
        }
    }

    pub(super) fn sole_identifier_use(
        &self,
        use_site: Node<'tree>,
        body: Node<'tree>,
        declaration: Option<Node<'tree>>,
    ) -> bool {
        let references = self
            .http_client_references
            .get_or_init(|| self.reference_index(outermost(body)));
        let Some(uses) = references.identifiers.get(self.text(use_site)) else {
            return false;
        };
        let first = uses.partition_point(|node| node.start_byte() < body.start_byte());
        let end = uses.partition_point(|node| node.start_byte() < body.end_byte());
        uses[first..end]
            .iter()
            .all(|&node| node == use_site || Some(node) == declaration)
    }

    fn resolved_http_namespace(&self, value: Node<'tree>, scope: usize) -> u8 {
        match self.resolve(value, scope, 0) {
            Some(Resolved::Qualified(name)) => http_namespace(&name),
            _ => 0,
        }
    }

    pub(super) fn http_namespace_patched(&self, site: Node<'tree>, owner: &str) -> bool {
        let namespace = http_namespace(owner);
        self.http_namespace_mutations & namespace != 0
            || self
                .http_client_references
                .get_or_init(|| self.reference_index(outermost(site)))
                .patched_namespaces
                & namespace
                != 0
    }

    pub(super) fn direct_http_call_is_patched(
        &self,
        site: Node<'tree>,
        scope: usize,
        qualified: &str,
    ) -> bool {
        if !matches!(
            qualified.rsplit_once('.').map(|(owner, _)| owner),
            Some("requests" | "requests.api" | "httpx" | "urllib.request")
        ) || !unwrap_parentheses(site).is_some_and(|site| site.kind() == "attribute")
        {
            return false;
        }
        self.lexical_patch_matches(site, |target| {
            target == qualified || self.accesses_http_namespace(site, scope, target)
        })
    }

    pub(super) fn lexical_patch_matches(
        &self,
        site: Node<'tree>,
        matches: impl Fn(&str) -> bool,
    ) -> bool {
        let mut ancestor = site.parent();
        while let Some(node) = ancestor {
            if matches!(node.kind(), "function_definition" | "lambda")
                && node
                    .child_by_field_name("body")
                    .is_some_and(|body| contains(body, site))
            {
                return false;
            }
            if node.kind() == "with_statement"
                && let Some(clause) = children(node).find(|child| child.kind() == "with_clause")
                && children(clause)
                    .filter(|item| {
                        item.kind() == "with_item" && item.end_byte() <= site.start_byte()
                    })
                    .any(|item| {
                        self.lexical_patch_target(item)
                            .is_some_and(|target| matches(&target))
                    })
            {
                return true;
            }
            ancestor = node.parent();
        }
        false
    }

    fn lexical_patch_target(&self, item: Node<'tree>) -> Option<String> {
        let mut context = unwrap_parentheses(item.child_by_field_name("value")?)?;
        if context.kind() == "as_pattern" {
            context = unwrap_parentheses(children(context).find(|child| !child.is_extra())?)?;
        }
        let function = context.child_by_field_name("function")?;
        let scope = self.expression_scope(function);
        let Resolved::Qualified(qualified) = self.resolve(function, scope, 0)? else {
            return None;
        };
        let (method, replacement) = match qualified.as_str() {
            "unittest.mock.patch" | "mock.patch" => ("patch", 1),
            "unittest.mock.patch.object" | "mock.patch.object" => ("object", 2),
            "unittest.mock.patch.multiple" | "mock.patch.multiple" => {
                return self
                    .patches_multiple_sleeps(context, scope)
                    .then(|| "time.sleep".to_owned());
            }
            "unittest.mock.patch.dict" | "mock.patch.dict" => {
                return self
                    .patches_time_dict(context, scope)
                    .then(|| "time.sleep".to_owned());
            }
            _ => return None,
        };
        let patch = self.patch_target(context, method)?;
        let target = if method == "patch" {
            self.patch_name(patch.target, scope)?.to_owned()
        } else {
            let Resolved::Qualified(target) = self.resolve(patch.target, scope, 0)? else {
                return None;
            };
            let member = self.literal_string(self.literal_binding_value(patch.member?, scope)?)?;
            if member.contains('.') {
                return None;
            }
            format!("{target}.{member}")
        };
        let arguments = context.child_by_field_name("arguments")?;
        let keeps_original = children(arguments)
            .filter(|child| !child.is_extra())
            .enumerate()
            .filter_map(|(position, argument)| {
                if argument.kind() == "keyword_argument" {
                    let name = self.text(argument.child_by_field_name("name")?);
                    if !matches!(name, "new" | "wraps" | "side_effect") {
                        return None;
                    }
                    argument.child_by_field_name("value")
                } else {
                    (position == replacement).then_some(argument)
                }
            })
            .any(|value| matches!(self.resolve(value, scope, 0), Some(Resolved::Qualified(name)) if name == target));
        (!keeps_original).then_some(target)
    }

    fn accesses_http_namespace(&self, site: Node<'tree>, scope: usize, target: &str) -> bool {
        let mut current = unwrap_parentheses(site);
        while let Some(object) = current
            .and_then(|current| current.child_by_field_name("object"))
            .and_then(unwrap_parentheses)
            .filter(|object| object.kind() == "attribute")
        {
            if matches!(self.resolve(object, scope, 0), Some(Resolved::Qualified(name)) if name == target)
            {
                return true;
            }
            current = Some(object);
        }
        false
    }

    pub(super) fn sleep_patched(&self, site: Node<'tree>) -> bool {
        let site = unwrap_parentheses(site).unwrap_or(site);
        let owner = site.child_by_field_name("object").unwrap_or(site);
        let local = self.text(owner);
        self.sleep_uncertain
            || self.lexical_patch_matches(site, |target| {
                if target == "time.sleep" {
                    // Replacing a module member leaves a previously imported
                    // function object intact. Patching the local name does not.
                    return site.kind() != "identifier";
                }
                target.rsplit('.').next() == Some(local) || target.ends_with(".time.sleep")
            })
    }

    fn patches_multiple_sleeps(&self, call: Node<'tree>, scope: usize) -> bool {
        let Some(patch) = self.patch_target(call, "multiple") else {
            return false;
        };
        let target = self
            .literal_binding_value(patch.target, scope)
            .and_then(|n| self.literal_string(n));
        let time = target == Some("time")
            || self.text(patch.target) == "time"
            || matches!(self.resolve(patch.target,scope,0), Some(Resolved::Qualified(name)) if name=="time");
        time && call.child_by_field_name("arguments").is_some_and(|args| {
            children(args).any(|arg| {
                arg.kind() == "dictionary_splat"
                    || arg
                        .child_by_field_name("name")
                        .is_some_and(|n| self.text(n) == "sleep")
            })
        })
    }

    fn patch_name(&self, target: Node<'tree>, scope: usize) -> Option<&'src str> {
        let value = self.literal_binding_value(target, scope)?;
        self.literal_string(value).or_else(|| {
            // patch(f"{__name__}.time") has a dynamic module prefix but
            // still replaces the statically named member in that module.
            let mut parts = children(value);
            let end = parts.find(|n| n.kind() == "interpolation")?;
            let suffix = end.next_named_sibling()?;
            (value.kind() == "string"
                && suffix.kind() == "string_content"
                && self.text(suffix).starts_with('.')
                && suffix
                    .next_named_sibling()
                    .is_some_and(|n| n.kind() == "string_end"))
            .then(|| self.text(suffix))
        })
    }

    fn patches_time_dict(&self, call: Node<'tree>, scope: usize) -> bool {
        let Some(patch) = self.patch_target(call, "dict") else {
            return false;
        };
        self.patch_name(patch.target, scope) == Some("time.__dict__")
            || matches!(self.resolve(patch.target, scope, 0), Some(Resolved::Qualified(name)) if name == "time.__dict__")
    }

    pub(super) fn may_patch_sleep(&self, call: Node<'tree>, scope: usize) -> bool {
        let Some(function) = call
            .child_by_field_name("function")
            .and_then(unwrap_parentheses)
        else {
            return false;
        };
        let name = self.text(
            function
                .child_by_field_name("attribute")
                .unwrap_or(function),
        );
        let method = match name {
            "patch_all" | "monkey_patch" | "patch_time" => return true,
            "dict"
                if function.kind() == "attribute"
                    && matches!(self.resolve(function, scope, 0), Some(Resolved::Qualified(q)) if matches!(q.as_str(), "unittest.mock.patch.dict" | "mock.patch.dict")) =>
            {
                name
            }
            "setattr" | "delattr" | "patch" | "object" | "multiple" => name,
            _ if function.kind() == "identifier"
                && matches!(
                    self.binding(scope, name, function.start_byte())
                        .map(|(_, binding)| binding.origin),
                    Some(Origin::Import {
                        module: "mock" | "unittest.mock",
                        item: Some("patch")
                    })
                ) =>
            {
                "patch"
            }
            _ => return false,
        };
        // A resolved context manager only replaces the API inside its with
        // statement. Check individual sites with lexical_patch_matches.
        if matches!(method, "patch" | "object" | "multiple" | "dict")
            && let Some((_, parent)) = parent_expression(call)
        {
            let item = if parent.kind() == "as_pattern" {
                parent_expression(parent).map(|(_, item)| item)
            } else {
                Some(parent)
            };
            if item.is_some_and(|item| {
                item.kind() == "with_item" && self.lexical_patch_target(item).is_some()
            }) {
                return false;
            }
        }
        if method == "multiple" {
            return self.patches_multiple_sleeps(call, scope);
        }
        if method == "dict" {
            return self.patches_time_dict(call, scope);
        }
        let literal = |value| {
            self.literal_binding_value(value, scope)
                .and_then(|v| self.literal_string(v))
        };
        self.patch_target(call, method).is_some_and(|patch| {
            self.patch_name(patch.target, scope)
                .is_some_and(|target| target.ends_with(".sleep") || target.ends_with(".time"))
                || self.text(patch.target) == "time"
                || patch.member.and_then(literal) == Some("sleep")
        })
    }

    fn patched_http_namespace(&self, call: Node<'tree>) -> u8 {
        let Some(function) = call
            .child_by_field_name("function")
            .and_then(unwrap_parentheses)
        else {
            return 0;
        };
        let name = self.text(
            function
                .child_by_field_name("attribute")
                .unwrap_or(function),
        );
        if !matches!(name, "setattr" | "delattr" | "patch" | "object") {
            return 0;
        }
        let Some(DynamicPatch {
            target,
            member,
            removes_attribute,
        }) = self.patch_target(call, name)
        else {
            return 0;
        };
        if target.kind() == "string" {
            if !removes_attribute
                && self.literal_string(target) == Some("requests.sessions.get_netrc_auth")
            {
                return 0;
            }
            return children(target)
                .find(|part| part.kind() == "string_content")
                .map_or(0, |part| http_namespace(self.text(part)));
        }
        let scope = self.expression_scope(target);
        let Some(Resolved::Qualified(name)) = self.resolve(target, scope, 0) else {
            return 0;
        };
        // Replacing the authentication lookup leaves the client and its request APIs intact.
        if !removes_attribute
            && name == REQUESTS_AUTH_MODULE
            && member.and_then(|member| self.literal_string(member)) == Some(REQUESTS_AUTH_HELPER)
        {
            return 0;
        }
        http_namespace(&name)
    }

    fn expression_scope(&self, target: Node<'tree>) -> usize {
        let mut ancestor = target.parent();
        while let Some(node) = ancestor {
            if let Some(&scope) = self.scope_ids.get(&node.id())
                && let Some(body) = node.child_by_field_name("body")
                && contains(body, target)
            {
                return scope;
            }
            ancestor = node.parent();
        }
        0
    }

    fn patch_target(&self, call: Node<'tree>, name: &str) -> Option<DynamicPatch<'tree>> {
        let mut target = None;
        let mut member = None;
        let arguments = call.child_by_field_name("arguments")?;
        for (position, argument) in children(arguments)
            .filter(|child| !child.is_extra())
            .enumerate()
        {
            if argument.kind() == "keyword_argument" {
                match self.text(argument.child_by_field_name("name")?) {
                    "target" | "obj" => target = argument.child_by_field_name("value"),
                    "name" | "attribute" => member = argument.child_by_field_name("value"),
                    _ => {}
                }
            } else if position == 0 {
                target = Some(argument);
            } else if position == 1 && name != "patch" {
                member = Some(argument);
            }
        }
        Some(DynamicPatch {
            target: unwrap_parentheses(target?)?,
            member: member.and_then(unwrap_parentheses),
            removes_attribute: name == "delattr",
        })
    }

    fn name_is_shadowed(&self, identifier: Node<'tree>, body: Node<'tree>, name: &str) -> bool {
        let mut ancestor = identifier.parent();
        while let Some(node) = ancestor.filter(|node| *node != body) {
            // Defaults and decorators are evaluated in the enclosing scope.
            if node.kind() == "function_definition"
                && let Some(&scope) = self.scope_ids.get(&node.id())
                && let Some(function_body) = node.child_by_field_name("body")
                && contains(function_body, identifier)
            {
                let local = &self.scopes[scope];
                return local.bindings.contains_key(name)
                    && !children(function_body).any(|statement| {
                        matches!(statement.kind(), "global_statement" | "nonlocal_statement")
                    });
            }
            ancestor = node.parent();
        }
        false
    }
}

pub(super) fn client_declaration<'tree>(
    value: Node<'tree>,
    use_site: Node<'tree>,
    async_client: bool,
) -> Option<Node<'tree>> {
    initializer_declaration(value, use_site, async_client, false)
}

pub(super) fn initializer_declaration<'tree>(
    value: Node<'tree>,
    use_site: Node<'tree>,
    async_client: bool,
    connection: bool,
) -> Option<Node<'tree>> {
    let parent = value.parent()?;
    match parent.kind() {
        "assignment" if parent.child_by_field_name("right") == Some(value) => {
            let statement = parent
                .parent()
                .filter(|n| n.kind() == "expression_statement")?;
            let block = statement
                .parent()
                .filter(|n| matches!(n.kind(), "block" | "module"))?;
            let mut entry = use_site;
            while entry.parent()? != block {
                entry = entry.parent()?;
            }
            (statement.end_byte() <= entry.start_byte())
                .then(|| parent.child_by_field_name("left"))
                .flatten()
        }
        "as_pattern" => {
            let statement = with_statement(parent)?;
            let is_async = statement
                .child(0)
                .is_some_and(|child| child.kind() == "async");
            let body = statement.child_by_field_name("body")?;
            // A connection can supply a cursor to a later item of the same
            // with statement, before entry into the shared body.
            let later_item = connection
                && parent.end_byte() <= use_site.start_byte()
                && use_site.end_byte() <= body.start_byte()
                && contains(statement, use_site);
            if is_async != async_client || !(contains(body, use_site) || later_item) {
                return None;
            }
            context_alias(parent.child_by_field_name("alias")?)
        }
        _ => None,
    }
}

fn context_alias(target: Node<'_>) -> Option<Node<'_>> {
    let name = unwrap_parentheses(children(target).find(|node| !node.is_extra())?)?;
    (name.kind() == "identifier").then_some(name)
}

fn with_statement(pattern: Node<'_>) -> Option<Node<'_>> {
    let (_, item) = parent_expression(pattern)?;
    if item.kind() != "with_item" {
        return None;
    }
    let clause = item.parent().filter(|node| node.kind() == "with_clause")?;
    clause
        .parent()
        .filter(|node| node.kind() == "with_statement")
}

fn http_namespace(qualified: &str) -> u8 {
    match qualified.split('.').next() {
        Some("requests") => 1,
        Some("httpx") => 2,
        _ => 0,
    }
}

fn zero_arg_call(value: Node<'_>) -> Option<Node<'_>> {
    let call = unwrap_parentheses(value)?;
    let arguments = call.child_by_field_name("arguments")?;
    (call.kind() == "call"
        && arguments.kind() == "argument_list"
        && children(arguments).all(|child| child.is_extra()))
    .then_some(call)
}

fn contains(container: Node<'_>, element: Node<'_>) -> bool {
    container.start_byte() <= element.start_byte() && element.end_byte() <= container.end_byte()
}

fn outermost(mut node: Node<'_>) -> Node<'_> {
    while let Some(parent) = node.parent() {
        node = parent;
    }
    node
}

fn parent_expression(mut node: Node<'_>) -> Option<(Node<'_>, Node<'_>)> {
    loop {
        let parent = node.parent()?;
        if parent.kind() != "parenthesized_expression" {
            return Some((node, parent));
        }
        node = parent;
    }
}

pub(super) fn is_awaited(call: Node<'_>) -> bool {
    parent_expression(call).is_some_and(|(_, node)| node.kind() == "await")
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    fn clients(source: &str) -> Vec<String> {
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_python::LANGUAGE.into())
            .unwrap();
        let tree = parser.parse(source, None).unwrap();
        let root = tree.root_node();
        assert!(!root.has_error(), "invalid test fixture");
        super::super::scan(root, source.as_bytes(), Path::new("job.py"), "python")
            .into_iter()
            .filter(|finding| finding.id == "perf.python.http_repeated_request")
            .map(|finding| {
                finding
                    .labels
                    .into_iter()
                    .find(|(label, _)| label == "Client")
                    .expect("client label")
                    .1
            })
            .collect()
    }

    #[test]
    fn construction_must_dominate_the_repeating_loop() {
        let found = clients(
            r#"import httpx
from requests import Session as MakeSession

def branch_local(rows, enabled):
    if enabled:
        client = httpx.Client()
        for row in rows:
            client.get("https://example.test")
        client.close()

def branch_only(rows, enabled):
    if enabled:
        client = httpx.Client()
    for row in rows:
        client.get("https://example.test")

def inner_only(rows):
    for row in rows:
        client = httpx.Client()
        for _ in range(1):
            client.get("https://example.test")

def with_client(rows):
    with MakeSession() as client:
        for row in rows:
            client.get("https://example.test")

async def async_with_client(rows):
    async with (httpx.AsyncClient() as client):
        for row in rows:
            await ((client).head("https://example.test"))

async def async_without_await(rows):
    async with httpx.AsyncClient() as client:
        for row in rows:
            client.head("https://example.test")
"#,
        );
        assert_eq!(
            found,
            ["HTTPX Client", "Requests Session", "HTTPX AsyncClient"]
        );
    }

    #[test]
    fn escaping_or_mutating_the_client_prevents_proof() {
        let found = clients(
            r#"import httpx

def escaped(rows):
    client = httpx.Client()
    alias = client
    for row in rows:
        client.get("https://example.test")

def headers(rows):
    client = httpx.Client()
    client.headers.update({"Accept": "text/plain"})
    for row in rows:
        client.get("https://example.test")

def patched(rows):
    client = httpx.Client()
    setattr(client, "get", custom_get)
    for row in rows:
        client.get("https://example.test")

def escaped_method(rows):
    client = httpx.Client()
    callback(client.get)
    for row in rows:
        client.get("https://example.test")

def later_mutation(groups, rows):
    client = httpx.Client()
    for group in groups:
        for row in rows:
            client.get("https://example.test")
        client.headers.update({"X-Group": group})

def cleanup(rows):
    client = httpx.Client()
    for row in rows:
        client.get("https://example.test")
    client.close()
"#,
        );
        assert_eq!(found, ["HTTPX Client"]);
    }

    #[test]
    fn namespace_mutation_can_patch_an_imported_constructor() {
        for mutation in [
            "httpx.Client.get = custom_get",
            "setattr(httpx.Client, 'get', custom_get)",
            "patch.object(httpx.Client, 'get', custom_get)",
        ] {
            let source = format!(
                "import httpx\nfrom httpx import Client as MakeClient\n{mutation}\n\
                 client = MakeClient()\n\
                 for row in rows:\n    client.get('https://example.test')\n"
            );
            assert!(clients(&source).is_empty(), "{mutation}");
        }
    }

    #[test]
    fn exact_auth_lookup_patches_leave_requests_sessions_available() {
        let cases = [
            ("sessions.get_netrc_auth = custom_auth", true),
            ("setattr(sessions, 'get_netrc_auth', custom_auth)", true),
            ("delattr(sessions, 'get_netrc_auth')", false),
            ("del sessions.get_netrc_auth", false),
            (
                "patch.object(sessions, 'get_netrc_auth', custom_auth)",
                true,
            ),
            (
                "patch.object(new=custom_auth, target=sessions, attribute='get_netrc_auth')",
                true,
            ),
            ("patch('requests.sessions.get_netrc_auth')", true),
            ("setattr(requests, 'sessions', replacement)", false),
            ("setattr(sessions, member_name, replacement)", false),
            (
                "patch.object(sessions, new='get_netrc_auth', attribute='Session')",
                false,
            ),
            ("patch('requests.sessions')", false),
            ("patch('requests.sessions.get_netrc_auth.__code__')", false),
            ("sessions.Session = replacement", false),
        ];
        for (mutation, keeps_proof) in cases {
            let source = format!(
                "import requests\nfrom requests import sessions\n\n\
                 {mutation}\n\n\
                 client = requests.Session()\n\n\
                 for row in rows:\n    client.get('https://example.test')\n"
            );
            let expected = if keeps_proof {
                &["Requests Session"][..]
            } else {
                &[]
            };
            assert_eq!(clients(&source), expected, "{mutation}");
        }
    }
}
