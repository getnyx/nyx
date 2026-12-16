//! Repeated HTTP setup and cache work visible in Python's existing scope walk.

use super::{
    Confidence, Diag, HttpArguments, Index, MAX_DEPTH, Origin, Resolved, ScopeKind, children,
    diagnostic, fresh_receiver, unwrap_parentheses,
};
use crate::advisory::query_loops::{can_repeat_at, literal_iterable_count};
use std::path::Path;
use tree_sitter::Node;

const EAGER_DEFAULT: &str = "perf.python.eager_dict_default";
const HTTP_CLIENT: &str = "perf.python.http_client_per_iteration";
const REPEATED_HTTP: &str = "perf.python.http_repeated_request";
const UNBOUNDED_CACHE: &str = "perf.python.unbounded_cache";
const DEFERRED_CACHE: &str = "perf.python.cached_deferred_result";
const DOUBLE_JSON: &str = "perf.python.http_json_double_encode";
const REPEATED_LOOKUP: &str = "perf.python.redundant_dict_lookup";

pub(super) fn has_candidate(bytes: &[u8]) -> bool {
    let contains = |word: &[u8]| bytes.windows(word.len()).any(|part| part == word);
    [b"requests".as_slice(), b"httpx", b"functools"]
        .into_iter()
        .any(contains)
        || (bytes.contains(&b'{') || contains(b"**"))
            && [b"get".as_slice(), b"setdefault", b" in "]
                .into_iter()
                .any(contains)
}

pub(super) enum WorkPattern<'tree> {
    EagerDefault {
        computation: Node<'tree>,
        method: &'static str,
    },
    FreshHttpClient {
        site: Node<'tree>,
        loop_line: usize,
        client: &'static str,
        fixed_url: bool,
    },
    RepeatedHttpRequest {
        site: Node<'tree>,
        loop_line: usize,
        client: &'static str,
        method: &'static str,
    },
    DoubleEncodedJson {
        payload: Node<'tree>,
    },
    RepeatedLookup {
        condition: Node<'tree>,
        loop_line: usize,
    },
}

impl WorkPattern<'_> {
    pub(super) fn diagnostic(&self, path: &Path) -> Diag {
        match *self {
            Self::EagerDefault {
                computation,
                method,
            } => {
                let point = computation.start_position();
                let mut finding = diagnostic(
                    path,
                    point.row + 1,
                    point.column + 1,
                    EAGER_DEFAULT,
                    Confidence::High,
                    format!(
                        "Python evaluates this default before `dict.{method}` looks up the key, even on a hit."
                    ),
                );
                finding.labels.push((
                    "Review".into(),
                    "If the default computation is meant for misses, move it into the miss branch. Preserve any side effects and handling for stored None values.".into(),
                ));
                finding
            }
            Self::FreshHttpClient {
                site,
                loop_line,
                client,
                fixed_url,
            } => {
                let point = site.start_position();
                let mut finding = diagnostic(
                    path,
                    point.row + 1,
                    point.column + 1,
                    HTTP_CLIENT,
                    Confidence::High,
                    format!(
                        "This HTTP call creates a fresh client when the loop at line {loop_line} reaches it."
                    ),
                );
                finding.labels.push(("Client".into(), client.into()));
                if fixed_url {
                    finding.labels.push((
                        "Request".into(),
                        "URL is constant across iterations.".into(),
                    ));
                }
                finding.labels.push((
                    "Review".into(),
                    "Consider reusing a client outside the loop if requests can share connection, cookie, and authentication state.".into(),
                ));
                finding
            }
            Self::RepeatedHttpRequest {
                site,
                loop_line,
                client,
                method,
            } => {
                let point = site.start_position();
                let mut finding = diagnostic(
                    path,
                    point.row + 1,
                    point.column + 1,
                    REPEATED_HTTP,
                    Confidence::Medium,
                    format!(
                        "This {method} uses the same URL and request arguments through a reused client in the loop at line {loop_line}."
                    ),
                );
                finding.labels.push(("Client".into(), client.into()));
                finding.labels.push((
                    "Review".into(),
                    "If iterations can share one response, make the request before the loop. Check freshness, session state, and how failures should be handled.".into(),
                ));
                finding
            }
            Self::DoubleEncodedJson { payload } => {
                let point = payload.start_position();
                let mut finding = diagnostic(
                    path,
                    point.row + 1,
                    point.column + 1,
                    DOUBLE_JSON,
                    Confidence::High,
                    "This value is serialized by `json.dumps` before the HTTP client's JSON encoder serializes it again.",
                );
                finding.labels.push((
                    "Review".into(),
                    "Check the API's request schema. Pass the Python object directly if the endpoint expects its JSON representation rather than a JSON string.".into(),
                ));
                finding
            }
            Self::RepeatedLookup {
                condition,
                loop_line,
            } => {
                let point = condition.start_position();
                let mut finding = diagnostic(
                    path,
                    point.row + 1,
                    point.column + 1,
                    REPEATED_LOOKUP,
                    Confidence::High,
                    format!(
                        "On a hit, this expression looks up the same key twice in the loop at line {loop_line}."
                    ),
                );
                finding.labels.push((
                    "Review".into(),
                    "Consider a single dict.get with the existing literal fallback when the lookup needs no custom key behavior or concurrency handling.".into(),
                ));
                finding
            }
        }
    }
}

impl<'tree> Index<'_, 'tree> {
    pub(super) fn work_pattern(
        &self,
        call: Node<'tree>,
        site: Node<'tree>,
        scope: usize,
        resolved: Option<&Resolved>,
        tracked_client: bool,
        requests_arguments: Option<&HttpArguments<'tree>>,
    ) -> Option<WorkPattern<'tree>> {
        if let Some((receiver, method)) = self.dict_lookup(site)
            && self.dictionary_binding(receiver, scope, 0)
        {
            let mut args = positional(call)?;
            let _key = args.next()?;
            let computation = unwrap_parentheses(args.next()?)?;
            if args.next().is_none()
                && matches!(
                    computation.kind(),
                    "call"
                        | "await"
                        | "list_comprehension"
                        | "set_comprehension"
                        | "dictionary_comprehension"
                )
            {
                return Some(WorkPattern::EagerDefault {
                    computation,
                    method,
                });
            }
        }

        if let Some(method) = self.fixed_read_request(call, site, scope)
            && let Some(loop_node) = self.repeated_request_loop(call, scope)
            && let Some((client, _)) = self.tracked_http_client(site, scope, Some(loop_node))
        {
            return Some(WorkPattern::RepeatedHttpRequest {
                site,
                loop_line: loop_node.start_position().row + 1,
                client: client.label(),
                method,
            });
        }

        let Resolved::Qualified(name) = resolved? else {
            return None;
        };
        let (owner, method) = name.rsplit_once('.')?;
        if !matches!(
            method,
            "get" | "head" | "post" | "put" | "patch" | "request"
        ) {
            return None;
        }
        let httpx_arguments;
        let arguments = match owner {
            "requests" | "requests.api" | "requests.Session()" => requests_arguments,
            "httpx" | "httpx.Client()" | "httpx.AsyncClient()"
                if owner == "httpx" || tracked_client || fresh_receiver(site) =>
            {
                httpx_arguments = self.httpx_arguments(call, owner == "httpx", method);
                httpx_arguments.as_ref()
            }
            _ => None,
        }?;
        if matches!(method, "post" | "put" | "patch" | "request")
            && !arguments.has_competing_body()
            && let Some(value) = arguments.json
            && let Some(payload) = self.json_dump_payload(value, scope)
        {
            return Some(WorkPattern::DoubleEncodedJson { payload });
        }
        if tracked_client || !matches!(method, "get" | "head") {
            return None;
        }
        let client = if owner.starts_with("httpx") {
            "HTTPX Client"
        } else {
            "Requests Session"
        };
        let loop_line = self.repeating_loop(call, scope)?;
        let fixed_url = self.has_fixed_url(call, scope);
        Some(WorkPattern::FreshHttpClient {
            site,
            loop_line,
            client,
            fixed_url,
        })
    }

    pub(super) fn repeated_dict_lookup(
        &self,
        ternary: Node<'tree>,
        scope: usize,
    ) -> Option<WorkPattern<'tree>> {
        let mut parts = children(ternary).filter(|child| !child.is_extra());
        let lookup = unwrap_parentheses(parts.next()?)?;
        let condition = unwrap_parentheses(parts.next()?)?;
        let fallback = unwrap_parentheses(parts.next()?)?;
        if parts.next().is_some()
            || lookup.kind() != "subscript"
            || condition.kind() != "comparison_operator"
            || !matches!(fallback.kind(), "none" | "true" | "false" | "integer")
        {
            return None;
        }
        let mut cursor = condition.walk();
        let mut operators = condition.children_by_field_name("operators", &mut cursor);
        if operators.next()?.kind() != "in" || operators.next().is_some() {
            return None;
        }
        let mut operands = children(condition).filter(|child| !child.is_extra());
        let key = unwrap_parentheses(operands.next()?)?;
        let receiver = unwrap_parentheses(operands.next()?)?;
        if operands.next().is_some() || !self.dictionary_binding(receiver, scope, 0) {
            return None;
        }
        let actual_receiver = unwrap_parentheses(lookup.child_by_field_name("value")?)?;
        let mut cursor = lookup.walk();
        let mut actual_keys = lookup.children_by_field_name("subscript", &mut cursor);
        let actual_key = unwrap_parentheses(actual_keys.next()?)?;
        if actual_keys.next().is_some()
            || actual_receiver.kind() != "identifier"
            || self.text(actual_receiver) != self.text(receiver)
            || key.kind() != actual_key.kind()
            || self.text(key) != self.text(actual_key)
            || !(matches!(key.kind(), "identifier" | "integer") || self.literal_url(key, scope))
        {
            return None;
        }
        Some(WorkPattern::RepeatedLookup {
            condition,
            loop_line: self.repeating_loop(ternary, scope)?,
        })
    }

    fn dict_lookup(&self, site: Node<'tree>) -> Option<(Node<'tree>, &'static str)> {
        let site = unwrap_parentheses(site)?;
        if site.kind() != "attribute" {
            return None;
        }
        let location = site.child_by_field_name("attribute")?;
        let method = match self.text(location) {
            "get" => "get",
            "setdefault" => "setdefault",
            _ => return None,
        };
        Some((site.child_by_field_name("object")?, method))
    }

    fn dictionary_binding(&self, node: Node<'tree>, scope: usize, depth: usize) -> bool {
        let Some(node) = unwrap_parentheses(node) else {
            return false;
        };
        if depth >= MAX_DEPTH || node.kind() != "identifier" {
            return false;
        }
        let Some((scope, binding)) = self.binding(scope, self.text(node), node.start_byte()) else {
            return false;
        };
        match binding.origin {
            Origin::KeywordArguments => true,
            Origin::Alias(value) => unwrap_parentheses(value).is_some_and(|value| {
                matches!(value.kind(), "dictionary" | "dictionary_comprehension")
                    || self.dictionary_binding(value, scope, depth + 1)
            }),
            _ => false,
        }
    }

    fn json_dump_payload(&self, value: Node<'tree>, scope: usize) -> Option<Node<'tree>> {
        let payload = unwrap_parentheses(value)?;
        if payload.kind() != "call" {
            return None;
        }
        let function = payload.child_by_field_name("function")?;
        let args = payload
            .child_by_field_name("arguments")
            .filter(|n| n.kind() == "argument_list")?;
        if !children(args)
            .filter(|arg| !arg.is_extra())
            .any(|arg| match arg.kind() {
                "keyword_argument" => arg
                    .child_by_field_name("name")
                    .is_some_and(|key| self.text(key) == "obj"),
                "list_splat" | "dictionary_splat" => false,
                _ => true,
            })
        {
            return None;
        }
        matches!(self.resolve(function, scope, 0), Some(Resolved::Qualified(name)) if name == "json.dumps")
            .then_some(payload)
    }

    pub(super) fn httpx_arguments(
        &self,
        call: Node<'tree>,
        top_level: bool,
        method: &str,
    ) -> Option<HttpArguments<'tree>> {
        let args = call
            .child_by_field_name("arguments")
            .filter(|n| n.kind() == "argument_list")?;
        let positional: &[_] = if method == "request" {
            &["method", "url"]
        } else {
            &["url"]
        };
        let sends_body = matches!(method, "post" | "put" | "patch" | "request");
        let mut supplied = Vec::new();
        let mut bound = HttpArguments::default();
        let mut seen_keyword = false;
        for argument in children(args).filter(|arg| !arg.is_extra()) {
            if argument.kind() == "keyword_argument" {
                seen_keyword = true;
                let name = self.text(argument.child_by_field_name("name")?);
                let allowed = matches!(
                    name,
                    "url"
                        | "params"
                        | "headers"
                        | "cookies"
                        | "auth"
                        | "follow_redirects"
                        | "timeout"
                ) || (top_level && matches!(name, "proxy" | "verify" | "trust_env"))
                    || (method == "request" && name == "method")
                    || (sends_body && matches!(name, "content" | "data" | "files" | "json"))
                    || (!top_level && name == "extensions");
                if !allowed || supplied.contains(&name) {
                    return None;
                }
                supplied.push(name);
                bound.record(name, argument.child_by_field_name("value")?);
            } else {
                if seen_keyword || matches!(argument.kind(), "list_splat" | "dictionary_splat") {
                    return None;
                }
                let name = *positional.get(supplied.len())?;
                supplied.push(name);
                bound.record(name, argument);
            }
        }
        positional
            .iter()
            .all(|parameter| supplied.contains(parameter))
            .then_some(bound)
    }

    fn has_fixed_url(&self, call: Node<'tree>, scope: usize) -> bool {
        let Some(args) = call.child_by_field_name("arguments") else {
            return false;
        };
        let mut url = None;
        for argument in children(args).filter(|arg| !arg.is_extra()) {
            if argument.kind() == "keyword_argument" {
                let Some(name) = argument.child_by_field_name("name") else {
                    return false;
                };
                match self.text(name) {
                    "url" if url.is_none() => url = argument.child_by_field_name("value"),
                    "timeout" => {}
                    _ => return false,
                }
            } else if url.is_none() {
                url = Some(argument);
            } else {
                return false;
            }
        }
        url.is_some_and(|url| self.literal_url(url, scope))
    }

    fn literal_url(&self, node: Node<'tree>, scope: usize) -> bool {
        let Some(node) = self.literal_binding_value(node, scope) else {
            return false;
        };
        node.kind() == "string"
            && children(node)
                .find(|child| child.kind() == "string_start")
                .is_some_and(|prefix| {
                    matches!(
                        self.text(prefix).as_bytes().first(),
                        Some(b'\'' | b'\"' | b'r' | b'R')
                    )
                })
            && !children(node).any(|child| child.kind() == "interpolation")
    }

    fn repeating_loop(&self, call: Node<'tree>, scope: usize) -> Option<usize> {
        let mut ancestor = call.parent();
        while let Some(parent) = ancestor {
            match parent.kind() {
                "function_definition" | "class_definition" | "lambda" => return None,
                "for_statement" | "while_statement"
                    if parent.child_by_field_name("body").is_some_and(|body| {
                        body.start_byte() <= call.start_byte() && call.end_byte() <= body.end_byte()
                    }) =>
                {
                    let iterations = if parent.kind() == "for_statement" {
                        self.for_iterations(parent, scope)
                    } else {
                        parent
                            .child_by_field_name("condition")
                            .filter(|node| self.literal_truth(*node, 0) == Some(false))
                            .map(|_| 0)
                    };
                    if iterations == Some(0) {
                        return None;
                    }
                    if iterations != Some(1) && can_repeat_at(parent, call) {
                        return Some(parent.start_position().row + 1);
                    }
                }
                _ => {}
            }
            ancestor = parent.parent();
        }
        None
    }

    pub(super) fn literal_truth(&self, node: Node<'tree>, depth: usize) -> Option<bool> {
        if depth >= MAX_DEPTH {
            return None;
        }
        let node = unwrap_parentheses(node)?;
        match node.kind() {
            "false" | "none" => Some(false),
            "true" => Some(true),
            "integer" | "unary_operator" => self.integer_literal(node).map(|value| value != 0),
            "not_operator" => self
                .literal_truth(node.child_by_field_name("argument")?, depth + 1)
                .map(|value| !value),
            _ => None,
        }
    }

    pub(super) fn integer_literal(&self, node: Node<'tree>) -> Option<i64> {
        let node = unwrap_parentheses(node)?;
        let (number, negative) = if node.kind() == "unary_operator" {
            let negative = match node.child(0)?.kind() {
                "+" => false,
                "-" => true,
                _ => return None,
            };
            (
                unwrap_parentheses(node.child_by_field_name("argument")?)?,
                negative,
            )
        } else {
            (node, false)
        };
        if number.kind() != "integer" {
            return None;
        }
        let digits = self.text(number).replace('_', "");
        let (radix, digits) = match digits.as_bytes() {
            [b'0', b'x' | b'X', ..] => (16, &digits[2..]),
            [b'0', b'o' | b'O', ..] => (8, &digits[2..]),
            [b'0', b'b' | b'B', ..] => (2, &digits[2..]),
            _ => (10, digits.as_str()),
        };
        let magnitude = i128::try_from(u128::from_str_radix(digits, radix).ok()?).ok()?;
        i64::try_from(if negative { -magnitude } else { magnitude }).ok()
    }

    pub(super) fn for_iterations(&self, loop_node: Node<'tree>, scope: usize) -> Option<usize> {
        if let Some(count) = literal_iterable_count(loop_node) {
            return Some(count);
        }
        let iterable = unwrap_parentheses(loop_node.child_by_field_name("right")?)?;
        if iterable.kind() != "call" {
            return None;
        }
        let function = iterable.child_by_field_name("function")?;
        if function.kind() != "identifier"
            || self.text(function) != "range"
            || !self.unshadowed_builtin(scope, "range")
        {
            return None;
        }
        let args: Vec<i128> = positional(iterable)?
            .map(|arg| self.integer_literal(arg).map(i128::from))
            .collect::<Option<_>>()?;
        let (from, to, step) = match args.as_slice() {
            [to] => (0, *to, 1),
            [from, to] => (*from, *to, 1),
            [from, to, step] => (*from, *to, *step),
            _ => return None,
        };
        let span = if step > 0 { to - from } else { from - to };
        Some(if step == 0 || span <= 0 {
            0
        } else if span <= step.abs() {
            1
        } else {
            2
        })
    }

    pub(super) fn unshadowed_builtin(&self, scope: usize, name: &str) -> bool {
        let mut scope = Some(scope);
        while let Some(current) = scope {
            if self.scopes[current].wildcard_import
                || self.scopes[current].bindings.contains_key(name)
            {
                return false;
            }
            scope = self.scopes[current].parent;
        }
        true
    }

    pub(super) fn cached_definitions(&self, path: &Path, findings: &mut Vec<Diag>) {
        for scope in &self.scopes {
            let ScopeKind::Function {
                node,
                is_async,
                is_generator,
            } = scope.kind
            else {
                continue;
            };
            let Some(decorated) = node
                .parent()
                .filter(|node| node.kind() == "decorated_definition")
            else {
                continue;
            };
            let mut decorators = children(decorated).filter(|child| child.kind() == "decorator");
            let Some(decorator) = decorators.next().filter(|_| decorators.next().is_none()) else {
                continue;
            };
            let (Some(scope), Some(expr)) = (
                scope.definition_scope,
                children(decorator).find(|child| !child.is_extra()),
            ) else {
                continue;
            };
            let Some(policy) = self.cache_policy(expr, scope) else {
                continue;
            };
            let point = decorator.start_position();
            if is_async || is_generator {
                let value = if is_async && !is_generator {
                    "coroutine"
                } else {
                    "generator"
                };
                findings.push(diagnostic(
                    path, point.row + 1, point.column + 1, DEFERRED_CACHE, Confidence::High,
                    format!("This decorator caches the {value} object itself. Cache the realized value with a cache that supports the function's execution model."),
                ));
            } else if policy == CachePolicy::Unbounded
                && let Some(parameter) = self.high_cardinality_parameter(node, scope)
            {
                let mut finding = diagnostic(
                    path,
                    point.row + 1,
                    point.column + 1,
                    UNBOUNDED_CACHE,
                    Confidence::Medium,
                    "This function cache has no eviction limit and can retain a result for each distinct input.",
                );
                finding
                    .labels
                    .push(("Cache key".into(), self.text(parameter).into()));
                finding.labels.push((
                    "Review".into(),
                    "Check expected key cardinality and set a size limit when inputs can keep growing.".into(),
                ));
                findings.push(finding);
            }
        }
    }

    fn cache_policy(&self, expr: Node<'tree>, scope: usize) -> Option<CachePolicy> {
        let expr = unwrap_parentheses(expr)?;
        if expr.kind() != "call" {
            return match self.resolve(expr, scope, 0)? {
                Resolved::Qualified(name) if name == "functools.cache" => {
                    Some(CachePolicy::Unbounded)
                }
                Resolved::Qualified(name) if name == "functools.lru_cache" => {
                    Some(CachePolicy::Bounded)
                }
                _ => None,
            };
        }
        let Resolved::Qualified(function) =
            self.resolve(expr.child_by_field_name("function")?, scope, 0)?
        else {
            return None;
        };
        if function != "functools.lru_cache" {
            return None;
        }
        let args = expr
            .child_by_field_name("arguments")
            .filter(|n| n.kind() == "argument_list")?;
        let mut maxsize = None;
        let mut typed = None;
        let mut has_keywords = false;
        for argument in children(args).filter(|arg| !arg.is_extra()) {
            let (name, value) = if argument.kind() == "keyword_argument" {
                has_keywords = true;
                (
                    self.text(argument.child_by_field_name("name")?),
                    argument.child_by_field_name("value")?,
                )
            } else if has_keywords || matches!(argument.kind(), "list_splat" | "dictionary_splat") {
                return None;
            } else {
                (
                    if maxsize.is_none() {
                        "maxsize"
                    } else {
                        "typed"
                    },
                    argument,
                )
            };
            match name {
                "maxsize" if maxsize.is_none() => maxsize = Some(unwrap_parentheses(value)?),
                "typed" if typed.is_none() => {
                    if !matches!(unwrap_parentheses(value)?.kind(), "true" | "false") {
                        return None;
                    }
                    typed = Some(value);
                }
                _ => return None,
            }
        }
        match maxsize {
            None => Some(CachePolicy::Bounded),
            Some(maxsize) if maxsize.kind() == "none" => Some(CachePolicy::Unbounded),
            Some(maxsize)
                if maxsize.kind() == "integer" && self.text(maxsize).parse::<u64>().ok()? > 0 =>
            {
                Some(CachePolicy::Bounded)
            }
            _ => None,
        }
    }

    fn high_cardinality_parameter(&self, node: Node<'tree>, scope: usize) -> Option<Node<'tree>> {
        children(node.child_by_field_name("parameters")?).find_map(|parameter| {
            let ty = parameter.child_by_field_name("type")?;
            let ty = unwrap_parentheses(ty.named_child(0).unwrap_or(ty))?;
            let type_name = self.text(ty);
            if ty.kind() != "identifier"
                || !matches!(type_name, "str" | "bytes" | "int" | "float" | "complex")
                || !self.unshadowed_builtin(scope, type_name)
            {
                return None;
            }
            parameter
                .child_by_field_name("name")
                .or_else(|| parameter.named_child(0))
                .filter(|name| name.kind() == "identifier")
        })
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CachePolicy {
    Unbounded,
    Bounded,
}

fn positional(call: Node<'_>) -> Option<impl Iterator<Item = Node<'_>>> {
    let args = call
        .child_by_field_name("arguments")
        .filter(|node| node.kind() == "argument_list")?;
    if children(args).any(|child| {
        matches!(
            child.kind(),
            "keyword_argument" | "list_splat" | "dictionary_splat"
        )
    }) {
        return None;
    }
    Some(children(args).filter(|child| !child.is_extra()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scan(source: &str) -> Vec<Diag> {
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_python::LANGUAGE.into())
            .unwrap();
        let tree = parser.parse(source, None).unwrap();
        assert!(!tree.root_node().has_error(), "invalid Python fixture");
        super::super::scan(
            tree.root_node(),
            source.as_bytes(),
            Path::new("job.py"),
            "python",
        )
    }

    fn matches<'a>(findings: &'a [Diag], rule: &str) -> Vec<&'a Diag> {
        findings
            .iter()
            .filter(|finding| finding.id == rule)
            .collect()
    }

    #[test]
    fn dictionary_lookups_prove_the_receiver_and_eager_argument() {
        let findings = scan(
            r#"def lookup(key, unknown):
    cache = {}
    cache["fixed"] = 42
    alias = (cache)
    cache.get(key, expensive(key))
    alias.setdefault(key, [parse(value) for value in output])
    cache.setdefault(key, 1)
    cache.get(key, (compute(value) for value in output))
    unknown.setdefault(key, expensive(key))
    cache.get(*arguments)
    cache.setdefault(key=key, default=expensive(key))
    {}.setdefault(key, expensive(key))
"#,
        );
        let eager = matches(&findings, EAGER_DEFAULT);
        assert_eq!(eager.iter().map(|f| f.line).collect::<Vec<_>>(), [5, 6]);
        assert!(
            eager
                .iter()
                .all(|f| f.message.as_deref().unwrap().contains("even on a hit"))
        );
    }

    #[test]
    fn local_rebinding_and_class_or_function_shadows_remain_unknown() {
        let findings = scan(
            r#"cache = {}

def polymorphic(cache, key):
    return cache.setdefault(key, fetch())

def modified(key):
    cache = {}
    cache = load()
    return cache.get(key, fetch())

class Handler:
    cache = {}
    def worker(self, key):
        return self.cache.get(key, fetch())
"#,
        );
        assert!(matches(&findings, EAGER_DEFAULT).is_empty());
    }

    #[test]
    fn keyword_argument_receivers_are_dictionaries_until_rebound() {
        let findings = scan(
            r#"def run(*args, **kwargs):
    return kwargs.setdefault("env", MockEnvironment())

def typed(**options: str):
    options["name"] = "fixed"
    alias = options
    return alias.get("env", build())

def rebound(**options):
    options = load()
    return options.get("env", build())

def shadowed(**kwargs):
    def inner(kwargs):
        return kwargs.get("env", build())

def positional(*options):
    return options.get("env", build())
"#,
        );
        let eager = matches(&findings, EAGER_DEFAULT);
        assert_eq!(eager.iter().map(|f| f.line).collect::<Vec<_>>(), [2, 7]);
    }

    #[test]
    fn proves_fresh_clients_in_repeating_loops_and_marks_fixed_urls() {
        let findings = scan(
            r#"import requests as req
import httpx
from requests import get as download

def worker(ids):
    endpoint = "https://internal.invalid/private-token"
    for item in ids:
        download(endpoint, timeout=3)
        httpx.Client().head(endpoint, headers=item.headers)
        req.Session().get(item.url, timeout=3)
        req.post(endpoint, timeout=3)
"#,
        );
        let loops = matches(&findings, HTTP_CLIENT);
        assert_eq!(loops.iter().map(|f| f.line).collect::<Vec<_>>(), [8, 9, 10]);
        assert_eq!(loops[0].confidence, Some(Confidence::High));
        assert!(loops[0].message.as_deref().unwrap().contains("line 7"));
        assert!(loops[0].labels.iter().any(|(name, _)| name == "Request"));
        assert!(
            loops[1..]
                .iter()
                .all(|f| f.labels.iter().all(|(name, _)| name != "Request"))
        );
        assert!(
            !serde_json::to_string(&findings)
                .unwrap()
                .contains("private-token")
        );
    }

    #[test]
    fn skips_reused_clients_nonrepeating_loops_and_deferred_nested_scopes() {
        let findings = scan(
            r#"import requests
import httpx

def worker(url, rows, options):
    client = requests.Session()
    for row in rows:
        client.get(url)
        httpx.get(url, **options)
        httpx.Client().get(url, verify=False)
        def deferred():
            return requests.get(url)
        callback = lambda: requests.get(url)
    for i in range(1):
        requests.get(url)
    for i in range(0x1):
        requests.get(url)
    for i in range(0, 10_0, 1_00):
        requests.get(url)
    for i in [0]:
        requests.get(url)
    for i in range(4, 0, -5):
        requests.get(url)
    for row in rows:
        requests.get(url)
        break
    for row in rows:
        if skip(row):
            continue
        requests.get(url)
        break
    for row in rows:
        if selected(row):
            httpx.get(url)
        else:
            continue
        break
    for row in []:
        requests.get(url)
    while False:
        requests.get(url)
    while not True:
        httpx.get(url)
"#,
        );
        assert!(matches(&findings, HTTP_CLIENT).is_empty());
    }

    #[test]
    fn one_iteration_inner_loop_can_repeat_with_an_outer_loop() {
        let findings = scan(
            r#"import httpx

def process(urls):
    for endpoint in urls:
        for i in range(1):
            httpx.get(endpoint)
    for item in range(6, 1, -2):
        httpx.get("https://example.invalid", timeout=1)
"#,
        );
        let found = matches(&findings, HTTP_CLIENT);
        assert_eq!(found.iter().map(|f| f.line).collect::<Vec<_>>(), [6, 8]);
        assert!(found[0].message.as_deref().unwrap().contains("line 4"));
        assert!(found[1].message.as_deref().unwrap().contains("line 7"));
    }

    #[test]
    fn unbounded_cache_requires_a_recognized_high_cardinality_parameter() {
        let findings = scan(
            r#"import functools as fn
from functools import cache as memo, lru_cache

@memo
def account(key: str):
    return query(key)

@fn.lru_cache(maxsize=(None), typed=False)
def image(path: bytes):
    return load(path)

@lru_cache
def bounded(key: str):
    return query(key)

@lru_cache(maxsize=512)
def explicitly_bounded(key: int):
    return query(key)

@fn.cache
def options(enabled: bool):
    return query(enabled)

class TypeName:
    class str:
        pass

    @memo
    def shadowed(self, key: str):
        return query(key)
"#,
        );
        let cache = matches(&findings, UNBOUNDED_CACHE);
        assert_eq!(cache.iter().map(|f| f.line).collect::<Vec<_>>(), [4, 8]);
        assert_eq!(cache[0].labels[0].1, "key");
        assert_eq!(cache[1].labels[0].1, "path");
        assert_eq!(cache[0].confidence, Some(Confidence::Medium));
    }

    #[test]
    fn decorators_cache_coroutines_and_generators_not_their_results() {
        let findings = scan(
            r#"from functools import cache, lru_cache

@cache
async def load(key: str):
    return await fetch(key)

@lru_cache(32)
def pages(limit: int):
    yield from query(limit)

@lru_cache(typed=True)
async def bounded(key):
    return await fetch(key)

@lru_cache(maxsize=0)
async def disabled(key):
    return await fetch(key)

@lru_cache(maxsize=UNKNOWN)
async def uncertain(key):
    return await fetch(key)

@cache
@custom
async def wrapped(key):
    return await fetch(key)

def other(cache):
    @cache
    async def nested(key):
        return await fetch(key)
"#,
        );
        let deferred = matches(&findings, DEFERRED_CACHE);
        assert_eq!(
            deferred.iter().map(|f| f.line).collect::<Vec<_>>(),
            [3, 7, 11]
        );
        assert!(
            deferred[0]
                .message
                .as_deref()
                .unwrap()
                .contains("coroutine object")
        );
        assert!(
            deferred[1]
                .message
                .as_deref()
                .unwrap()
                .contains("generator object")
        );
        assert!(matches(&findings, UNBOUNDED_CACHE).is_empty());
    }

    #[test]
    fn http_json_is_already_encoded_only_for_known_serializers_and_clients() {
        let findings = scan(
            r#"import json as codec
import requests
import httpx
from json import dumps as serialize

def send(url, payload):
    requests.post(url, json=codec.dumps(payload))
    httpx.Client().patch(url, json=serialize(payload))
    httpx.request("POST", url, json=serialize(payload))
    requests.post(url, data=codec.dumps(payload))
    requests.post(url, json=payload)
    requests.post(url, json=other_encoder(payload))
    requests.post(url, json=serialize(payload), **options)
    httpx.get(url, json=serialize(payload))
    custom.post(url, json=serialize(payload))
    requests.post(url, {"field": "value"}, json=serialize(payload))
    httpx.post(url, content=b"raw", json=serialize(payload))
    requests.post(url, files=attachments, json=serialize(payload))
    httpx.post(url, json=serialize(skipkeys=True))
    httpx.post(url, content=None, json=serialize(obj=payload))
    requests.post(url, None, serialize(payload))

def shadowed(url, payload, codec):
    requests.post(url, json=codec.dumps(payload))
"#,
        );
        let double = matches(&findings, DOUBLE_JSON);
        assert_eq!(
            double.iter().map(|f| f.line).collect::<Vec<_>>(),
            [7, 8, 9, 20, 21]
        );
        assert!(
            double
                .iter()
                .all(|f| f.message.as_deref().unwrap().contains("encoder"))
        );
    }

    #[test]
    fn repeated_dictionary_hits_require_the_same_safe_lookup_and_a_literal_miss() {
        let findings = scan(
            r#"def review(keys, mapping):
    cache = {}
    for key in keys:
        a = cache[key] if key in cache else None
        b = cache["state"] if "state" in cache else False
        c = cache[other] if key in cache else None
        d = cache[compute()] if compute() in cache else None
        e = cache[key] if key in cache else compute()
        f = mapping[key] if key in mapping else None
        g = cache[key] if key not in cache else None
        h = cache[key] if first < key in cache else None
    only_once = cache[key] if key in cache else None
    for key in range(1):
        not_repeated = cache[key] if key in cache else None
    for key in keys:
        if skip(key):
            continue
        once = cache[key] if key in cache else None
        break
"#,
        );
        let found = matches(&findings, REPEATED_LOOKUP);
        assert_eq!(found.iter().map(|f| f.line).collect::<Vec<_>>(), [4, 5]);
        assert!(
            found[0]
                .message
                .as_deref()
                .unwrap()
                .contains("loop at line 3")
        );
    }
}
