//! Literal request arguments that can be compared without disclosing their values.

use super::{Index, MAX_DEPTH, Origin, children, unwrap_parentheses};
use tree_sitter::Node;

#[derive(Default)]
struct ReadArguments<'tree> {
    url: Option<Node<'tree>>,
    params: Option<Node<'tree>>,
    headers: Option<Node<'tree>>,
    timeout: Option<Node<'tree>>,
}

impl<'src, 'tree> Index<'src, 'tree> {
    pub(super) fn fixed_read_request(
        &self,
        call: Node<'tree>,
        site: Node<'tree>,
        scope: usize,
    ) -> Option<&'static str> {
        let site = unwrap_parentheses(site)?;
        let method = match (
            site.kind(),
            self.text(site.child_by_field_name("attribute")?),
        ) {
            ("attribute", "get") => "GET",
            ("attribute", "head") => "HEAD",
            _ => return None,
        };
        let arguments = call
            .child_by_field_name("arguments")
            .filter(|arguments| arguments.kind() == "argument_list")?;
        let mut bound = ReadArguments::default();
        for (position, argument) in children(arguments)
            .filter(|child| !child.is_extra())
            .enumerate()
        {
            if argument.kind() == "keyword_argument" {
                let slot = match self.text(argument.child_by_field_name("name")?) {
                    "url" => &mut bound.url,
                    "params" => &mut bound.params,
                    "headers" => &mut bound.headers,
                    "timeout" => &mut bound.timeout,
                    _ => return None,
                };
                if slot
                    .replace(argument.child_by_field_name("value")?)
                    .is_some()
                {
                    return None;
                }
            } else if position == 0 && !matches!(argument.kind(), "list_splat" | "dictionary_splat")
            {
                bound.url = Some(argument);
            } else {
                return None;
            }
        }
        let url = self.literal_string(self.literal_binding_value(bound.url?, scope)?)?;
        if !absolute_http_url(url)
            || bound
                .params
                .is_some_and(|params| !self.fixed_query(params, scope))
            || bound
                .headers
                .is_some_and(|headers| !self.fixed_headers(headers, scope))
            || bound
                .timeout
                .is_some_and(|timeout| !self.fixed_timeout(timeout, scope))
        {
            return None;
        }
        Some(method)
    }

    pub(super) fn literal_binding_value(
        &self,
        mut node: Node<'tree>,
        mut scope: usize,
    ) -> Option<Node<'tree>> {
        for _ in 0..MAX_DEPTH {
            node = unwrap_parentheses(node)?;
            if node.kind() != "identifier" {
                return Some(node);
            }
            let (defining_scope, binding) =
                self.binding(scope, self.text(node), node.start_byte())?;
            let Origin::Alias(value) = binding.origin else {
                return None;
            };
            node = value;
            scope = defining_scope;
        }
        None
    }

    pub(super) fn literal_string(&self, node: Node<'tree>) -> Option<&'src str> {
        let (body, _) = self.string_literal_body(node)?;
        // Work from unescaped literals to simplify checks on URL and header syntax.
        (!body.contains('\\')).then_some(body)
    }

    pub(super) fn string_literal_body(&self, node: Node<'tree>) -> Option<(&'src str, bool)> {
        if node.kind() != "string" || node.has_error() {
            return None;
        }
        let mut parts = children(node);
        let opening = parts
            .next()
            .filter(|child| child.kind() == "string_start")?;
        let closing = parts.last().filter(|child| child.kind() == "string_end")?;
        let delimiter = self.text(opening);
        let raw = delimiter.starts_with(['r', 'R']);
        let delimiter = if raw { &delimiter[1..] } else { delimiter };
        if !matches!(delimiter, "'" | "\"" | "'''" | "\"\"\"") {
            return None;
        }
        let body =
            std::str::from_utf8(self.bytes.get(opening.end_byte()..closing.start_byte())?).ok()?;
        Some((body, raw))
    }

    fn fixed_query(&self, node: Node<'tree>, scope: usize) -> bool {
        fixed_dict(node, |key, value| {
            self.literal_binding_value(key, scope)
                .and_then(|key| self.literal_string(key))
                .is_some()
                && self
                    .literal_binding_value(value, scope)
                    .is_some_and(|value| match value.kind() {
                        "integer" | "float" | "true" | "false" | "none" => true,
                        "unary_operator" => {
                            value
                                .child(0)
                                .is_some_and(|operator| matches!(operator.kind(), "+" | "-"))
                                && value
                                    .child_by_field_name("argument")
                                    .is_some_and(|operand| {
                                        matches!(operand.kind(), "integer" | "float")
                                    })
                        }
                        _ => self.literal_string(value).is_some(),
                    })
        })
    }

    fn fixed_headers(&self, node: Node<'tree>, scope: usize) -> bool {
        fixed_dict(node, |key, value| {
            self.literal_binding_value(key, scope)
                .and_then(|key| self.literal_string(key))
                .is_some_and(|name| {
                    ["Accept", "Accept-Encoding", "Accept-Language", "User-Agent"]
                        .iter()
                        .any(|allowed| name.eq_ignore_ascii_case(allowed))
                })
                && self
                    .literal_binding_value(value, scope)
                    .and_then(|value| self.literal_string(value))
                    .is_some_and(|value| {
                        value
                            .bytes()
                            .all(|byte| byte.is_ascii_graphic() || byte == b' ')
                    })
        })
    }

    fn fixed_timeout(&self, node: Node<'tree>, scope: usize) -> bool {
        let Some(node) = self.literal_binding_value(node, scope) else {
            return false;
        };
        let seconds = |node| {
            let Some(number) = self.literal_binding_value(node, scope) else {
                return false;
            };
            matches!(number.kind(), "integer" | "float")
                && self
                    .text(number)
                    .replace('_', "")
                    .parse::<f64>()
                    .is_ok_and(|value| value.is_finite() && value > 0.0)
        };
        match node.kind() {
            "none" => true,
            "tuple" => {
                let mut values = children(node).filter(|child| !child.is_extra());
                match (values.next(), values.next(), values.next()) {
                    (Some(connect), Some(read), None) => seconds(connect) && seconds(read),
                    _ => false,
                }
            }
            _ => seconds(node),
        }
    }
}

fn fixed_dict<'tree>(
    node: Node<'tree>,
    mut pair: impl FnMut(Node<'tree>, Node<'tree>) -> bool,
) -> bool {
    unwrap_parentheses(node)
        .filter(|node| node.kind() == "dictionary")
        .is_some_and(|node| {
            children(node)
                .filter(|child| !child.is_extra())
                .all(|entry| {
                    entry.kind() == "pair"
                        && entry
                            .child_by_field_name("key")
                            .zip(entry.child_by_field_name("value"))
                            .is_some_and(|(key, value)| pair(key, value))
                })
        })
}

pub(super) fn absolute_http_url(url: &str) -> bool {
    let Some((scheme, rest)) = url.split_once("://") else {
        return false;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    (scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("https"))
        && !authority.is_empty()
        && !url
            .chars()
            .any(|character| character.is_control() || character.is_whitespace())
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    fn repeated(request: &str) -> Vec<crate::commands::scan::Diag> {
        let source = format!(
            r#"import httpx

def load(items, options):
    client = httpx.Client()
    endpoint = "https://example.test/private-url-marker"
    language = "private-query-marker"
    timeout = (2, 4)
    for item in items:
        {request}
"#
        );
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_python::LANGUAGE.into())
            .unwrap();
        let tree = parser.parse(&source, None).unwrap();
        assert!(!tree.root_node().has_error(), "{request}");
        super::super::scan(
            tree.root_node(),
            source.as_bytes(),
            Path::new("job.py"),
            "python",
        )
        .into_iter()
        .filter(|finding| finding.id == "perf.python.http_repeated_request")
        .collect()
    }

    #[test]
    fn recognizes_fixed_arguments_without_exporting_request_values() {
        for request in [
            r#"client.get(url=endpoint, timeout=timeout, params={"lang": language, "page": 1, "sort": -1})"#,
            r#"result = client.head(r"https://example.test/private-url-marker", headers={"Accept": "application/json"})"#,
            r#"client.get(endpoint, timeout=2.5, params={"limit": 2, "archived": False})"#,
        ] {
            let found = repeated(request);
            assert_eq!(found.len(), 1, "{request}: {found:?}");
            assert_eq!(
                found[0].confidence,
                Some(crate::evidence::Confidence::Medium)
            );
            assert_eq!(found[0].line, 9);
            let output = serde_json::to_string(&found).unwrap();
            for fragment in [
                "private-url-marker",
                "private-query-marker",
                "application/json",
            ] {
                assert!(!output.contains(fragment), "{output}");
            }
        }
    }

    #[test]
    fn skips_changing_unsupported_and_conditional_request_arguments() {
        for request in [
            r#"client.get(item)"#,
            r#"client.get(f"https://example.test/{item}")"#,
            r#"client.get("/relative")"#,
            r#"client.get(b"https://example.test/resource")"#,
            r#"client.get(endpoint, **options)"#,
            r#"client.get(endpoint, params=options)"#,
            r#"client.get(endpoint, params={"page": item})"#,
            r#"client.get(endpoint, params={**options})"#,
            r#"client.get(endpoint, timeout=item)"#,
            r#"client.get(endpoint, headers={"Accept": item})"#,
            r#"client.get(endpoint, headers={"If-None-Match": "cached"})"#,
            r#"client.get(endpoint, cookies={"session": "fixed"})"#,
            r#"client.get(endpoint, params={"page": 1}, params={"page": 2})"#,
            r#"client.get(endpoint, url=endpoint)"#,
            r#"client.post(endpoint)"#,
        ] {
            assert!(repeated(request).is_empty(), "{request}");
        }
    }
}
