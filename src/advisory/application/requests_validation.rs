//! Requests inputs that fail before a connection can send the request.

use super::{
    HttpArguments, Index, MAX_DEPTH, Origin, Resolved, ScopeKind, children, unwrap_parentheses,
};
use std::borrow::Cow;
use std::collections::HashSet;
use tree_sitter::Node;

impl<'src, 'tree> Index<'src, 'tree> {
    pub(super) fn requests_rejects_before_send(
        &self,
        arguments: &HttpArguments<'tree>,
        scope: usize,
    ) -> bool {
        arguments.url.is_some_and(|url| {
            let rejects_unsupported_scheme = arguments.auth.is_none_or(|auth| {
                self.literal_binding_value(auth, scope)
                    .is_some_and(|auth| self.auth_preserves_url(auth))
            });
            let invalid = |value| {
                self.request_string(value)
                    .is_some_and(|url| invalid_url(&url, rejects_unsupported_scheme))
            };
            self.literal_binding_value(url, scope).is_some_and(invalid)
                || self.all_pytest_values(url, scope, invalid)
        }) || arguments.headers.is_some_and(|headers| {
            let invalid = |value| self.invalid_headers(value).unwrap_or(false);
            self.single_use_argument(headers, scope)
                .is_some_and(invalid)
                || self.all_pytest_values(headers, scope, invalid)
        }) || self.invalid_multipart(arguments)
            || !arguments.has_competing_body()
                && arguments.json.is_some_and(|json| {
                    self.single_use_argument(json, scope)
                        .is_some_and(|value| self.nonfinite_json_value(value, scope, 0))
                })
    }

    fn auth_preserves_url(&self, auth: Node<'tree>) -> bool {
        match auth.kind() {
            "none" | "false" => true,
            "tuple" => {
                // Requests treats a credential pair as HTTP Basic Auth.
                let mut values = items(auth);
                let (Some(user), Some(password), None) =
                    (values.next(), values.next(), values.next())
                else {
                    return false;
                };
                self.request_string(user).is_some() && self.request_string(password).is_some()
            }
            _ => false,
        }
    }

    fn invalid_multipart(&self, arguments: &HttpArguments<'tree>) -> bool {
        let Some(files) = arguments.files.and_then(unwrap_parentheses) else {
            return false;
        };
        let file_sequence = matches!(files.kind(), "list" | "tuple");
        let has_files = match files.kind() {
            "dictionary" => items(files).any(|item| item.kind() == "pair"),
            "list" | "tuple" => items(files).any(|item| item.kind() != "list_splat"),
            _ => false,
        };
        // Requests replaces empty data with an empty mapping before multipart encoding.
        // Nonempty string data is rejected, and sequence entries must unpack into two items.
        has_files
            && (arguments
                .data
                .and_then(|data| self.request_string(data))
                .is_some_and(|data| !data.is_empty())
                || file_sequence
                    && items(files).any(|file| {
                        self.request_string(file)
                            .is_some_and(|file| file.chars().count() != 2)
                    }))
    }

    fn single_use_argument(&self, value: Node<'tree>, scope: usize) -> Option<Node<'tree>> {
        let value = unwrap_parentheses(value)?;
        if value.kind() != "identifier" {
            return Some(value);
        }
        let name = self.text(value);
        let (owner, binding) = self.binding(scope, name, value.start_byte())?;
        let Origin::Alias(initializer) = binding.origin else {
            return None;
        };
        let ScopeKind::Function { node, .. } = self.scopes[scope].kind else {
            return None;
        };
        let body = node.child_by_field_name("body")?;
        let assignment = initializer.parent()?;
        let declaration = assignment.child_by_field_name("left")?;
        if owner != scope
            || assignment.kind() != "assignment"
            || assignment.child_by_field_name("right") != Some(initializer)
            || assignment.parent()?.parent()? != body
            || !self.sole_identifier_use(value, body, Some(declaration))
        {
            return None;
        }
        unwrap_parentheses(initializer)
    }

    fn all_pytest_values(
        &self,
        value: Node<'tree>,
        scope: usize,
        invalid: impl FnMut(Node<'tree>) -> bool,
    ) -> bool {
        self.pytest_values(value, scope)
            .is_some_and(|values| !values.is_empty() && values.into_iter().all(invalid))
    }

    fn pytest_values(&self, value: Node<'tree>, scope: usize) -> Option<Vec<Node<'tree>>> {
        let value = unwrap_parentheses(value).filter(|node| node.kind() == "identifier")?;
        let name = self.text(value);
        let ScopeKind::Function { node, .. } = self.scopes[scope].kind else {
            return None;
        };
        let function_name = self.text(node.child_by_field_name("name")?);
        let definition = node
            .parent()
            .filter(|n| n.kind() == "decorated_definition")?;
        if !function_name.starts_with("test_")
            || !children(node.child_by_field_name("parameters")?)
                .any(|param| param.kind() == "identifier" && self.text(param) == name)
        {
            return None;
        }
        let mut decorators = children(definition).filter(|child| child.kind() == "decorator");
        let decorator = unwrap_parentheses(decorators.next()?.named_child(0)?)?;
        if decorators.next().is_some() || decorator.kind() != "call" {
            return None;
        }
        let enclosing = self.scopes[scope].definition_scope?;
        let Resolved::Qualified(mark) =
            self.resolve(decorator.child_by_field_name("function")?, enclosing, 0)?
        else {
            return None;
        };
        if mark != "pytest.mark.parametrize"
            || !self.sole_identifier_use(value, node.child_by_field_name("body")?, None)
        {
            return None;
        }
        let mut arguments = items(decorator.child_by_field_name("arguments")?);
        let names = self.literal_string(unwrap_parentheses(arguments.next()?)?)?;
        let rows = unwrap_parentheses(arguments.next()?)?;
        if arguments.next().is_some() || !matches!(rows.kind(), "tuple" | "list") {
            return None;
        }
        let names: Vec<_> = names.split(',').map(str::trim).collect();
        let index = names.iter().position(|&param| param == name)?;
        items(rows)
            .map(|row| {
                let row = unwrap_parentheses(row)?;
                if names.len() == 1 {
                    return Some(row);
                }
                if !matches!(row.kind(), "tuple" | "list") {
                    return None;
                }
                let values: Vec<_> = items(row).collect();
                (values.len() == names.len()
                    && values.iter().all(|value| value.kind() != "list_splat"))
                .then(|| values[index])
            })
            .collect()
    }

    fn request_string(&self, value: Node<'tree>) -> Option<Cow<'src, str>> {
        let (body, raw) = self.string_literal_body(unwrap_parentheses(value)?)?;
        if body.contains('\r') {
            return None;
        }
        if raw || !body.contains('\\') {
            return Some(Cow::Borrowed(body));
        }
        let mut decoded = String::with_capacity(body.len());
        let mut chars = body.chars();
        while let Some(ch) = chars.next() {
            decoded.push(if ch == '\\' {
                match chars.next()? {
                    'r' => '\r',
                    'n' => '\n',
                    't' => '\t',
                    quote @ ('\\' | '\'' | '"') => quote,
                    _ => return None,
                }
            } else {
                ch
            });
        }
        Some(Cow::Owned(decoded))
    }

    fn invalid_headers(&self, headers: Node<'tree>) -> Option<bool> {
        let mut names = HashSet::new();
        let mut invalid = false;
        for (key, value) in dictionary_pairs(headers)? {
            let key = self.request_string(key).filter(|name| name.is_ascii())?;
            if !names.insert(key.to_ascii_lowercase()) {
                return None;
            }
            // Session preparation drops entries whose value is None when merging headers.
            let value = unwrap_parentheses(value)?;
            if value.kind() == "none" {
                continue;
            }
            if let Some(text) = self.request_string(value) {
                invalid |= invalid_header(&key, true) || invalid_header(&text, false);
            } else if matches!(
                value.kind(),
                "integer" | "float" | "true" | "false" | "list" | "tuple" | "dictionary" | "set"
            ) {
                invalid = true;
            }
        }
        Some(invalid)
    }

    fn nonfinite_json_value(&self, value: Node<'tree>, scope: usize, depth: usize) -> bool {
        let Some(value) = unwrap_parentheses(value).filter(|_| depth < MAX_DEPTH) else {
            return false;
        };
        match value.kind() {
            "dictionary" => {
                let Some(pairs) = dictionary_pairs(value) else {
                    return false;
                };
                let mut names = HashSet::new();
                pairs.iter().all(|&(key, _)| {
                    self.request_string(key)
                        .is_some_and(|key| names.insert(key))
                }) && pairs
                    .into_iter()
                    .any(|(_, value)| self.nonfinite_json_value(value, scope, depth + 1))
            }
            "list" | "tuple" => {
                items(value).any(|value| self.nonfinite_json_value(value, scope, depth + 1))
            }
            "call" => {
                let Some(function) = value
                    .child_by_field_name("function")
                    .and_then(unwrap_parentheses)
                else {
                    return false;
                };
                if function.kind() != "identifier"
                    || self.text(function) != "float"
                    || !self.unshadowed_builtin(scope, "float")
                {
                    return false;
                }
                let Some(arguments) = value.child_by_field_name("arguments") else {
                    return false;
                };
                let mut values = items(arguments);
                values
                    .next()
                    .and_then(|value| self.literal_string(value))
                    .is_some_and(|arg| {
                        matches!(
                            arg.trim()
                                .trim_start_matches(['+', '-'])
                                .to_ascii_lowercase()
                                .as_str(),
                            "nan" | "inf" | "infinity"
                        )
                    })
                    && values.next().is_none()
            }
            _ => false,
        }
    }
}

fn items(node: Node<'_>) -> impl Iterator<Item = Node<'_>> {
    children(node).filter(|node| !node.is_extra())
}

fn dictionary_pairs(node: Node<'_>) -> Option<Vec<(Node<'_>, Node<'_>)>> {
    let node = unwrap_parentheses(node).filter(|node| node.kind() == "dictionary")?;
    items(node)
        .map(|pair| {
            Some((
                pair.child_by_field_name("key")?,
                pair.child_by_field_name("value")?,
            ))
        })
        .collect()
}

fn invalid_url(url: &str, rejects_unsupported_scheme: bool) -> bool {
    let url = url
        .trim_start_matches(|ch: char| ch.is_whitespace() || ('\u{1c}'..='\u{1f}').contains(&ch));
    let Some((scheme, rest)) = url.split_once(':') else {
        return true; // Requests cannot supply a missing scheme.
    };
    if !url
        .get(..4)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("http"))
    {
        // Requests preserves non-HTTP URLs during preparation. A custom auth
        // callable can rewrite the URL before the default adapter is selected.
        return rejects_unsupported_scheme;
    }
    if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
        return false;
    }
    let Some(rest) = rest.strip_prefix("//") else {
        return false;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    authority.is_empty()
        || (authority.is_ascii() && !authority.contains('@') && authority.starts_with(['*', '.']))
}

fn invalid_header(part: &str, name: bool) -> bool {
    // Requests' regex permits the end anchor just before one final newline.
    let part = part.strip_suffix('\n').unwrap_or(part);
    part.starts_with(char::is_whitespace)
        || part.contains(['\r', '\n'])
        || name && (part.is_empty() || part.contains(':'))
}
