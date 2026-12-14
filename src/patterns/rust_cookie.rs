//! Cookies written through Actix response builders and Axum response headers.

use crate::evidence::Confidence;
use crate::patterns::{Pattern, PatternCategory, PatternTier, Severity};
use crate::rust_resolve::external_api_path;
use tree_sitter::Node;

pub(crate) const RULE_ID: &str = "rs.config.insecure_cookie_secure";

pub(super) const PATTERN: Pattern = Pattern {
    id: RULE_ID,
    description: "Response cookie is set without the Secure attribute",
    query: r#"
        ((call_expression
          function: (field_expression field: (field_identifier) @site)) @vuln
          (#any-of? @site "cookie" "cookie_0_18" "insert_header" "append_header"
                          "r#cookie" "r#cookie_0_18" "r#insert_header" "r#append_header"))
        (call_expression function: [(identifier) (scoped_identifier)] @site
                         arguments: (arguments . (array_expression (tuple_expression)))) @vuln
    "#,
    severity: Severity::Low,
    tier: PatternTier::A,
    category: PatternCategory::InsecureConfig,
    confidence: Confidence::High,
};

pub(crate) fn has_insecure_cookie(call: Node, code: &[u8]) -> bool {
    let Some(callee) = call.child_by_field_name("function") else {
        return false;
    };
    let Some(argument) = call_arguments(call).and_then(one) else {
        return false;
    };
    if let Some((receiver, name)) = method(callee, code) {
        if !actix_response_builder(receiver, code, 0) {
            return false;
        }
        match name {
            "cookie" | "cookie_0_18" => {
                cookie_state(argument, code, 0).is_some_and(Cookie::insecure)
            }
            "insert_header" | "append_header" => insecure_header(argument, code),
            _ => false,
        }
    } else {
        argument.kind() == "array_expression"
            && external_api_path(callee, callee, code, &["axum"]).as_deref()
                == Some("axum::response::AppendHeaders")
            && children(argument).any(|header| insecure_header(header, code))
    }
}

fn actix_response_builder(value: Node, code: &[u8], depth: usize) -> bool {
    if depth >= 16 {
        return false;
    }
    let value = unparen(value);
    let Some(callee) = value.child_by_field_name("function") else {
        return false;
    };
    if let Some((receiver, name)) = method(callee, code) {
        return matches!(
            name,
            "append_header"
                | "insert_header"
                | "status"
                | "content_type"
                | "cookie"
                | "cookie_0_18"
                | "reason"
                | "keep_alive"
                | "force_close"
                | "upgrade"
                | "no_chunking"
                | "take"
        ) && actix_response_builder(receiver, code, depth + 1);
    }
    let Some(path) = external_api_path(callee, callee, code, &["actix_web"]) else {
        return false;
    };
    let Some((ty, name)) = path.rsplit_once("::") else {
        return false;
    };
    match ty {
        "actix_web::HttpResponse" => {
            name == "build" || name.starts_with(|c: char| c.is_ascii_uppercase())
        }
        "actix_web::HttpResponseBuilder" | "actix_web::dev::HttpResponseBuilder" => name == "new",
        _ => false,
    }
}

fn insecure_header(pair: Node, code: &[u8]) -> bool {
    let pair = unparen(pair);
    if pair.kind() != "tuple_expression" {
        return false;
    }
    let mut parts = children(pair);
    let (Some(key), Some(value), None) = (parts.next(), parts.next(), parts.next()) else {
        return false;
    };
    if !string_literal(key, code).is_some_and(|key| key.eq_ignore_ascii_case("set-cookie"))
        && !matches!(
            external_api_path(key, key, code, &["actix_web", "axum", "http"]).as_deref(),
            Some(
                "actix_web::http::header::SET_COOKIE"
                    | "axum::http::header::SET_COOKIE"
                    | "http::header::SET_COOKIE"
            )
        )
    {
        return false;
    }
    serialized_cookie_is_insecure(value, code, 0)
}

fn serialized_cookie_is_insecure(value: Node, code: &[u8], depth: usize) -> bool {
    if depth >= 16 {
        return false;
    }
    let value = unparen(value);
    match value.kind() {
        "identifier" => local_value(value, code)
            .is_some_and(|origin| serialized_cookie_is_insecure(origin, code, depth + 1)),
        "macro_invocation" => {
            format_template(value, code).is_some_and(|text| insecure_header_value(text, true))
        }
        "call_expression" => value
            .child_by_field_name("function")
            .and_then(|callee| method(callee, code))
            .filter(|(_, name)| *name == "to_string")
            .and_then(|(receiver, _)| cookie_state(receiver, code, depth + 1))
            .is_some_and(Cookie::insecure),
        _ => string_literal(value, code).is_some_and(|text| insecure_header_value(text, false)),
    }
}

fn insecure_header_value(value: &str, formatted: bool) -> bool {
    if value.contains(['\r', '\n']) {
        return false;
    }
    let mut fields = value.split(';');
    let Some((name, value)) = fields.next().and_then(|pair| pair.split_once('=')) else {
        return false;
    };
    let name = name.trim();
    !name.is_empty()
        && name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&c))
        && !value.trim().trim_matches('"').is_empty()
        && fields.all(|attr| {
            let (name, value) = attr.split_once('=').unwrap_or((attr, ""));
            let name = name.trim();
            !(name.eq_ignore_ascii_case("Secure")
                || name.eq_ignore_ascii_case("Expires")
                || (name.eq_ignore_ascii_case("Max-Age")
                    && value.trim().parse::<i64>().map_or(true, |age| age <= 0))
                || (formatted && name.contains(['{', '}'])))
        })
}

#[derive(Default)]
struct Cookie {
    secure: Option<bool>,
    secure_unknown: bool,
    same_site_may_require_secure: bool,
    partitioned_may_require_secure: bool,
    empty_or_removed: bool,
}

impl Cookie {
    fn insecure(self) -> bool {
        !self.empty_or_removed
            && !self.partitioned_may_require_secure
            && !self.secure_unknown
            && match self.secure {
                Some(secure) => !secure,
                None => !self.same_site_may_require_secure,
            }
    }
}

fn cookie_state(value: Node, code: &[u8], depth: usize) -> Option<Cookie> {
    if depth >= 16 {
        return None;
    }
    let value = unparen(value);
    if value.kind() == "identifier" {
        return cookie_state(local_value(value, code)?, code, depth + 1);
    }
    if value.kind() != "call_expression" {
        return None;
    }
    let callee = value.child_by_field_name("function")?;
    let args = call_arguments(value)?;
    if let Some((receiver, name)) = method(callee, code) {
        let mut cookie = cookie_state(receiver, code, depth + 1)?;
        match name {
            "secure" => {
                cookie.secure = match unparen(one(args)?).utf8_text(code).ok()? {
                    "true" => Some(true),
                    "false" => Some(false),
                    _ => None,
                };
                cookie.secure_unknown = cookie.secure.is_none();
            }
            // The cookie crate sets Secure during serialization for SameSite=None
            // (unless explicitly disabled) and for Partitioned cookies.
            "same_site" => {
                let mode = unparen(one(args)?);
                cookie.same_site_may_require_secure = !external_api_path(
                    mode, mode, code, &["actix_web", "axum_extra", "cookie"],
                ).is_some_and(|path| matches!(path.rsplit_once("::"), Some((ty, "Strict" | "Lax")) if cookie_type(ty, "SameSite")));
            }
            "partitioned" => {
                cookie.partitioned_may_require_secure =
                    unparen(one(args)?).utf8_text(code).ok()? != "false";
            }
            "removal" => cookie.empty_or_removed = true,
            // An explicit expiration can turn a value-bearing cookie into a
            // deletion cookie. Leave dynamic and unmodeled dates alone.
            "max_age" | "expires" => return None,
            "http_only" | "path" | "domain" | "build" | "finish" | "into_owned" | "clone"
            | "permanent" | "encoded" => {}
            _ => return None,
        }
        return Some(cookie);
    }

    let path = external_api_path(callee, callee, code, &["actix_web", "axum_extra", "cookie"])?;
    let (ty, constructor) = path.rsplit_once("::")?;
    if !(cookie_type(ty, "Cookie") && matches!(constructor, "build" | "new")
        || cookie_type(ty, "CookieBuilder") && constructor == "new")
    {
        return None;
    }
    let mut parts = children(args);
    let first = parts.next()?;
    let value = if let Some(value) = parts.next() {
        value
    } else {
        let tuple = unparen(first);
        if tuple.kind() != "tuple_expression" {
            // The 0.18 builder accepts a name, a (name, value) tuple, or an
            // existing cookie whose attributes are not visible at this site.
            return None;
        }
        children(tuple).nth(1)?
    };
    Some(Cookie {
        empty_or_removed: string_literal(unparen(value), code).is_some_and(str::is_empty),
        ..Cookie::default()
    })
}

fn cookie_type(path: &str, name: &str) -> bool {
    path.rsplit_once("::").is_some_and(|(namespace, leaf)| {
        leaf == name
            && matches!(
                namespace,
                "cookie" | "actix_web::cookie" | "axum_extra::extract::cookie"
            )
    })
}

fn format_template<'a>(value: Node, code: &'a [u8]) -> Option<&'a str> {
    let mac = value.child_by_field_name("macro")?;
    let name = mac.utf8_text(code).ok()?.trim_start_matches("r#");
    let known = external_api_path(mac, mac, code, &["std", "alloc"])
        .is_some_and(|path| matches!(path.as_str(), "std::format" | "alloc::format"));
    if !known {
        if name != "format"
            || std::iter::successors(value.parent(), |node| node.parent()).any(|scope| {
                children(scope).any(|item| {
                    item.kind() == "macro_definition"
                        && item
                            .child_by_field_name("name")
                            .and_then(|n| n.utf8_text(code).ok())
                            .is_some_and(|name| name.trim_start_matches("r#") == "format")
                        || item.kind() == "use_declaration"
                            && item
                                .utf8_text(code)
                                .is_ok_and(|text| text.contains("format") || text.contains('*'))
                })
            })
        {
            return None;
        }
    }
    let tokens = children(value).find(|n| n.kind() == "token_tree")?;
    string_literal(children(tokens).next()?, code)
}

fn children(node: Node<'_>) -> impl Iterator<Item = Node<'_>> {
    (0..node.named_child_count())
        .filter_map(move |index| node.named_child(index as u32))
        .filter(|child| !child.is_extra())
}

fn one(node: Node) -> Option<Node> {
    let mut children = children(node);
    let first = children.next()?;
    children.next().is_none().then_some(first)
}

fn unparen(mut value: Node) -> Node {
    while matches!(
        value.kind(),
        "parenthesized_expression" | "reference_expression"
    ) {
        if value.kind() == "reference_expression"
            && children(value).any(|node| node.kind() == "mutable_specifier")
        {
            break;
        }
        let Some(inner) = value.child_by_field_name("value").or_else(|| one(value)) else {
            break;
        };
        value = inner;
    }
    value
}

fn string_literal<'a>(value: Node, code: &'a [u8]) -> Option<&'a str> {
    if !matches!(value.kind(), "string_literal" | "raw_string_literal")
        || value.utf8_text(code).ok()?.starts_with(['b', 'c'])
    {
        return None;
    }
    // Stay silent on escaped literals because the decoded bytes may contain
    // an attribute delimiter or Secure even when the spelling does not.
    let mut parts = children(value);
    match (parts.next(), parts.next()) {
        (Some(content), None) if content.kind() == "string_content" => content.utf8_text(code).ok(),
        (None, None) => Some(""),
        _ => None,
    }
}

fn local_value<'tree>(value: Node<'tree>, code: &[u8]) -> Option<Node<'tree>> {
    crate::cfg::rust_immutable_local(value, value.utf8_text(code).ok()?, code)
}

fn call_arguments(call: Node) -> Option<Node> {
    call.child_by_field_name("arguments")
}

fn method<'tree, 'src>(callee: Node<'tree>, code: &'src [u8]) -> Option<(Node<'tree>, &'src str)> {
    Some((
        callee.child_by_field_name("value")?,
        callee
            .child_by_field_name("field")?
            .utf8_text(code)
            .ok()?
            .trim_start_matches("r#"),
    ))
}
