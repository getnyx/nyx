//! Destination operands of requests made by a proven reqwest client.

use super::{helpers::node_str, rust_request, rust_shell_words};
use crate::labels::{Cap, DataLabel, GateMatch};
use tree_sitter::Node;

pub(super) fn destination_gate(call: Node, code: &[u8]) -> Option<GateMatch> {
    let (receiver, method, args) = method_call(call, code)?;
    let payload_args: &'static [usize] = if method == "execute" {
        execute_destination(call, code)?;
        // Slot zero still carries the whole request for the call transfer.
        // Lowering reserves slot one for the separately proven URL.
        &[1]
    } else {
        let position = url_argument(method)?;
        if argument(args, position).is_none() || !is_built_client(receiver, code) {
            return None;
        }
        if position == 0 { &[0] } else { &[1] }
    };
    Some(GateMatch {
        label: DataLabel::Sink(Cap::SSRF),
        payload_args,
        object_destination_fields: &[],
    })
}

fn url_argument(method: &str) -> Option<usize> {
    match method {
        "get" | "post" | "put" | "delete" | "head" | "patch" => Some(0),
        "request" => Some(1),
        _ => None,
    }
}

fn argument(args: Node, index: usize) -> Option<Node> {
    args.named_children(&mut args.walk())
        .filter(|n| !n.is_extra())
        .nth(index)
}

/// The URL captured by the request passed to a known reqwest execute call.
/// A request stored in a local keeps its original URL even if a later local
/// of the same name is in scope. Only use a separate URL binding if both
/// sites resolve to the same immutable declaration.
pub(super) fn execute_destination<'t>(call: Node<'t>, code: &[u8]) -> Option<Node<'t>> {
    let (receiver, "execute", args) = method_call(call, code)? else {
        return None;
    };
    if !is_built_client(receiver, code) || argument(args, 1).is_some() {
        return None;
    }
    let request = argument(args, 0)?;
    if request.kind() != "identifier" {
        return request_destination(request, false, code);
    }
    let declaration = immutable_binding(request, node_str(request, code)?, code)?;
    let mut url = request_destination(
        declaration.child_by_field_name("value")?,
        declaration.kind() == "let_condition",
        code,
    )?;
    while matches!(
        url.kind(),
        "reference_expression" | "parenthesized_expression"
    ) {
        if !immutable(url) {
            return None;
        }
        url = url
            .child_by_field_name("value")
            .or_else(|| url.named_child(0))?;
    }
    if matches!(url.kind(), "string_literal" | "raw_string_literal") {
        return Some(url);
    }
    let name = node_str(url, code).filter(|_| url.kind() == "identifier")?;
    let binding = immutable_binding(url, name, code)?;
    (immutable_binding(request, name, code)? == binding).then_some(url)
}

fn request_destination<'t>(
    value: Node<'t>,
    already_unwrapped: bool,
    code: &[u8],
) -> Option<Node<'t>> {
    if let Some(owner) = value
        .child_by_field_name("function")
        .and_then(|n| node_str(n, code))
        .and_then(|path| path.strip_suffix("::new"))
        && rust_request::reqwest_request_type(value, owner, code)
    {
        return argument(value.child_by_field_name("arguments")?, 1);
    }
    let build = if already_unwrapped {
        value
    } else {
        unwrapped_builder(value, code)?
    };
    let (mut builder, "build", args) = method_call(build, code)? else {
        return None;
    };
    if argument(args, 0).is_some() {
        return None;
    }
    for _ in 0..16 {
        let (receiver, method, args) = method_call(builder, code)?;
        if let Some(position) = url_argument(method) {
            return is_reqwest_client(receiver, code).then(|| argument(args, position))?;
        }
        if !matches!(
            method,
            "header"
                | "headers"
                | "body"
                | "json"
                | "form"
                | "multipart"
                | "timeout"
                | "version"
                | "query"
                | "basic_auth"
                | "bearer_auth"
        ) {
            return None;
        }
        builder = receiver;
    }
    None
}

fn is_reqwest_client(receiver: Node, code: &[u8]) -> bool {
    if is_built_client(receiver, code) {
        return true;
    }
    let value = if receiver.kind() == "identifier" {
        immutable_binding(receiver, node_str(receiver, code).unwrap_or_default(), code)
            .and_then(|binding| binding.child_by_field_name("value"))
    } else {
        Some(receiver)
    };
    value.is_some_and(|v| {
        v.child_by_field_name("function")
            .and_then(|n| node_str(n, code))
            .and_then(|path| path.strip_suffix("::new"))
            .is_some_and(|owner| rust_request::reqwest_client_type(v, owner, code))
    })
}

fn immutable_binding<'t>(at: Node<'t>, name: &str, code: &[u8]) -> Option<Node<'t>> {
    let mut child = at;
    for parent in std::iter::successors(at.parent(), |n| n.parent()) {
        match parent.kind() {
            "block" => {
                let imports = crate::rust_resolve::parse_scope_uses(code, parent);
                if imports.aliases.contains_key(name) || !imports.wildcards.is_empty() {
                    return None;
                }
                for sibling in
                    std::iter::successors(child.prev_named_sibling(), |n| n.prev_named_sibling())
                {
                    if sibling.kind() == "macro_invocation"
                        || sibling.kind() == "expression_statement"
                            && sibling
                                .named_child(0)
                                .is_some_and(|n| n.kind() == "macro_invocation")
                    {
                        return None;
                    }
                    if sibling.kind() == "let_declaration"
                        && let Some(pattern) = sibling.child_by_field_name("pattern")
                        && binds(pattern, name, code)
                    {
                        let attributed = std::iter::successors(sibling.prev_named_sibling(), |n| {
                            n.prev_named_sibling()
                        })
                        .find(|n| !n.is_extra())
                        .is_some_and(|n| n.kind() == "attribute_item");
                        return (pattern.kind() == "identifier"
                            && immutable(sibling)
                            && !attributed)
                            .then_some(sibling);
                    }
                }
            }
            "if_expression" if parent.child_by_field_name("consequence") == Some(child) => {
                let condition = parent.child_by_field_name("condition")?;
                if condition.kind() == "let_condition"
                    && let Some(pattern) = condition.child_by_field_name("pattern")
                    && binds(pattern, name, code)
                {
                    return matched_ok_request(pattern, name, code).then_some(condition);
                }
                if condition.kind() == "let_chain" {
                    return None;
                }
            }
            "function_item" => {
                let params = parent.child_by_field_name("parameters")?;
                return params.named_children(&mut params.walk()).find(|n| {
                    immutable(*n)
                        && n.child_by_field_name("pattern")
                            .is_some_and(|p| p.kind() == "identifier" && binds(p, name, code))
                });
            }
            "closure_expression" | "match_arm" | "for_expression" | "while_expression" => {
                return None;
            }
            _ => {}
        }
        child = parent;
    }
    None
}

fn immutable(declaration: Node) -> bool {
    !declaration
        .children(&mut declaration.walk())
        .any(|n| n.kind() == "mutable_specifier")
}

fn matched_ok_request(pattern: Node, name: &str, code: &[u8]) -> bool {
    if pattern.kind() != "tuple_struct_pattern" {
        return false;
    }
    let mut cursor = pattern.walk();
    let mut children = pattern
        .named_children(&mut cursor)
        .filter(|n| !n.is_extra());
    let owner = children.next().and_then(|n| node_str(n, code));
    matches!(
        owner,
        Some("Ok" | "Result::Ok" | "std::result::Result::Ok" | "core::result::Result::Ok")
    ) && children
        .next()
        .is_some_and(|n| n.kind() == "identifier" && binds(n, name, code))
        && children.next().is_none()
}

fn method_call<'t, 'c>(call: Node<'t>, code: &'c [u8]) -> Option<(Node<'t>, &'c str, Node<'t>)> {
    let member = call
        .child_by_field_name("function")
        .filter(|n| n.kind() == "field_expression")?;
    Some((
        member.child_by_field_name("value")?,
        node_str(member.child_by_field_name("field")?, code)?,
        call.child_by_field_name("arguments")?,
    ))
}

fn is_built_client(receiver: Node, code: &[u8]) -> bool {
    if receiver.kind() == "identifier"
        && let Some(name) = node_str(receiver, code)
    {
        if let Some(value) = rust_shell_words::immutable_local(receiver, name, code) {
            return unwrapped_builder(value, code).is_some_and(|v| builds_client(v, code));
        }
        return successful_build(receiver, name, code).is_some_and(|v| builds_client(v, code));
    }
    unwrapped_builder(receiver, code).is_some_and(|v| builds_client(v, code))
}

fn unwrapped_builder<'t>(value: Node<'t>, code: &[u8]) -> Option<Node<'t>> {
    if value.kind() == "try_expression" {
        return value.named_child(0);
    }
    let (receiver, method, _) = method_call(value, code)?;
    matches!(method, "unwrap" | "expect").then_some(receiver)
}

/// The `Ok(client)` pattern in the enclosing branch assigns the result of
/// `build()` to this receiver. Declarations before the use can shadow it.
fn successful_build<'t>(receiver: Node<'t>, name: &str, code: &[u8]) -> Option<Node<'t>> {
    let mut statement = receiver;
    let block = loop {
        let parent = statement.parent()?;
        match parent.kind() {
            "block" => break parent,
            "function_item" | "closure_expression" | "match_arm" | "async_block" => return None,
            _ => statement = parent,
        }
    };
    for sibling in std::iter::successors(statement.prev_named_sibling(), |n| n.prev_named_sibling())
    {
        if sibling.kind() == "let_declaration"
            && binds(sibling.child_by_field_name("pattern")?, name, code)
            || sibling.kind() == "macro_invocation"
            || sibling.kind() == "expression_statement"
                && sibling
                    .named_child(0)
                    .is_some_and(|n| n.kind() == "macro_invocation")
        {
            return None;
        }
    }
    let branch = block.parent().filter(|n| n.kind() == "if_expression")?;
    if branch.child_by_field_name("consequence") != Some(block) {
        return None;
    }
    let condition = branch
        .child_by_field_name("condition")
        .filter(|n| n.kind() == "let_condition")?;
    let pattern = condition.child_by_field_name("pattern")?;
    matched_ok_request(pattern, name, code).then(|| condition.child_by_field_name("value"))?
}

fn binds(pattern: Node, name: &str, code: &[u8]) -> bool {
    if pattern.kind() == "identifier" || pattern.kind() == "shorthand_field_identifier" {
        return node_str(pattern, code).is_some_and(|binder| {
            binder.trim_start_matches("r#") == name.trim_start_matches("r#")
        });
    }
    pattern
        .named_children(&mut pattern.walk())
        .any(|n| binds(n, name, code))
}

fn builds_client(value: Node, code: &[u8]) -> bool {
    let Some((mut builder, "build", args)) = method_call(value, code) else {
        return false;
    };
    if args.named_children(&mut args.walk()).any(|n| !n.is_extra()) {
        return false;
    }
    // Only follow reqwest's own setters that keep the receiver a ClientBuilder.
    for _ in 0..16 {
        let Some((receiver, method, _)) = method_call(builder, code) else {
            return builder
                .child_by_field_name("function")
                .and_then(|f| node_str(f, code))
                .and_then(|path| path.strip_suffix("::builder"))
                .is_some_and(|owner| rust_request::reqwest_client_type(builder, owner, code));
        };
        if !matches!(
            method,
            "redirect"
                | "timeout"
                | "connect_timeout"
                | "read_timeout"
                | "user_agent"
                | "default_headers"
                | "https_only"
                | "proxy"
                | "no_proxy"
                | "referer"
                | "pool_idle_timeout"
                | "pool_max_idle_per_host"
                | "tcp_nodelay"
        ) {
            return false;
        }
        builder = receiver;
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reqwest_execute_tracks_only_an_immutable_request_destination() {
        let src = r#"
            use reqwest::{Client, Request};

            async fn direct(note: String, destination: reqwest::Url) {
                if let Ok(client) = Client::builder().build() {
                    client.execute(Request::new(method(note), destination)).await.ok();
                }
            }

            async fn guarded(text: &str) {
                if let Ok(destination) = reqwest::Url::parse(text) {
                    let request = Request::new(reqwest::Method::GET, destination);
                    if let Ok(client) = Client::builder().build() {
                        client.execute(request).await.ok();
                    }
                }
            }

            async fn built(note: String, content: String, destination: String) {
                if let Ok(client) = Client::builder().build() {
                    let request = client.post(&destination).header("X-Note", note).body(content).build().unwrap();
                    client.execute(request).await.ok();
                }
            }

            async fn shadowed(destination: reqwest::Url) {
                let request = Request::new(reqwest::Method::GET, destination);
                let destination = other_url();
                if let Ok(client) = Client::builder().build() {
                    client.execute(request).await.ok();
                }
            }

            async fn updated(destination: reqwest::Url) {
                let mut request = Request::new(reqwest::Method::GET, destination);
                *request.url_mut() = other_url();
                if let Ok(client) = Client::builder().build() {
                    client.execute(request).await.ok();
                }
            }
        "#;
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_rust::LANGUAGE.into())
            .unwrap();
        let tree = parser.parse(src, None).unwrap();
        let cfg = crate::cfg::file::build_cfg(&tree, src.as_bytes(), "rust", "execute.rs", None);
        let execute_sinks: Vec<_> = cfg
            .bodies
            .iter()
            .flat_map(|body| body.graph.node_weights())
            .filter(|info| {
                info.call
                    .callee
                    .as_deref()
                    .is_some_and(|c| c.ends_with(".execute"))
                    && info.taint.labels.contains(&DataLabel::Sink(Cap::SSRF))
            })
            .map(|info| {
                assert_eq!(info.call.sink_payload_args.as_deref(), Some(&[1][..]));
                assert_eq!(info.call.arg_uses[1], ["destination"]);
                info.ast.enclosing_func.as_deref().unwrap()
            })
            .collect();
        assert_eq!(execute_sinks, ["direct", "guarded", "built"]);
    }

    #[test]
    fn built_reqwest_clients_select_the_destination_argument() {
        let src = r#"
            use reqwest::Client as Http;

            async fn declared(method: Method, destination: &str) {
                let client = Http::builder().build().expect("client");
                client.request(method, destination).send().await.ok();
            }

            async fn guard(destination: &str) {
                if let Ok(client) = Http::builder().redirect(policy()).build() {
                    client.get(destination).send().await.ok();
                }
            }

            async fn shadowed(destination: &str) {
                if let Ok(client) = Http::builder().build() {
                    let client = local();
                    client.get(destination).send().await.ok();
                }
            }

            async fn foreign(destination: &str) {
                if let Ok(client) = other::Client::builder().build() {
                    client.get(destination).send().await.ok();
                }
            }
        "#;
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_rust::LANGUAGE.into())
            .unwrap();
        let tree = parser.parse(src, None).unwrap();
        let cfg = crate::cfg::file::build_cfg(&tree, src.as_bytes(), "rust", "requests.rs", None);
        let gates: Vec<_> = cfg
            .bodies
            .iter()
            .flat_map(|body| body.graph.node_weights())
            .filter(|info| info.taint.labels.contains(&DataLabel::Sink(Cap::SSRF)))
            .map(|info| {
                let [position] = info.call.sink_payload_args.as_deref().unwrap() else {
                    panic!("expected a single URL argument");
                };
                (
                    info.ast.enclosing_func.as_deref().unwrap(),
                    *position,
                    &info.call.arg_uses[*position],
                )
            })
            .collect();
        assert_eq!(
            gates,
            [
                ("declared", 1, &vec!["destination".to_owned()]),
                ("guard", 0, &vec!["destination".to_owned()]),
            ]
        );
    }
}
