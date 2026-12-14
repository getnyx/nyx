//! Destination operands of requests made by a proven reqwest client.

use super::{helpers::node_str, rust_request, rust_shell_words};
use crate::labels::{Cap, DataLabel, GateMatch};
use tree_sitter::Node;

pub(super) fn destination_gate(call: Node, code: &[u8]) -> Option<GateMatch> {
    let (receiver, method, args) = method_call(call, code)?;
    let payload_args: &'static [usize] = match method {
        "get" | "post" | "put" | "delete" | "head" | "patch" => &[0],
        "request" => &[1],
        _ => return None,
    };
    if args.named_child_count() <= payload_args[0] || !is_built_client(receiver, code) {
        return None;
    }
    Some(GateMatch {
        label: DataLabel::Sink(Cap::SSRF),
        payload_args,
        object_destination_fields: &[],
    })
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
    let pattern = condition
        .child_by_field_name("pattern")
        .filter(|n| n.kind() == "tuple_struct_pattern")?;
    let mut cursor = pattern.walk();
    let mut children = pattern.named_children(&mut cursor);
    let constructor = children.next().and_then(|n| node_str(n, code))?;
    let binding = children.next().filter(|n| n.kind() == "identifier")?;
    (matches!(
        constructor,
        "Ok" | "Result::Ok" | "std::result::Result::Ok" | "core::result::Result::Ok"
    ) && node_str(binding, code)?.trim_start_matches("r#") == name.trim_start_matches("r#")
        && children.next().is_none())
    .then(|| condition.child_by_field_name("value"))?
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
