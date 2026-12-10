//! A direct request getter in the one Display slot of a format string.
use super::helpers::node_str;
use super::rust_format_dirs::{StringAccessor, formal_accessor};
use super::rust_shell_words::literal;
use tree_sitter::Node;

#[derive(Clone, Debug)]
pub(crate) struct FormatInput {
    pub(crate) node: petgraph::graph::NodeIndex,
    pub(crate) accessor: StringAccessor,
    pub(crate) callee: String,
    pub(crate) span: (usize, usize),
}

pub(super) fn candidate(block: Node, graph: &super::Cfg, code: &[u8]) -> Option<Box<FormatInput>> {
    // Earlier literal bindings cannot overwrite the request or its fields.
    let decl = block
        .named_children(&mut block.walk())
        .filter(|stmt| !stmt.is_extra())
        .take(33)
        .find(|stmt| {
            stmt.kind() != "let_declaration"
                || !stmt.child_by_field_name("value").is_some_and(|v| {
                    matches!(
                        v.kind(),
                        "integer_literal"
                            | "float_literal"
                            | "boolean_literal"
                            | "char_literal"
                            | "string_literal"
                            | "raw_string_literal"
                            | "unit_expression"
                    )
                })
        })?;

    if decl.kind() != "let_declaration"
        || decl.child_by_field_name("pattern")?.kind() != "identifier"
    {
        return None;
    }
    let mac = decl.child_by_field_name("value")?;
    if !super::rust_request::unshadowed_format(mac, code)
        || super::rust_std_names::map_block_macros()
        || super::rust_std_names::collection_method_ambiguous()
    {
        return None;
    }
    let tokens = mac.named_child(1)?;
    let parts: Vec<_> = tokens
        .children(&mut tokens.walk())
        .filter(|n| !n.is_extra())
        .take(10)
        .collect();
    let [
        open,
        template,
        comma,
        receiver,
        dot,
        member,
        args,
        rest @ ..,
    ] = parts.as_slice()
    else {
        return None;
    };
    if open.kind() != "("
        || comma.kind() != ","
        || receiver.kind() != "identifier"
        || dot.kind() != "."
        || member.kind() != "identifier"
        || args.kind() != "token_tree"
        || !(matches!(rest, [close] if close.kind() == ")")
            || matches!(rest, [comma, close] if comma.kind() == "," && close.kind() == ")"))
    {
        return None;
    }
    let (head, tail) = literal(*template, code)?.split_once("{}")?;
    let args: Vec<_> = args
        .children(&mut args.walk())
        .filter(|n| !n.is_extra())
        .take(4)
        .collect();
    if head.contains(['{', '}'])
        || tail.contains(['{', '}'])
        || !matches!(args.as_slice(), [left, arg, right] if left.kind() == "(" && literal(*arg, code).is_some() && right.kind() == ")")
    {
        return None;
    }
    let name = node_str(*receiver, code)?;
    let method = node_str(*member, code)?;
    if crate::labels::receiver_alias_prefix(name) != Some("Request")
        || !crate::labels::rust_request_text_source(method)
        || !super::rust_request::has_handler_shape(decl.parent()?.parent()?, code)
    {
        return None;
    }
    let accessor = formal_accessor(decl, *receiver, method, code)?;
    let span = (decl.start_byte(), decl.end_byte());
    let node = graph
        .node_indices()
        .find(|i| graph[*i].ast.span == span && graph[*i].taint.defines.is_some())?;
    Some(Box::new(FormatInput {
        node,
        accessor,
        callee: format!("{name}.{method}"),
        span: (receiver.start_byte(), args.last()?.end_byte()),
    }))
}
