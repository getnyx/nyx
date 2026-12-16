//! Memory expressions shared by the fact extractor and the use proofs.
use super::*;

pub(in crate::performance) fn full_slice<'t>(node: Node<'t>, bytes: &[u8]) -> Option<Node<'t>> {
    let source = node.child_by_field_name("value")?;
    let slice = node.child_by_field_name("subscript")?;
    if node.kind() != "subscript"
        || source.kind() != "identifier"
        || slice.kind() != "slice"
        || node.named_child_count() != 2
        || slice.named_child_count() != 0
        || node.parent().is_some_and(|p| {
            p.kind() == "delete_statement"
                || matches!(p.kind(), "assignment" | "augmented_assignment")
                    && p.child_by_field_name("left") == Some(node)
        })
    {
        return None;
    }
    // A trailing comma turns the subscript into a tuple.
    let tail = bytes.get(slice.end_byte()..node.end_byte())?;
    (!tail.contains(&b',')).then_some(source)
}

/// Only scalar initializers with simple size expressions. A compound
/// expression or custom object can introduce effects or shared state.
pub(in crate::performance) fn filled_size<'t>(node: Node<'t>, bytes: &[u8]) -> Option<Node<'t>> {
    match node.kind() {
        "binary_operator" if node.child_by_field_name("operator")?.kind() == "*" => {
            let left = peel(node.child_by_field_name("left")?);
            let right = peel(node.child_by_field_name("right")?);
            let (list, size) = if left.kind() == "list" {
                (left, right)
            } else {
                (right, left)
            };
            if list.kind() != "list"
                || list.named_child_count() != 1
                || !matches!(
                    list.named_child(0)?.kind(),
                    "integer" | "float" | "true" | "false" | "none"
                )
            {
                return None;
            }
            let simple_length = call(size, bytes).is_some_and(|f| {
                f.leaf == "len"
                    && f.receiver.is_none()
                    && f.args.named_child_count() == 1
                    && f.args
                        .named_child(0)
                        .is_some_and(|a| a.kind() == "identifier")
            });
            (matches!(size.kind(), "identifier" | "integer") || simple_length).then_some(size)
        }
        "macro_invocation" => {
            if !matches!(
                text(node.child_by_field_name("macro")?, bytes),
                "vec" | "std::vec" | "alloc::vec"
            ) {
                return None;
            }
            let body = children(node).find(|n| n.kind() == "token_tree")?;
            // Validate the punctuation too. Two identifiers can also be a
            // pair of elements, an expression or a nested macro invocation.
            if body.child_count() != 5
                || body.child(2)?.kind() != ";"
                || !matches!(
                    body.child(1)?.kind(),
                    "integer_literal" | "float_literal" | "char_literal" | "boolean_literal"
                )
            {
                return None;
            }
            let size = body.child(3)?;
            matches!(size.kind(), "identifier" | "integer_literal").then_some(size)
        }
        _ => None,
    }
}

/// Cheap syntax filter. The use proof must still verify the original seed,
/// the type of the new chunk, and a single update across the back edge.
pub(in crate::performance) fn rebuild(
    assignment: Node<'_>,
    target: Node<'_>,
    rhs: Node<'_>,
    bytes: &[u8],
    kind: Collection,
) -> bool {
    let rhs = peel(rhs);
    match assignment.kind() {
        "assignment" | "augmented_assignment" => {
            if !matches!(kind, Collection::Sequence | Collection::Text) {
                return false;
            }
            if assignment.kind() == "augmented_assignment" {
                return assignment
                    .child_by_field_name("operator")
                    .is_some_and(|n| n.kind() == "+=");
            }
            if rhs.kind() == "string" {
                return children(rhs).any(|n| n.kind() == "interpolation");
            }
            rhs.kind() == "binary_operator"
                && rhs
                    .child_by_field_name("operator")
                    .is_some_and(|n| n.kind() == "+")
                && rhs.child_by_field_name("left").is_some_and(|n| {
                    let left = peel(n);
                    left.kind() == "binary_operator" || text(left, bytes) == text(target, bytes)
                })
        }
        "assignment_expression" => match rhs.kind() {
            "macro_invocation" => rhs.child_by_field_name("macro").is_some_and(|n| {
                matches!(text(n, bytes), "format" | "std::format" | "alloc::format")
            }),
            "binary_expression" => {
                let mut first = rhs;
                for _ in 0..8 {
                    if first
                        .child_by_field_name("operator")
                        .is_none_or(|n| n.kind() != "+")
                    {
                        return false;
                    }
                    let Some(left) = first.child_by_field_name("left") else {
                        return false;
                    };
                    first = peel(left);
                    if first.kind() != "binary_expression" {
                        return call(first, bytes).is_some_and(|f| {
                            f.leaf == "clone"
                                && f.receiver
                                    .is_some_and(|r| text(r, bytes) == text(target, bytes))
                        });
                    }
                }
                false
            }
            _ => false,
        },
        _ => false,
    }
}
