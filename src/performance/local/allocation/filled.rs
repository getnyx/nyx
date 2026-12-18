//! Fixed-width temporary storage. A full use walk must rule out aliases,
//! retained references, and transfer of ownership before suggesting reuse.
use super::*;

pub(super) fn classify<'a>(c: &Candidate<'a, '_>, size: Node<'_>) -> Option<Proven<'a>> {
    if !c.python {
        let name = c.text(c.node.child_by_field_name("macro")?);
        if !c.rust_std(name.split("::").next()?) {
            return None;
        }
    }
    if !invariant_size(c, size) || local_uses(c, Temporary::Filled).is_none() {
        return None;
    }
    Some(Proven::new(ExportKind::Filled, ""))
}

pub(super) fn access(c: &Candidate<'_, '_>, value: Node<'_>) -> bool {
    let Some(index) = value.parent() else {
        return false;
    };
    if c.python {
        return index.kind() == "subscript"
            && index.named_child_count() == 2
            && index.child_by_field_name("value") == Some(value)
            && index.child_by_field_name("subscript").is_some_and(|n| {
                copy::integer_index(c, n)
                    && !c.bytes[n.end_byte()..index.end_byte()].contains(&b',')
            });
    }
    // A borrow of a vector element may outlive this iteration.
    index.kind() == "index_expression"
        && index.named_child(0) == Some(value)
        && index
            .named_child(1)
            .is_some_and(|n| copy::integer_index(c, n))
        && !std::iter::successors(index.parent(), Node::parent)
            .take_while(|n| *n != c.enclosing)
            .any(|n| {
                matches!(
                    n.kind(),
                    "reference_expression" | "ref_pattern" | "field_expression"
                )
            })
}
