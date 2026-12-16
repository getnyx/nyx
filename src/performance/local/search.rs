//! Repeated searches require a known sequential input. The number of
//! enclosing loops alone says nothing about the cost of a lookup.
use super::*;

pub(super) fn classify<'a>(c: &Candidate<'a, '_>) -> Option<Proven<'a>> {
    let subject = c.op.subject;
    if c.op.collection != Collection::Sequence || c.op.units != Bound::Length(subject) {
        return None;
    }
    let (receiver, probe, mode) = if c.python && c.node.kind() == "comparison_operator" {
        (
            peel(c.node.named_child(1)?),
            peel(c.node.named_child(0)?),
            ExportKind::Search,
        )
    } else if let Some(p) = probe(c.node, c.bytes) {
        // An expression in the predicate is evaluated once per candidate.
        // Replacing it with one lookup could skip observable property reads.
        if !simple_probe(p.key)
            || c.node.kind() == "call" && !c.builtin(call(c.node, c.bytes)?.leaf)
        {
            return None;
        }
        (
            p.source,
            p.key,
            if p.first_match {
                ExportKind::FirstMatch
            } else {
                ExportKind::Search
            },
        )
    } else {
        let f = call(c.node, c.bytes)?;
        let mut args = children(f.args);
        let needle = peel(args.next()?);
        if args.next().is_some() {
            return None;
        }
        let receiver = peel(f.receiver?);
        match (c.python, f.leaf) {
            (true, "index") => (receiver, needle, ExportKind::Position),
            (true, "count") => (receiver, needle, ExportKind::Count),
            (false, "contains") => (receiver, needle, ExportKind::Search),
            (false, "find" | "any" | "position") => {
                let iter = call(receiver, c.bytes)?;
                if iter.leaf != "iter" || children(iter.args).next().is_some() {
                    return None;
                }
                let mode = match f.leaf {
                    "find" => ExportKind::FirstMatch,
                    "position" => ExportKind::Position,
                    _ => ExportKind::Search,
                };
                (peel(iter.receiver?), equality(needle, c.bytes)?, mode)
            }
            _ => return None,
        }
    };
    if receiver.kind() != "identifier"
        || !plain_key(probe)
        || (c.helper() && !simple_probe(probe))
        || (c.python && !python_probe(c, probe))
    {
        return None;
    }
    if !trusted(c, subject) || !c.stable(subject, c.text(receiver)) {
        return None;
    }
    let name = c.text(receiver);
    let python = c.python;
    let literal = matches!(
        probe.kind(),
        "integer" | "integer_literal" | "char_literal" | "string_literal" | "string"
    ) && (!python || element_type(c, subject).is_some_and(|ty| !ty.is_empty()));
    Some(Proven {
        kind: mode,
        name,
        fixed_probe: literal,
    })
}

pub(super) fn advice(proven: Proven<'_>, python: bool) -> Advice {
    let Proven {
        kind,
        name,
        fixed_probe: literal,
    } = proven;
    let suggestion = match (python, kind) {
        (_, _) if literal => {
            "Save this fixed lookup's result on first use. Preserve missing-value behavior and reuse the result only while the input is unchanged."
        }
        (true, ExportKind::Count) => {
            "For hashable values, consider building a frequency table on first use if the extra memory is acceptable."
        }
        (true, ExportKind::FirstMatch) => {
            "Consider indexing the first match for each hashable key on first use. Preserve order, duplicates and the behavior on a miss."
        }
        (true, ExportKind::Position) => {
            "Consider a first-position index for hashable values. Preserve the first match and the exception on a missing value."
        }
        (true, _) => {
            "For hashable values, consider building a set on first use if equality is stable and the extra memory is acceptable."
        }
        (false, ExportKind::Position | ExportKind::FirstMatch) => {
            "Consider indexing the first match per key. Preserve order, duplicate handling and borrowing semantics."
        }
        (false, _) => {
            "Consider a HashSet of borrowed keys if hashing preserves equality and the extra memory is acceptable."
        }
    };
    Advice {
        operation: format!("repeatedly searches `{name}` from the start"),
        suggestion: suggestion.into(),
    }
}

fn trusted(c: &Candidate<'_, '_>, id: Value) -> bool {
    let Some(element) = element_type(c, id) else {
        return false;
    };
    if c.python {
        element.is_empty()
            || matches!(element, "int" | "str" | "bytes" | "bool" | "float") && c.builtin(element)
    } else {
        (primitive(c, element) && !matches!(element, "f32" | "f64"))
            || (matches!(element, "String" | "&str") && c.rust_std(element.trim_start_matches('&')))
    }
}

fn simple_probe(node: Node<'_>) -> bool {
    matches!(
        node.kind(),
        "identifier" | "integer" | "integer_literal" | "string_literal" | "char_literal"
    ) || (node.kind() == "string" && !children(node).any(|child| child.kind() == "interpolation"))
}

fn plain_key(node: Node<'_>) -> bool {
    simple_probe(node)
        || matches!(
            node.kind(),
            "attribute" | "field_expression" | "subscript" | "index_expression"
        )
}

// A primitive sequence can still dispatch to a custom key's __eq__. Avoid
// recommending a different number or order of those calls when visible.
fn python_probe(c: &Candidate<'_, '_>, key: Node<'_>) -> bool {
    if key.kind() != "identifier" {
        return true;
    }
    let name = c.text(key);
    if let Some(region) = c.op.repeated_by.and_then(|i| c.facts.loops.get(i as usize))
        && c.enclosing
            .child_by_field_name("left")
            .is_some_and(|n| c.text(n) == name)
    {
        return element_type(c, region.input).is_none() || trusted(c, region.input);
    }
    let Some(index) = c.summary.param_names.iter().position(|p| p == name) else {
        return true;
    };
    c.param_type(Value::Param(index as u32))
        .is_none_or(|ty| matches!(ty, "int" | "str" | "bytes" | "bool" | "float") && c.builtin(ty))
}

fn equality<'tree>(predicate: Node<'tree>, bytes: &[u8]) -> Option<Node<'tree>> {
    if predicate.kind() != "closure_expression" {
        return None;
    }
    let params = predicate.child_by_field_name("parameters")?;
    let arg = peel(children(params).next()?);
    if arg.kind() != "identifier" {
        return None;
    }
    let body = peel(predicate.child_by_field_name("body")?);
    equality_key(body, arg, bytes)
}
