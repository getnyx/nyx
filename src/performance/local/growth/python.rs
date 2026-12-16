//! Python sequence addition, separate from arithmetic and in-place extension.
use super::*;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Sequence {
    List,
    Tuple,
    Bytes,
    Text,
}

impl Sequence {
    fn ty(self) -> &'static str {
        match self {
            Self::List => "list",
            Self::Tuple => "tuple",
            Self::Bytes => "bytes",
            Self::Text => "str",
        }
    }

    fn annotation(c: &Candidate<'_, '_>, ty: &str) -> Option<Self> {
        let base = python_base(ty)?;
        if !c.builtin(base) {
            return None;
        }
        match base {
            "bytes" => Some(Self::Bytes),
            "str" => Some(Self::Text),
            "list" => Some(Self::List),
            "tuple" => Some(Self::Tuple),
            _ => None,
        }
    }

    fn literal(c: &Candidate<'_, '_>, node: Node<'_>) -> Option<Self> {
        match node.kind() {
            "list" => Some(Self::List),
            "tuple" => Some(Self::Tuple),
            "string" => {
                let prefix = c.text(node).split(['\'', '"']).next()?;
                if prefix.contains(['b', 'B']) {
                    Some(Self::Bytes)
                } else {
                    Some(Self::Text)
                }
            }
            _ => None,
        }
    }
}

pub(super) fn classify(c: &Candidate<'_, '_>) -> Option<(Advice, Option<u32>)> {
    let left = c.node.child_by_field_name("left")?;
    let name = c.text(left);
    let (init, kind, empty) = seed(c, name)?;
    let (prior, chunks) = parts(c, name, kind)?;
    if !private(c, name, init, left, prior) {
        return None;
    }
    let mut width = (empty && chunks.len() == 1).then_some(0u32);
    for chunk in chunks {
        let fixed = contribution(c, kind, chunk)?;
        width = width.zip(fixed).and_then(|(n, k)| n.checked_add(k));
    }

    let suggestion = match kind {
        Sequence::List if width == Some(1) => {
            format!("Use `{name}.append(item)` to add each item in place.")
        }
        Sequence::List => format!("Use `{name}.extend(chunk)` to add each chunk in place."),
        Sequence::Tuple => {
            "Accumulate the items in a list and convert it to a tuple once after the loop.".into()
        }
        Sequence::Bytes => {
            "Collect the byte chunks and call `b\"\".join(chunks)` once after the loop.".into()
        }
        Sequence::Text => {
            "Collect the text fragments and call `\"\".join(parts)` once after the loop.".into()
        }
    };
    let operation = format!(
        "can rebuild `{name}` by copying the entire previous {}",
        kind.ty()
    );
    Some((
        Advice {
            operation,
            suggestion,
        },
        width,
    ))
}

/// A direct initialization in the loop's containing block runs once per
/// entry. Reject a reset inside the loop or a seed from an unknown caller.
fn seed<'t>(c: &Candidate<'_, 't>, name: &str) -> Option<(Node<'t>, Sequence, bool)> {
    let mut stmt = c.enclosing;
    while let Some(previous) = stmt.prev_named_sibling() {
        stmt = previous;
        let Some(assignment) = stmt.named_child(0) else {
            continue;
        };
        if stmt.kind() != "expression_statement" || assignment.kind() != "assignment" {
            continue;
        }
        let lhs = assignment.child_by_field_name("left")?;
        if c.text(lhs) != name {
            continue;
        }
        let rhs = peel(assignment.child_by_field_name("right")?);
        let (kind, empty) = if let Some(f) = call(rhs, c.bytes) {
            if f.receiver.is_some() || children(f.args).next().is_some() {
                return None;
            }
            (Sequence::annotation(c, c.text(f.function))?, true)
        } else {
            (Sequence::literal(c, rhs)?, rhs.named_child_count() == 0)
        };
        return Some((lhs, kind, empty));
    }
    None
}

/// Flatten a bounded left-associated chain, preserving the single prefix.
fn parts<'t>(
    c: &Candidate<'_, 't>,
    name: &str,
    kind: Sequence,
) -> Option<(Option<Node<'t>>, Vec<Node<'t>>)> {
    let mut rhs = peel(c.node.child_by_field_name("right")?);
    if c.node.kind() == "augmented_assignment" {
        // Lists extend in place and runtimes can reuse string storage.
        return matches!(kind, Sequence::Bytes | Sequence::Tuple).then_some((None, vec![rhs]));
    }
    if kind == Sequence::Text && rhs.kind() == "string" {
        let mut fields = children(rhs);
        if !c.text(fields.next()?).contains(['f', 'F']) {
            return None;
        }
        let first = fields.next()?;
        let prefix = first.child_by_field_name("expression")?;
        if first.kind() != "interpolation"
            || first.child_count() != 3
            || first.child(1)? != prefix
            || c.text(prefix) != name
            || !fields.any(|n| matches!(n.kind(), "string_content" | "interpolation"))
        {
            return None;
        }
        return Some((Some(prefix), vec![rhs]));
    }
    let mut chunks = Vec::new();
    while rhs.kind() == "binary_operator" {
        if rhs.child_by_field_name("operator")?.kind() != "+" || chunks.len() >= 8 {
            return None;
        }
        chunks.push(peel(rhs.child_by_field_name("right")?));
        rhs = peel(rhs.child_by_field_name("left")?);
    }
    (rhs.kind() == "identifier" && c.text(rhs) == name && !chunks.is_empty())
        .then_some((Some(rhs), chunks))
}

/// A list/tuple literal has a known width even when the item value varies.
/// For a chunk from the input, prove its type but leave its width unknown.
fn contribution(c: &Candidate<'_, '_>, kind: Sequence, chunk: Node<'_>) -> Option<Option<u32>> {
    if let Some(literal) = Sequence::literal(c, chunk) {
        if kind != literal {
            return None;
        }
        if matches!(kind, Sequence::List | Sequence::Tuple) {
            let mut n = 0;
            for item in children(chunk) {
                if matches!(item.kind(), "list_splat" | "dictionary_splat")
                    || c.text(item).trim_start().starts_with('*')
                {
                    return None;
                }
                n += 1;
            }
            return (n > 0).then_some(Some(n));
        }
        return children(chunk)
            .any(|n| matches!(n.kind(), "string_content" | "interpolation"))
            .then_some(None);
    }
    let input = c.facts.loops.get(c.op.repeated_by? as usize)?.input;
    let name = c.text(chunk);
    let ty = match chunk.kind() {
        "identifier"
            if c.enclosing
                .child_by_field_name("left")
                .is_some_and(|item| c.text(item) == name)
                && !c.bindings.written(name) =>
        {
            element_type(c, input)?
        }
        "identifier" if !c.bindings.written(name) => {
            let i = c.summary.param_names.iter().position(|p| p == name)?;
            c.param_type(Value::Param(i as u32))?
        }
        "subscript" => {
            let source = c.text(chunk.child_by_field_name("value")?);
            let index = chunk.child_by_field_name("subscript")?;
            if !matches!(index.kind(), "integer" | "identifier") || c.bindings.written(source) {
                return None;
            }
            let i = c.summary.param_names.iter().position(|p| p == source)?;
            element_type(c, Value::Param(i as u32))?
        }
        _ => return None,
    };
    (Sequence::annotation(c, ty)? == kind).then_some(None)
}

/// If anyone retains this version, replacing it by a mutable accumulator
/// could change a snapshot. Continue through deferred and nested scopes.
fn private(
    c: &Candidate<'_, '_>,
    name: &str,
    seed: Node<'_>,
    left: Node<'_>,
    prior: Option<Node<'_>>,
) -> bool {
    if !c.bindings.ordinary_helper(c.node, c.bytes)
        || c.summary.param_names.iter().any(|s| s == name)
        || c.function.parent().is_some_and(|n| n.kind() == "lambda")
    {
        return false;
    }
    let mut pending = vec![c.function];
    let mut remaining = 16_384usize;
    while let Some(n) = pending.pop() {
        remaining -= 1;
        if n.kind() == "identifier" {
            if matches!(c.text(n), "vars" | "locals" | "eval" | "exec") {
                return false;
            }
            if c.text(n) != name || n == left || Some(n) == prior || n == seed {
                continue;
            }
            if n.start_byte() < c.enclosing.end_byte() {
                return false;
            }
        } else {
            if n.named_child_count() > remaining - pending.len() {
                return false;
            }
            pending.extend(children(n));
        }
    }
    true
}
