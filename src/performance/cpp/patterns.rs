//! Standard operations on a single supported range. No deduction from
//! an arbitrary method named find, begin, size or count.
use super::*;
use bindings::{name, write};

pub(super) fn method<'a, 't>(n: Node<'t>, b: &Bindings<'a>) -> Option<(&'a str, Node<'t>)> {
    let f = call(peel(n), b.bytes)?;
    if f.function.kind() != "field_expression"
        || !has(f.function, ".")
        || children(f.args).next().is_some()
    {
        return None;
    }
    Some((f.leaf, peel(f.receiver?)))
}

pub(super) fn driver(n: Node<'_>, b: &Bindings<'_>) -> Option<Value> {
    let (collection, key) = if n.kind() == "for_range_loop" {
        if n.child_by_field_name("initializer").is_some() || has(n, ";") {
            return None;
        }
        let container = b.value(n.child_by_field_name("right")?);
        let item = b.shape(container).item()?;
        let d = n.child_by_field_name("declarator")?;
        let ty = b.ty(n, d)?;
        if !matches!(ty, Shape::Auto) && ty != item {
            return None;
        }
        (container, name(d)?)
    } else {
        let decl = n.child_by_field_name("initializer")?;
        let d = decl.child_by_field_name("declarator")?;
        if decl.kind() != "declaration"
            || d.kind() != "init_declarator"
            || b.ty(decl, d)? != Shape::Size
            || text(peel(d.child_by_field_name("value")?), b.bytes) != "0"
            || decl
                .children_by_field_name("declarator", &mut decl.walk())
                .count()
                != 1
        {
            return None;
        }
        let counter = d.child_by_field_name("declarator")?;
        let cond = peel(n.child_by_field_name("condition")?);
        let update = peel(n.child_by_field_name("update")?);
        if counter.kind() != "identifier"
            || cond.kind() != "binary_expression"
            || !has(cond, "<")
            || text(peel(cond.child_by_field_name("left")?), b.bytes) != text(counter, b.bytes)
            || update.kind() != "update_expression"
            || !has(update, "++")
            || text(peel(update.child_by_field_name("argument")?), b.bytes)
                != text(counter, b.bytes)
        {
            return None;
        }
        let ("size", range) = method(cond.child_by_field_name("right")?, b)? else {
            return None;
        };
        (b.value(range), counter)
    };
    b.shape(collection).item()?;
    let mut stack = vec![n.child_by_field_name("body")?];
    while let Some(part) = stack.pop() {
        if write(part).is_some_and(|target| text(target, b.bytes) == text(key, b.bytes)) {
            return None;
        }
        stack.extend(children(part));
    }
    Some(collection)
}

fn scalar(n: Node<'_>, b: &Bindings<'_>) -> Option<Shape> {
    let n = peel(n);
    let shape = match n.kind() {
        "number_literal" => Shape::Number,
        "char_literal" => Shape::Char,
        "identifier" => b.shape(b.value(n)),
        "subscript_expression" => {
            let indices = n.child_by_field_name("indices")?;
            if !matches!(b.value(only(indices)?), Value::Item(_)) {
                return None;
            }
            b.shape(b.value(n.child_by_field_name("argument")?))
                .item()?
        }
        _ => return None,
    };
    (shape.numeric() || shape == Shape::String).then_some(shape)
}

fn sequence(start: Node<'_>, stop: Node<'_>, b: &Bindings<'_>) -> Option<Value> {
    let (left, range) = method(start, b)?;
    let (right, end) = method(stop, b)?;
    let id = b.value(range);
    if !matches!(
        (left, right),
        ("begin", "end") | ("cbegin", "cend") | ("rbegin", "rend") | ("crbegin", "crend")
    ) || id != b.value(end)
        || b.shape(id).item().is_none()
    {
        return None;
    }
    Some(id)
}

pub(super) fn operation(n: Node<'_>, b: &Bindings<'_>) -> Option<(OperationKind, Value, Bound)> {
    let c = call(n, b.bytes)?;
    let values = args(c.args)?;
    let (kind, id) = if c.function.kind() == "field_expression" {
        let [probe] = values.as_slice() else {
            return None;
        };
        let id = b.value(c.receiver?);
        if !has(c.function, ".")
            || !matches!(c.leaf, "find" | "rfind")
            || b.shape(id) != Shape::String
            || scalar(*probe, b)? != Shape::Char
        {
            return None;
        }
        (OperationKind::LinearScan, id)
    } else {
        if c.function.kind() != "qualified_identifier" {
            return None;
        }
        let [start, end, tail @ ..] = values.as_slice() else {
            return None;
        };
        let id = sequence(*start, *end, b)?;
        let elem = b.shape(id).item()?;
        let name = text(c.function, b.bytes);
        match (name, tail) {
            ("std::find" | "std::count", [probe]) if b.names.header("<algorithm>") => {
                let needle = scalar(*probe, b)?;
                if needle != elem && !(needle.numeric() && elem.numeric()) {
                    return None;
                }
                (OperationKind::LinearScan, id)
            }
            ("std::min_element" | "std::max_element", [])
                if b.names.header("<algorithm>") && elem.numeric() =>
            {
                (OperationKind::Compute, id)
            }
            ("std::accumulate", [initial])
                if b.names.header("<numeric>")
                    && elem.numeric()
                    && initial.kind() == "number_literal"
                    && matches!(
                        text(*initial, b.bytes),
                        "0" | "0L" | "0LL" | "0.0" | "0u" | "0U"
                    ) =>
            {
                (OperationKind::Compute, id)
            }
            _ => return None,
        }
    };
    Some((kind, id, Bound::Length(id)))
}

pub(super) fn accessor(n: Node<'_>, b: &Bindings<'_>) -> bool {
    let Some((leaf, target)) = method(n, b) else {
        return false;
    };
    let shape = b.shape(b.value(target));
    if shape == Shape::String && matches!(leaf, "c_str" | "data") {
        return true;
    }
    shape.item().is_some()
        && matches!(
            leaf,
            "begin"
                | "end"
                | "cbegin"
                | "cend"
                | "rbegin"
                | "rend"
                | "crbegin"
                | "crend"
                | "size"
                | "empty"
        )
}

// A complete scan is a valid reduction. Require the equality and
// short-circuit exit before treating a nested loop as a lookup.
pub(super) fn lookup(n: Node<'_>, b: &Bindings<'_>, outer: u16, input: Value) -> Option<()> {
    if n.kind() != "for_range_loop" || b.shape(input) != Shape::VectorInt {
        return None;
    }
    let key = name(n.child_by_field_name("declarator")?)?;
    let mut branch = n.child_by_field_name("body")?;
    if branch.kind() == "compound_statement" {
        branch = only(branch)?;
    }
    if branch.kind() != "if_statement" || branch.child_by_field_name("alternative").is_some() {
        return None;
    }
    let test = peel(only(branch.child_by_field_name("condition")?)?);
    if test.kind() != "binary_expression" || !has(test, "==") {
        return None;
    }
    let left = peel(test.child_by_field_name("left")?);
    let right = peel(test.child_by_field_name("right")?);
    if ![(left, right), (right, left)].into_iter().any(|(k, v)| {
        text(k, b.bytes) == text(key, b.bytes)
            && b.value(v) == Value::Item(outer)
            && b.shape(b.value(v)) == Shape::Int
            && text(v, b.bytes) != text(k, b.bytes)
    }) {
        return None;
    }
    let yes = branch.child_by_field_name("consequence")?;
    if yes.kind() == "break_statement" {
        return Some(());
    }
    if yes.kind() != "compound_statement" {
        return None;
    }
    let mut parts = children(yes);
    let first = parts.next()?;
    if first.kind() == "break_statement" {
        return parts.next().is_none().then_some(());
    }
    let increment = only(first)?;
    if first.kind() != "expression_statement"
        || increment.kind() != "update_expression"
        || !has(increment, "++")
        || !b
            .declared(increment.child_by_field_name("argument")?)?
            .numeric()
    {
        return None;
    }
    (parts.next()?.kind() == "break_statement" && parts.next().is_none()).then_some(())
}
