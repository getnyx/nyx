//! Repeatable reductions on plain data and literal Rust regex construction.
use super::*;

pub(super) fn classify<'a>(c: &Candidate<'a, '_>) -> Option<Proven<'a>> {
    let invocation = call(c.node, c.bytes)?;
    if !c.python && c.op.kind == OperationKind::Call && invocation.leaf == "new" {
        return regex(c, invocation);
    }
    let reduction = match invocation.leaf {
        "sum" => ExportKind::Sum,
        "min" => ExportKind::Min,
        "max" => ExportKind::Max,
        "product" if !c.python => ExportKind::Product,
        _ => return None,
    };
    let input = c.op.subject;
    if c.op.kind != OperationKind::LinearScan
        || c.op.collection != Collection::Sequence
        || c.op.units != Bound::Length(input)
        || !c.op.dependencies.contains(&input)
    {
        return None;
    }
    let element = element_type(c, input)?;
    let name = c.text(if c.python {
        python_input(c, invocation, element)?
    } else {
        rust_input(c, invocation, element)?
    });
    if !c.stable(input, name) {
        return None;
    }
    Some(Proven::new(reduction, name))
}

pub(super) fn advice(proven: Proven<'_>) -> Advice {
    let name = proven.name;
    let reduction = match proven.kind {
        ExportKind::Sum => "sum",
        ExportKind::Min => "minimum",
        ExportKind::Max => "maximum",
        ExportKind::Product => "product",
        ExportKind::Regex => return Advice {
            operation: "compiles the same literal regular expression".into(),
            suggestion: "Compile the regex once on first use and reuse it for subsequent matches. Preserve the existing error handling.".into(),
        },
        _ => unreachable!(),
    };
    Advice {
        operation: format!("recomputes the {reduction} of `{name}`"),
        suggestion: format!(
            "Compute the {reduction} once when first needed and reuse it while `{name}` is unchanged."
        ),
    }
}

// A collection annotation alone does not rule out user-defined comparisons
// or addition. Also exclude key functions, initial values and generators.
fn python_input<'tree>(
    c: &Candidate<'_, 'tree>,
    f: Call<'_, 'tree>,
    element: &str,
) -> Option<Node<'tree>> {
    if f.receiver.is_some() || !c.builtin(f.leaf) || c.op.arguments != [c.op.subject] {
        return None;
    }
    let arg = peel(children(f.args).next()?);
    (arg.kind() == "identifier" && matches!(element, "int" | "float") && c.builtin(element))
        .then_some(arg)
}

// Only a fresh shared iterator, optionally copying primitive numbers. In
// particular, never reuse results from stateful adapters or a consumed input.
fn rust_input<'tree>(
    c: &Candidate<'_, 'tree>,
    f: Call<'_, 'tree>,
    element: &str,
) -> Option<Node<'tree>> {
    if children(f.args).next().is_some() {
        return None;
    }
    let mut iter = call(peel(f.receiver?), c.bytes)?;
    if iter.leaf == "copied" && children(iter.args).next().is_none() {
        iter = call(peel(iter.receiver?), c.bytes)?;
    }
    let source = peel(iter.receiver?);
    if iter.leaf != "iter" || children(iter.args).next().is_some() || source.kind() != "identifier"
    {
        return None;
    }
    let fold = matches!(f.leaf, "sum" | "product");
    if !primitive(c, element)
        || matches!(element, "bool" | "char")
        || (!fold && matches!(element, "f32" | "f64"))
    {
        return None;
    }
    // Sum and Product can dispatch to custom accumulators even on a slice
    // of primitives. Require an explicit primitive result at the call, let,
    // or on the enclosing function for a direct return.
    if fold {
        let result = c
            .node
            .child_by_field_name("function")?
            .child_by_field_name("type_arguments")
            .and_then(|args| children(args).next())
            .or_else(|| {
                c.node
                    .parent()
                    .filter(|parent| parent.kind() == "let_declaration")?
                    .child_by_field_name("type")
            })
            .or_else(|| return_type(c))?;
        if c.text(result) != element {
            return None;
        }
    }
    Some(source)
}

fn return_type<'tree>(c: &Candidate<'_, 'tree>) -> Option<Node<'tree>> {
    let body = c.function.child_by_field_name("body")?;
    let parent = c.node.parent()?;
    if (parent == body && c.node.next_named_sibling().is_none())
        || (parent.kind() == "return_expression"
            && !std::iter::successors(parent.parent(), Node::parent)
                .take_while(|n| *n != body)
                .any(|n| matches!(n.kind(), "closure_expression" | "async_block")))
    {
        c.function.child_by_field_name("return_type")
    } else {
        None
    }
}

fn regex<'a>(c: &Candidate<'a, '_>, f: Call<'_, '_>) -> Option<Proven<'a>> {
    let mut args = children(f.args);
    let pattern = peel(args.next()?);
    if !matches!(pattern.kind(), "string_literal" | "raw_string_literal") || args.next().is_some() {
        return None;
    }
    match c.text(f.function) {
        "::regex::Regex::new" | "::regex::bytes::Regex::new" => {}
        "regex::Regex::new" | "regex::bytes::Regex::new" if c.rust_std("regex") => {}
        "Regex::new"
            if c.rust_std("regex")
                && c.rust_std("Regex")
                && matches!(
                    c.summary.rust_use_map.as_ref()?.get("Regex")?.as_str(),
                    "regex::Regex" | "regex::bytes::Regex"
                ) => {}
        _ => return None,
    }
    Some(Proven::new(ExportKind::Regex, c.text(f.function)))
}
