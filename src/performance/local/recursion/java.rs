//! Java self-calls must resolve to the current method without virtual
//! dispatch, boxing or a change in the argument type after subtraction.
use super::*;
use crate::performance::{java::has, project::JavaClasses};

fn integral(decl: Node<'_>, bytes: &[u8]) -> bool {
    decl.child_by_field_name("dimensions").is_none()
        && decl.child_by_field_name("type").is_some_and(|ty| {
            ty.kind() == "integral_type" && matches!(text(ty, bytes), "int" | "long")
        })
}

fn annotated(decl: Node<'_>) -> bool {
    children(decl).any(|n| match n.kind() {
        "modifiers" => children(n).next().is_some(),
        "annotation" | "marker_annotation" => true,
        _ => false,
    })
}

pub(super) fn signature(
    function: Node<'_>,
    bytes: &[u8],
    name: &str,
    params: &[String],
    imports: &Imports<'_>,
) -> Option<Bounds> {
    let class = function.parent()?.parent()?;
    if function.kind() != "method_declaration"
        || function.has_error()
        || function.child_by_field_name("type_parameters").is_some()
        || text(function.child_by_field_name("name")?, bytes) != name
        || !integral(function, bytes)
        || annotated(function)
        || annotated(class)
        || !(JavaClasses::modifier(function, "static")
            || JavaClasses::modifier(function, "private")
            || JavaClasses::modifier(function, "final")
            || JavaClasses::modifier(class, "final"))
        || !JavaClasses::get(imports, function, bytes).unique_method(function, name)
    {
        return None;
    }
    let mut fields = children(function.child_by_field_name("parameters")?);
    for (i, param) in params.iter().enumerate() {
        let field = fields.next()?;
        if field.kind() != "formal_parameter"
            || !integral(field, bytes)
            || text(field.child_by_field_name("name")?, bytes) != param
            || params[..i].contains(param)
        {
            return None;
        }
    }
    fields
        .next()
        .is_none()
        .then(|| Bounds::numeric(params.len()))
}

pub(super) fn self_call(
    site: Node<'_>,
    function: Node<'_>,
    bytes: &[u8],
    imports: &Imports<'_>,
) -> Option<()> {
    if site.kind() != "method_invocation"
        || site.child_by_field_name("type_arguments").is_some()
        || has(site, "super")
    {
        return None;
    }
    if let Some(receiver) = site.child_by_field_name("object") {
        if JavaClasses::modifier(function, "static") {
            let class = function.parent()?.parent()?.child_by_field_name("name")?;
            if text(receiver, bytes) != text(class, bytes)
                || !JavaClasses::get(imports, function, bytes)
                    .class_receiver(receiver, bytes, imports)
            {
                return None;
            }
        } else if receiver.kind() != "this" {
            return None;
        }
    }
    // n - 1L has type long, even if n is an int.
    let params = children(function.child_by_field_name("parameters")?);
    for (arg, field) in children(site.child_by_field_name("arguments")?).zip(params) {
        if let Some((_, _, step)) = operands(peel(arg))
            && text(step, bytes).ends_with(['L', 'l'])
            && text(field.child_by_field_name("type")?, bytes) != "long"
        {
            return None;
        }
    }
    Some(())
}

impl<'a> Recurrence<'a> {
    pub(super) fn java_locals(&self, stmt: Node<'_>, locals: &mut Vec<&'a str>) -> Option<()> {
        if !integral(stmt, self.bytes) && self.text(stmt.child_by_field_name("type")?) != "var" {
            return None;
        }
        for decl in stmt.children_by_field_name("declarator", &mut stmt.walk()) {
            if decl.child_by_field_name("dimensions").is_some() {
                return None;
            }
            locals.push(self.local(
                decl.child_by_field_name("name")?,
                decl.child_by_field_name("value")?,
                locals,
            )?);
        }
        Some(())
    }

    // Only scalar cases may stop recursion. Empty labels can fall through
    // to a base return, never into a recursive default.
    pub(super) fn java_switch(&mut self, node: Node<'_>, last: bool, value: bool) -> Option<()> {
        let index = self.parameter(node.child_by_field_name("condition")?)?;
        let mut fallthrough = false;
        let mut arms = children(node.child_by_field_name("body")?).peekable();
        while let Some(arm) = arms.next() {
            let mut parts = children(arm).peekable();
            let mut default = false;
            while let Some(label) = parts.next_if(|n| n.kind() == "switch_label") {
                if label.child(0)?.kind() == "default" {
                    if fallthrough || !last || arms.peek().is_some() {
                        return None;
                    }
                    default = true;
                } else {
                    if default {
                        return None;
                    }
                    for literal in children(label) {
                        self.bounds.point(index, self.number(literal)?)?;
                    }
                    fallthrough = true;
                }
            }
            let Some(stmt) = parts.next() else {
                continue;
            };
            if parts.next().is_some() {
                return None;
            }
            let expr = match (value, stmt.kind()) {
                (true, "expression_statement") | (false, "return_statement") => body::one(stmt)?,
                _ => return None,
            };
            if default {
                return self.scalar(expr, &[], true, 0).then_some(());
            }
            self.base(expr, false)?;
            fallthrough = false;
        }
        (!last && !fallthrough).then_some(())
    }
}
