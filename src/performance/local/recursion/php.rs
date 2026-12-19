//! PHP uses distinct namespaces for variables, functions and methods.
//! A bare call in a method never implicitly calls the method.
use super::*;
use crate::performance::project::PhpNames;

pub(super) fn ordinary_variable(name: &str) -> bool {
    !matches!(
        name,
        "$this"
            | "$GLOBALS"
            | "$_SERVER"
            | "$_GET"
            | "$_POST"
            | "$_FILES"
            | "$_COOKIE"
            | "$_SESSION"
            | "$_REQUEST"
            | "$_ENV"
    )
}

fn integral(ty: Node<'_>, bytes: &[u8]) -> bool {
    ty.kind() == "primitive_type" && text(ty, bytes).eq_ignore_ascii_case("int")
}

pub(super) fn signature(
    function: Node<'_>,
    bytes: &[u8],
    name: &str,
    params: &[String],
    imports: &Imports<'_>,
) -> Option<Bounds> {
    if function.has_error()
        || text(function.child_by_field_name("name")?, bytes) != name
        || function.child_by_field_name("attributes").is_some()
        || children(function).any(|n| n.kind() == "reference_modifier")
        || !integral(function.child_by_field_name("return_type")?, bytes)
        || !PhpNames::get(imports, function, bytes).unique(function, bytes)
    {
        return None;
    }
    if function.kind() == "method_declaration" {
        let class = function.parent()?.parent()?;
        if class.kind() != "class_declaration"
            || class.child_by_field_name("attributes").is_some()
            || name.starts_with("__")
        {
            return None;
        }
    } else if function.kind() != "function_definition" {
        return None;
    }
    let mut fields = children(function.child_by_field_name("parameters")?);
    for (i, param) in params.iter().enumerate() {
        let field = fields.next()?;
        if field.kind() != "simple_parameter"
            || field.child_by_field_name("attributes").is_some()
            || field.child_by_field_name("reference_modifier").is_some()
            || field.child_by_field_name("default_value").is_some()
            || !integral(field.child_by_field_name("type")?, bytes)
            || text(field.child_by_field_name("name")?, bytes) != param
            || !ordinary_variable(param)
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
    let names = PhpNames::get(imports, site, bytes);
    if function.kind() == "function_definition" {
        let target = names.function_name(site.child_by_field_name("function")?, bytes)?;
        return (target == names.declared_name(function, bytes)?).then_some(());
    }

    let member = site.child_by_field_name("name")?;
    if member.kind() != "name"
        || !text(member, bytes).eq_ignore_ascii_case(text(function.child_by_field_name("name")?, bytes))
        // A braced name can be an expression, even a bare constant.
        || site.children(&mut site.walk()).any(|n| n.kind() == "{")
    {
        return None;
    }
    let class = function.parent()?.parent()?;
    let is_static = children(function).any(|n| n.kind() == "static_modifier");
    match site.kind() {
        "scoped_call_expression" if is_static => {
            let scope = names.class_name(site.child_by_field_name("scope")?, bytes)?;
            (scope == names.declared_name(class, bytes)?).then_some(())
        }
        "member_call_expression" if !is_static => {
            let receiver = site.child_by_field_name("object")?;
            (receiver.kind() == "variable_name"
                && text(receiver, bytes) == "$this"
                && (children(class).any(|n| n.kind() == "final_modifier")
                    || children(function).any(|n| {
                        n.kind() == "final_modifier"
                            || (n.kind() == "visibility_modifier"
                                && text(n, bytes).eq_ignore_ascii_case("private"))
                    })))
            .then_some(())
        }
        _ => None,
    }
}

impl Recurrence<'_> {
    /// All non-default arms must be literal stopping points for one input.
    pub(super) fn php_match(&mut self, node: Node<'_>) -> Option<()> {
        let index = self.parameter(node.child_by_field_name("condition")?)?;
        let mut arms = children(node.child_by_field_name("body")?).peekable();
        while let Some(arm) = arms.next() {
            let value = arm.child_by_field_name("return_expression")?;
            if arm.kind() == "match_default_expression" {
                return (arms.peek().is_none() && self.scalar(value, &[], true, 0)).then_some(());
            }
            self.base(value, false)?;
            for literal in children(arm.child_by_field_name("conditional_expressions")?) {
                self.bounds.point(index, self.number(literal)?)?;
            }
        }
        None
    }
}
