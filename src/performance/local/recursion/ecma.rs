//! Restrict the overlap proof to direct module-level bindings. The shared
//! resolver checks each use against the declaration, including later writes.
use super::*;
use crate::performance::project::EcmaBindings;

pub(super) fn constant(decl: Node<'_>) -> bool {
    decl.kind() == "lexical_declaration"
        && decl
            .child_by_field_name("kind")
            .is_some_and(|kind| kind.kind() == "const")
}

/// JS parameters and unannotated TS parameters are checked structurally.
/// When present, an annotation must describe the primitive number type.
pub(super) fn numeric(node: Node<'_>, field: &str, bytes: &[u8]) -> Option<()> {
    if let Some(annotation) = node.child_by_field_name(field) {
        let ty = if annotation.kind() == "type_annotation" {
            children(annotation).next()?
        } else {
            annotation
        };
        return (ty.kind() == "predefined_type" && text(ty, bytes) == "number").then_some(());
    }
    Some(())
}

// A contextual type can constrain an otherwise unannotated arrow parameter
// to a small literal union. Only accept an explicit numeric signature.
fn contextual_type(var: Node<'_>, bytes: &[u8], arity: usize) -> Option<()> {
    let Some(annotation) = var.child_by_field_name("type") else {
        return Some(());
    };
    let ty = children(annotation).next()?;
    if ty.kind() != "function_type" || ty.child_by_field_name("type_parameters").is_some() {
        return None;
    }
    numeric(ty, "return_type", bytes)?;
    let mut params = children(ty.child_by_field_name("parameters")?);
    for _ in 0..arity {
        let param = params.next()?;
        if param.kind() != "required_parameter" || param.child_by_field_name("type").is_none() {
            return None;
        }
        numeric(param, "type", bytes)?;
    }
    params.next().is_none().then_some(())
}

pub(super) fn signature(
    function: Node<'_>,
    bytes: &[u8],
    name: &str,
    params: &[String],
) -> Option<Bounds> {
    if function.child(0)?.kind() == "async"
        || function.child_by_field_name("type_parameters").is_some()
        || name == "arguments"
        || name.contains('\\')
    {
        return None;
    }
    numeric(function, "return_type", bytes)?;
    let (decl, binding) = match function.kind() {
        "function_declaration" => (function, function.child_by_field_name("name")?),
        "arrow_function" => {
            let mut var = function.parent()?;
            while var.kind() == "parenthesized_expression" {
                var = var.parent()?;
            }
            let decl = var.parent()?;
            if var.kind() != "variable_declarator"
                || peel(var.child_by_field_name("value")?) != function
                || !constant(decl)
            {
                return None;
            }
            contextual_type(var, bytes, params.len())?;
            (decl, var.child_by_field_name("name")?)
        }
        _ => return None,
    };
    if binding.kind() != "identifier" || text(binding, bytes) != name {
        return None;
    }
    let parent = decl.parent()?;
    let program = if parent.kind() == "export_statement"
        && parent.child_by_field_name("declaration")? == decl
    {
        parent.parent()?
    } else {
        parent
    };
    if program.kind() != "program" {
        return None;
    }

    let annotations = crate::performance::ecma::jsdoc(decl, bytes);
    let mut fields = function
        .child_by_field_name("parameters")
        .into_iter()
        .flat_map(children)
        .chain(function.child_by_field_name("parameter"));
    for (i, param) in params.iter().enumerate() {
        let field = fields.next()?;
        let ident = match field.kind() {
            "identifier" => field,
            "required_parameter"
                if field.child_by_field_name("value").is_none()
                    && field.child_by_field_name("decorator").is_none() =>
            {
                numeric(field, "type", bytes)?;
                field.child_by_field_name("pattern")?
            }
            _ => return None,
        };
        if ident.kind() != "identifier"
            || text(ident, bytes) != param
            || param.contains('\\')
            || params[..i].contains(param)
            || annotations
                .get(param.as_str())
                .is_some_and(|&ty| ty != "number")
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
    name: &str,
    imports: &Imports<'_>,
) -> Option<()> {
    if site.child_by_field_name("arguments")?.kind() != "arguments"
        || site
            .children(&mut site.walk())
            .any(|part| matches!(part.kind(), "?." | "optional_chain" | "type_arguments"))
    {
        return None;
    }
    EcmaBindings::get(imports, function, bytes)
        .resolves_to(site, bytes, name, function)
        .then_some(())
}
