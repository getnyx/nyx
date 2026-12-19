//! Direct C and C++ calls with built-in integer parameters and scalar locals.
//! Restrict results too, so no arithmetic can invoke a C++ operator overload.
use super::*;
use crate::performance::project::{CBindings, CppBindings};

// Avoid narrow conversions on recursive edges. Even a minimum-width C int
// can represent all the small thresholds and signed decrements we accept.
fn domain(decl: Node<'_>, bytes: &[u8]) -> Option<(bool, u32)> {
    let ty = decl.child_by_field_name("type")?;
    for part in children(decl).filter(|&n| n != ty) {
        match (decl.kind(), part.kind()) {
            ("function_definition", "function_declarator" | "compound_statement")
            | ("parameter_declaration", "identifier")
            | ("declaration", "init_declarator") => {}
            ("function_definition", "storage_class_specifier")
                if matches!(text(part, bytes), "static" | "inline" | "extern") => {}
            (_, "type_qualifier") if text(part, bytes) == "const" => {}
            _ => return None,
        }
    }
    let mut words = text(ty, bytes).split_ascii_whitespace().peekable();
    let sign = words.next_if(|w| matches!(*w, "signed" | "unsigned"));
    let long = words.next_if_eq(&"long").is_some();
    if long {
        words.next_if_eq(&"long");
    }
    let int = words.next_if_eq(&"int").is_some();
    if words.next().is_some() || !(int || long || sign.is_some()) {
        return None;
    }
    Some(if sign == Some("unsigned") {
        (false, 65_535)
    } else {
        (true, 32_767)
    })
}

pub(super) fn signature(
    function: Node<'_>,
    bytes: &[u8],
    summary: &FuncSummary,
    imports: &Imports<'_>,
) -> Option<Bounds> {
    if function.kind() != "function_definition" || function.has_error() {
        return None;
    }
    // C++ bindings admit named namespace functions too. With only built-in
    // integer arguments there is no argument-dependent lookup.
    let unique = match summary.lang.as_str() {
        "cpp" => CppBindings::get(imports, function, bytes).unique(function, bytes),
        "c" if function.parent()?.kind() == "translation_unit" => {
            CBindings::get(imports, function, bytes).unique(function, bytes)
        }
        _ => false,
    };
    unique.then_some(())?;
    domain(function, bytes)?;
    let decl = function.child_by_field_name("declarator")?;
    let id = decl.child_by_field_name("declarator")?;
    if decl.kind() != "function_declarator"
        || id.kind() != "identifier"
        || text(id, bytes) != summary.name
        || children(decl).count() != 2
    {
        return None;
    }
    let params = &summary.param_names;
    let mut domains = Vec::new();
    for (i, field) in children(decl.child_by_field_name("parameters")?).enumerate() {
        let param = params.get(i)?;
        if field.kind() != "parameter_declaration"
            || text(field.child_by_field_name("declarator")?, bytes) != param
            || params[..i].contains(param)
        {
            return None;
        }
        domains.push(domain(field, bytes)?);
    }
    (domains.len() == params.len()).then(|| Bounds::integers(domains))
}

impl<'a> Recurrence<'a> {
    // A C++17 if or switch initializer can introduce a binding or an effect
    // before evaluating the test. Accept only a single condition expression.
    pub(super) fn condition<'t>(&self, node: Node<'t>) -> Option<Node<'t>> {
        if self.lang == "cpp" && node.kind() == "condition_clause" {
            body::one(node)
        } else {
            Some(node)
        }
    }

    pub(super) fn c_locals(&self, stmt: Node<'_>, locals: &mut Vec<&'a str>) -> Option<()> {
        domain(stmt, self.bytes)?;
        for init in stmt.children_by_field_name("declarator", &mut stmt.walk()) {
            locals.push(self.local(
                init.child_by_field_name("declarator")?,
                init.child_by_field_name("value")?,
                locals,
            )?);
        }
        Some(())
    }

    // Adjacent case labels may share one base return. Never treat a label
    // that falls through into recursive work as a stopping point.
    pub(super) fn c_switch(&mut self, stmt: Node<'_>, last: bool, depth: usize) -> Option<()> {
        let index = self.parameter(self.condition(stmt.child_by_field_name("condition")?)?)?;
        let mut fallthrough = false;
        let mut arms = children(stmt.child_by_field_name("body")?).peekable();
        while let Some(arm) = arms.next() {
            if arm.kind() != "case_statement" {
                return None;
            }
            let mut parts = children(arm);
            let Some(value) = arm.child_by_field_name("value") else {
                if !last || fallthrough || arms.peek().is_some() || depth + 1 >= MAX_DEPTH {
                    return None;
                }
                return self.check_statements(parts, depth + 1);
            };
            self.bounds.point(index, self.number(value)?)?;
            parts.next()?;
            let Some(result) = parts.next() else {
                fallthrough = true;
                continue;
            };
            if result.kind() != "return_statement" || parts.next().is_some() {
                return None;
            }
            self.base(result, true)?;
            fallthrough = false;
        }
        (!last && !fallthrough).then_some(())
    }
}
