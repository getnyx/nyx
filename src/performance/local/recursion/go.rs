//! Only direct calls to a package function with built-in integral inputs.
use super::*;
use body::one;

fn domain(ty: &str) -> Option<(bool, u32)> {
    Some(match ty {
        "int8" => (true, 127),
        "byte" | "uint8" => (false, 255),
        "int" | "int16" | "int32" | "int64" | "rune" => (true, u32::MAX),
        "uint" | "uint16" | "uint32" | "uint64" | "uintptr" => (false, u32::MAX),
        _ => return None,
    })
}

pub(super) fn signature(
    function: Node<'_>,
    bytes: &[u8],
    name: &str,
    params: &[String],
    bindings: &GoBindings,
) -> Option<Bounds> {
    if function.kind() != "function_declaration"
        || function.parent()?.kind() != "source_file"
        || function.has_error()
        || function.child_by_field_name("type_parameters").is_some()
        || text(function.child_by_field_name("name")?, bytes) != name
        || matches!(name, "_" | "init")
    {
        return None;
    }
    let integer = |ty: Node<'_>| {
        let name = text(ty, bytes);
        bindings.unbound(ty, name).then_some(())?;
        domain(name)
    };
    let result = function.child_by_field_name("result")?;
    if result.kind() == "parameter_list" {
        let output = one(result)?;
        if output.kind() != "parameter_declaration"
            || output
                .children_by_field_name("name", &mut output.walk())
                .count()
                > 1
        {
            return None;
        }
        integer(output.child_by_field_name("type")?)?;
    } else {
        integer(result)?;
    }
    let mut domains = Vec::new();
    for group in children(function.child_by_field_name("parameters")?) {
        if group.kind() != "parameter_declaration" || group.child_by_field_name("name").is_none() {
            return None;
        }
        let limit = integer(group.child_by_field_name("type")?)?;
        for field in group.children_by_field_name("name", &mut group.walk()) {
            let i = domains.len();
            let param = params.get(i)?;
            if text(field, bytes) != param || param == "_" || params[..i].contains(param) {
                return None;
            }
            domains.push(limit);
        }
    }
    (domains.len() == params.len()).then(|| Bounds::integers(domains))
}

impl<'a> Recurrence<'a> {
    pub(super) fn go_locals(&self, stmt: Node<'_>, locals: &mut Vec<&'a str>) -> Option<()> {
        let (names, values) = if stmt.kind() == "short_var_declaration" {
            (
                stmt.child_by_field_name("left")?,
                stmt.child_by_field_name("right")?,
            )
        } else {
            let spec = one(stmt)?;
            if spec.kind() != "var_spec" {
                return None;
            }
            if let Some(ty) = spec.child_by_field_name("type") {
                domain(self.text(ty))?;
            }
            (spec, spec.child_by_field_name("value")?)
        };
        // In a parallel declaration every initializer sees the old scope.
        let before = locals.len();
        let mut values = children(values);
        for lhs in children(names).take_while(|n| n.kind() == "identifier") {
            let name = self.local(lhs, values.next()?, &locals[..before])?;
            if name == "_" || locals.len() >= MAX_BRANCHES || locals[before..].contains(&name) {
                return None;
            }
            locals.push(name);
        }
        (locals.len() > before && values.next().is_none()).then_some(())
    }

    // A switch may dispatch on a parameter or list boolean guards. Only
    // default (or the statements after a switch) may contain recursion.
    pub(super) fn go_switch(&mut self, stmt: Node<'_>, last: bool, depth: usize) -> Option<()> {
        if stmt.child_by_field_name("initializer").is_some() {
            return None;
        }
        let subject = stmt.child_by_field_name("value");
        let index = match subject {
            Some(value) => Some(self.parameter(value)?),
            None => None,
        };
        let mut default = None;
        for arm in children(stmt).filter(|&n| Some(n) != subject) {
            match arm.kind() {
                "expression_case" => {
                    let body = children(arm)
                        .last()
                        .filter(|n| n.kind() == "statement_list")?;
                    self.base(body, true)?;
                    for test in children(arm.child_by_field_name("value")?) {
                        if let Some(i) = index {
                            self.bounds.point(i, self.number(test)?)?;
                        } else {
                            self.boundary(test, true, 0)?;
                        }
                    }
                }
                "default_case" if last && default.is_none() => default = Some(one(arm)?),
                _ => return None,
            }
        }
        if last {
            self.check_body(default?, depth + 1)?;
        }
        Some(())
    }
}
