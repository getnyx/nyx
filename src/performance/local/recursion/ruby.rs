//! Ruby arithmetic is dispatched on the receiver. Require an Integer
//! check on every input before treating subtraction as a fixed step.
use super::*;
use body::one;

pub(super) fn guard(stmt: Node<'_>) -> Option<(Node<'_>, Node<'_>, bool)> {
    let action = match stmt.kind() {
        "if_modifier" | "unless_modifier" => stmt.child_by_field_name("body")?,
        "if" | "unless" if stmt.child_by_field_name("alternative").is_none() => {
            one(stmt.child_by_field_name("consequence")?)?
        }
        _ => return None,
    };
    Some((
        stmt.child_by_field_name("condition")?,
        action,
        matches!(stmt.kind(), "if" | "if_modifier"),
    ))
}

fn integer_checks(
    test: Node<'_>,
    bytes: &[u8],
    params: &[String],
    bindings: &RubyBindings,
    checked: &mut [bool],
    depth: usize,
) -> Option<()> {
    if depth >= MAX_DEPTH {
        return None;
    }
    let (receiver, ty) = if let Some((left, op, right)) = operands(test) {
        match text(op, bytes) {
            "&&" => {
                integer_checks(left, bytes, params, bindings, checked, depth + 1)?;
                return integer_checks(right, bytes, params, bindings, checked, depth + 1);
            }
            "===" => (right, left),
            _ => return None,
        }
    } else {
        let predicate = call(test, bytes)?;
        if test.child_by_field_name("operator")?.kind() != "."
            || test.child_by_field_name("block").is_some()
            || !matches!(predicate.leaf, "is_a?" | "kind_of?" | "instance_of?")
            || !bindings.builtin(predicate.leaf)
        {
            return None;
        }
        (predicate.receiver?, one(predicate.args)?)
    };
    if receiver.kind() != "identifier"
        || !matches!(ty.kind(), "constant" | "scope_resolution")
        || !matches!(text(ty, bytes), "Integer" | "::Integer")
    {
        return None;
    }
    let index = params.iter().position(|p| p == text(receiver, bytes))?;
    (!std::mem::replace(&mut checked[index], true)).then_some(())
}

fn type_exit(
    action: Node<'_>,
    bytes: &[u8],
    params: &[String],
    bindings: &RubyBindings,
) -> Option<()> {
    if action.kind() == "return" {
        if children(action).next().is_none() {
            return Some(());
        }
        let value = one(one(action)?)?;
        return (matches!(value.kind(), "nil" | "false" | "integer")
            || (value.kind() == "identifier" && params.iter().any(|p| p == text(value, bytes))))
        .then_some(());
    }
    let raise = call(action, bytes)?;
    let error = one(raise.args)?;
    (raise.leaf == "raise"
        && raise.receiver.is_none()
        && action.child_by_field_name("block").is_none()
        && bindings.builtin("raise")
        && error.kind() == "constant"
        && matches!(text(error, bytes), "ArgumentError" | "TypeError")
        && bindings.builtin(text(error, bytes)))
    .then_some(())
}

/// Return the first byte of the computation after the type checks. Calls
/// in the checked prefix (including raise) are not recursive branches.
pub(super) fn signature(
    function: Node<'_>,
    bytes: &[u8],
    name: &str,
    params: &[String],
    bindings: &RubyBindings,
) -> Option<usize> {
    let body = function.child_by_field_name("body")?;
    let target = function.child_by_field_name("name")?;
    if function.has_error()
        || body.kind() != "body_statement"
        || target.kind() != "identifier"
        || text(target, bytes) != name
        || !bindings.unique(function, bytes)
        || !bindings.builtin("Integer")
    {
        return None;
    }
    let mut fields = children(function.child_by_field_name("parameters")?);
    for (i, param) in params.iter().enumerate() {
        let field = fields.next()?;
        if field.kind() != "identifier"
            || text(field, bytes) != param
            || params[..i].contains(param)
        {
            return None;
        }
    }
    if fields.next().is_some() {
        return None;
    }
    let mut checked = [false; MAX_PARAMS];
    let mut items = children(body);
    while checked[..params.len()].contains(&false) {
        let (mut test, action, stop) = guard(items.next()?)?;
        if stop {
            if test.kind() != "unary" || test.child_by_field_name("operator")?.kind() != "!" {
                return None;
            }
            test = test.child_by_field_name("operand")?;
        }
        type_exit(action, bytes, params, bindings)?;
        integer_checks(test, bytes, params, bindings, &mut checked, 0)?;
    }
    Some(items.next()?.start_byte())
}

impl Recurrence<'_> {
    pub(super) fn ruby_case(&mut self, node: Node<'_>, depth: usize) -> Option<()> {
        let value = node.child_by_field_name("value")?;
        let index = self.parameter(value)?;
        let mut arms = children(node).filter(|&n| n != value).peekable();
        while let Some(arm) = arms.next() {
            match arm.kind() {
                "when" => {
                    self.base(arm.child_by_field_name("body")?, false)?;
                    for pattern in arm.children_by_field_name("pattern", &mut arm.walk()) {
                        self.bounds.point(index, self.number(one(pattern)?)?)?;
                    }
                }
                "else" if arms.peek().is_none() => return self.check_body(arm, depth + 1),
                _ => return None,
            }
        }
        None
    }
}
