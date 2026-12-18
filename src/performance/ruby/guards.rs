use super::*;

pub(super) fn branch(n: Node<'_>) -> bool {
    matches!(
        n.kind(),
        "if" | "unless" | "if_modifier" | "unless_modifier" | "elsif" | "conditional"
    )
}

pub(super) fn yes(n: Node<'_>) -> Option<Node<'_>> {
    n.child_by_field_name("consequence")
        .or_else(|| n.child_by_field_name("body"))
}

// The branch body, or the remainder of this same statement list after
// a negative type guard, is the entire lifetime of the type proof.
pub(super) fn array_region<'t>(n: Node<'t>, b: &Bindings<'_>) -> Option<(Node<'t>, usize, usize)> {
    if !branch(n) || !b.names.builtin("Array") {
        return None;
    }
    let condition = n.child_by_field_name("condition")?;
    let variable = if condition.kind() == "binary"
        && has(condition, "===")
        && matches!(
            text(condition.child_by_field_name("left")?, b.bytes),
            "Array" | "::Array"
        ) {
        condition.child_by_field_name("right")?
    } else {
        let name = method(condition, b.bytes)?;
        if !matches!(name, "is_a?" | "kind_of?" | "instance_of?")
            || !b.names.builtin(name)
            || condition.child_by_field_name("block").is_some()
        {
            return None;
        }
        let [arg] = args(condition.child_by_field_name("arguments")?)?[..] else {
            return None;
        };
        if !matches!(text(arg, b.bytes), "Array" | "::Array") {
            return None;
        }
        condition.child_by_field_name("receiver")?
    };
    let body = yes(n)?;
    if !matches!(n.kind(), "unless" | "unless_modifier") {
        return Some((variable, body.start_byte(), body.end_byte()));
    }
    let scope = n.parent()?;
    if !matches!(
        scope.kind(),
        "body_statement" | "block_body" | "then" | "else" | "do"
    ) {
        return None;
    }
    let exit = if body.kind() == "then" {
        only(body)?
    } else {
        body
    };
    if exit.kind() != "return"
        && !(method(exit, b.bytes) == Some("raise")
            && b.names.builtin("raise")
            && exit.child_by_field_name("receiver").is_none())
    {
        return None;
    }
    Some((variable, n.end_byte(), scope.end_byte()))
}

pub(super) fn truth(mut n: Node<'_>, b: &Bindings<'_>) -> Option<bool> {
    let mut flip = false;
    for _ in 0..12 {
        match n.kind() {
            "false" | "nil" => return Some(flip),
            "true" | "integer" | "float" | "string" | "simple_symbol" | "array" | "hash" => {
                return Some(!flip);
            }
            "parenthesized_statements" => n = only(n)?,
            "identifier" => {
                n = b.initializer(n)?;
                if !matches!(
                    n.kind(),
                    "false"
                        | "nil"
                        | "true"
                        | "integer"
                        | "string"
                        | "float"
                        | "simple_symbol"
                        | "array"
                        | "hash"
                ) {
                    return None;
                }
            }
            "unary" if has(n, "!") || has(n, "not") => {
                flip = !flip;
                n = only(n)?;
            }
            "binary" if has(n, "&&") || has(n, "and") || has(n, "||") || has(n, "or") => {
                let or = has(n, "||") || has(n, "or");
                // A constant on either side can determine the outcome
                // without making any assumptions about a Ruby object.
                let a = truth(n.child_by_field_name("left")?, b);
                let c = truth(n.child_by_field_name("right")?, b);
                return if a == Some(or) || c == Some(or) {
                    Some(or != flip)
                } else if a.is_some() && c.is_some() {
                    Some(or == flip)
                } else {
                    None
                };
            }
            "binary"
                if has(n, "==")
                    || has(n, "!=")
                    || has(n, "<")
                    || has(n, ">")
                    || has(n, "<=")
                    || has(n, ">=") =>
            {
                let num = |v: Node<'_>| {
                    (v.kind() == "integer")
                        .then(|| text(v, b.bytes).parse::<i64>().ok())
                        .flatten()
                };
                let a = num(n.child_by_field_name("left")?)?;
                let c = num(n.child_by_field_name("right")?)?;
                let result = if has(n, "==") {
                    a == c
                } else if has(n, "!=") {
                    a != c
                } else if has(n, "<") {
                    a < c
                } else if has(n, ">") {
                    a > c
                } else if has(n, "<=") {
                    a <= c
                } else {
                    a >= c
                };
                return Some(result != flip);
            }
            _ => break,
        }
    }
    None
}

pub(super) fn taken(n: Node<'_>, b: &Bindings<'_>) -> Option<bool> {
    truth(n.child_by_field_name("condition")?, b)
        .map(|v| v != matches!(n.kind(), "unless" | "unless_modifier"))
}

pub(super) fn exits(n: Node<'_>, b: &Bindings<'_>) -> bool {
    match n.kind() {
        "break" | "return" => true,
        "identifier" => b.bare_exit(n),
        "call" => {
            matches!(
                method(n, b.bytes),
                Some("raise" | "throw" | "exit" | "fail" | "abort")
            ) && n.child_by_field_name("receiver").is_none()
        }
        "body_statement" | "do" | "then" | "else" | "block_body" | "parenthesized_statements" => {
            children(n).any(|stmt| exits(stmt, b))
        }
        _ if branch(n) => {
            let taken = taken(n, b);
            (taken == Some(false) || yes(n).is_some_and(|a| exits(a, b)))
                && (taken == Some(true)
                    || n.child_by_field_name("alternative")
                        .is_some_and(|a| exits(a, b)))
        }
        _ => false,
    }
}

// next exits this iteration but permits the preceding work to repeat.
pub(super) fn skips_rest(n: Node<'_>, b: &Bindings<'_>) -> bool {
    match n.kind() {
        "next" => true,
        "then" | "do" | "else" | "block_body" | "body_statement" | "parenthesized_statements" => {
            children(n).any(|s| skips_rest(s, b))
        }
        _ => exits(n, b),
    }
}

pub(super) fn cached(test: Node<'_>, b: &Bindings<'_>) -> bool {
    let raw = text(test, b.bytes);
    if raw.len() > 4096 {
        return true;
    }
    let mut stack = vec![test];
    while let Some(n) = stack.pop() {
        if matches!(method(n, b.bytes), Some("size" | "length" | "empty?"))
            || matches!(
                n.kind(),
                "instance_variable" | "class_variable" | "global_variable"
            )
            || (n.kind() == "identifier" && b.guarded_variable(n))
        {
            return true;
        }
        stack.extend(children(n));
    }
    raw.contains('[')
        || raw.split(|c: char| !c.is_alphanumeric()).any(|word| {
            matches!(
                word,
                "cache"
                    | "cached"
                    | "memo"
                    | "key"
                    | "seen"
                    | "initialized"
                    | "found"
                    | "defined"
                    | "nil"
            )
        })
}
