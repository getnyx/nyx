//! A moved String can reuse its allocation in `s + part`. Require a fresh
//! copy of the whole prefix and a suffix that can actually add bytes.
use super::*;

pub(super) fn classify<'a>(c: &Candidate<'a, '_>) -> Option<&'a str> {
    let lhs = c.node.child_by_field_name("left")?;
    let rhs = peel(c.node.child_by_field_name("right")?);
    let name = c.text(lhs);
    if lhs.kind() != "identifier" || c.function.has_error() {
        return None;
    }
    let chunk = match rhs.kind() {
        "macro_invocation" => formatted(c, rhs, name)?,
        "binary_expression" => cloned(c, rhs, name)?,
        _ => return None,
    };
    if let Some(suffix) = chunk.name()
        && (suffix.trim_start_matches("r#") == name.trim_start_matches("r#")
            || !plain_suffix(c, suffix, chunk, rhs.kind() == "macro_invocation"))
    {
        return None;
    }
    local_accumulator(c, name, chunk)?;
    Some(name)
}

#[derive(Clone, Copy)]
enum Chunk<'a> {
    Literal,
    Variable(&'a str),
    Padded(&'a str),
    Indexed(&'a str, Option<&'a str>),
}

impl<'a> Chunk<'a> {
    fn name(self) -> Option<&'a str> {
        match self {
            Self::Literal => None,
            Self::Variable(v) | Self::Padded(v) | Self::Indexed(v, _) => Some(v),
        }
    }
}

// Accept simple separators, including newlines. A continuation can produce
// no bytes and a numeric escape can introduce a format placeholder.
fn simple_escapes(s: &str) -> bool {
    s.split('\\')
        .skip(1)
        .all(|part| part.starts_with(['r', 'n', 't']))
}

fn chunk<'a>(c: &Candidate<'a, '_>, node: Node<'_>) -> Option<Chunk<'a>> {
    let value = c.text(node);
    match node.kind() {
        "identifier" => Some(Chunk::Variable(value)),
        "index_expression" => {
            let mut items = children(node);
            indexed(c, items.next()?, items.next()?)
        }
        "string_literal" if value.starts_with('"') && value.len() > 2 && simple_escapes(value) => {
            Some(Chunk::Literal)
        }
        _ => None,
    }
}

fn indexed<'a>(c: &Candidate<'a, '_>, source: Node<'_>, index: Node<'_>) -> Option<Chunk<'a>> {
    let key = match index.kind() {
        "identifier" => Some(c.text(index).trim_start_matches("r#")),
        "integer_literal" => None,
        _ => return None,
    };
    (source.kind() == "identifier").then(|| Chunk::Indexed(c.text(source), key))
}

fn cloned<'a>(c: &Candidate<'a, '_>, mut rhs: Node<'_>, name: &str) -> Option<Chunk<'a>> {
    // Follow the left spine through separators. Keep at most one variable
    // operand, so every + in the chain has an independently known type.
    let mut suffix = Chunk::Literal;
    for _ in 0..8 {
        if rhs.child_by_field_name("operator")?.kind() != "+" {
            return None;
        }
        let term = chunk(c, peel(rhs.child_by_field_name("right")?))?;
        if term.name().is_some() {
            if suffix.name().is_some() {
                return None;
            }
            suffix = term;
        }
        rhs = peel(rhs.child_by_field_name("left")?);
        if rhs.kind() != "binary_expression" {
            let copy = call(rhs, c.bytes)?;
            return (copy.leaf == "clone"
                && c.text(copy.receiver?) == name
                && children(copy.args).next().is_none()
                && c.rust_std("clone"))
            .then_some(suffix);
        }
    }
    None
}

/// Macro arguments are a flat token tree. Consume commas and identifiers
/// explicitly so a named argument cannot override a captured prefix, and
/// expressions such as `s.clear()` cannot hide inside an argument.
fn formatted<'a>(c: &Candidate<'a, '_>, rhs: Node<'_>, name: &str) -> Option<Chunk<'a>> {
    let path = c.text(rhs.child_by_field_name("macro")?);
    if !matches!(path, "format" | "std::format" | "alloc::format")
        || !c.rust_std(path.split("::").next()?)
    {
        return None;
    }
    let tree = children(rhs).find(|n| n.kind() == "token_tree")?;
    let mut cursor = tree.walk();
    let mut tokens = tree
        .children(&mut cursor)
        .filter(|n| !n.is_extra())
        .peekable();
    if tokens.next()?.kind() != "(" {
        return None;
    }
    let template = c
        .text(tokens.next()?)
        .strip_prefix('"')?
        .strip_suffix('"')?;
    let (first, rest) = template.strip_prefix('{')?.split_once('}')?;
    // A sole named argument may bind the first placeholder to the prefix.
    // Consume the full binding and reject attempts to redirect the prefix
    // or smuggle an expression into the format invocation.
    let named = !first.is_empty() && first != name;
    if named {
        if tokens.next()?.kind() != ","
            || c.text(tokens.next()?) != first
            || tokens.next()?.kind() != "="
        {
            return None;
        }
        if tokens.peek()?.kind() == "&" {
            tokens.next()?;
        }
        let value = tokens.next()?;
        if value.kind() != "identifier"
            || c.text(value) != name
            || !matches!(tokens.peek()?.kind(), "," | ")")
        {
            return None;
        }
    }
    let mut argument = |field: &'a str| {
        if field.is_empty() {
            if tokens.next()?.kind() != "," {
                return None;
            }
            let mut arg = tokens.next()?;
            if arg.kind() == "&" {
                arg = tokens.next()?;
            }
            if tokens.peek()?.kind() == "token_tree" {
                let subscript = tokens.next()?;
                if subscript.child_count() != 3 || subscript.child(0)?.kind() != "[" {
                    return None;
                }
                return indexed(c, arg, subscript.child(1)?);
            }
            chunk(c, arg)
        } else {
            Some(Chunk::Variable(field))
        }
    };
    if !named && !matches!(argument(first)?, Chunk::Variable(v) if v == name)
        || rest.is_empty()
        || !simple_escapes(rest)
    {
        return None;
    }
    let result = if let Some((before, field)) = rest.split_once('{') {
        let (field, after) = field.split_once('}')?;
        if before.contains('}') || after.contains(['{', '}']) {
            return None;
        }
        if let Some((field, width)) = field.split_once(':') {
            let digits = width.strip_prefix(['<', '>', '^']).unwrap_or(width);
            if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            let Chunk::Variable(v) = argument(field)? else {
                return None;
            };
            Chunk::Padded(v)
        } else {
            argument(field)?
        }
    } else if !rest.contains('}') {
        Chunk::Literal
    } else {
        return None;
    };
    if named && result.name() == Some(first) {
        return None;
    }
    let mut end = tokens.next()?;
    if end.kind() == "," {
        end = tokens.next()?;
    }
    (end.kind() == ")").then_some(result)
}

/// A custom Add<T> for String can discard the prefix. Only accept standard
/// string operands, or ordinary scalar values formatted by Display.
fn plain_suffix(c: &Candidate<'_, '_>, name: &str, chunk: Chunk<'_>, display: bool) -> bool {
    let ty = if c
        .enclosing
        .child_by_field_name("pattern")
        .is_some_and(|p| c.text(peel(p)) == name)
    {
        if matches!(chunk, Chunk::Indexed(..)) {
            return false;
        }
        let Some(source) = c.enclosing.child_by_field_name("value") else {
            return false;
        };
        if source.kind() == "range_expression" {
            return display
                && children(source)
                    .next()
                    .is_some_and(|n| n.kind() == "integer_literal");
        }
        let Some(region) = c.op.repeated_by.and_then(|i| c.facts.loops.get(i as usize)) else {
            return false;
        };
        let source = peel(source);
        let input = match call(source, c.bytes) {
            Some(f)
                if matches!(f.leaf, "iter" | "into_iter") && children(f.args).next().is_none() =>
            {
                f.receiver
            }
            _ => Some(source),
        };
        if !input.is_some_and(|n| c.direct_parameter(region.input, c.text(peel(n)))) {
            return false;
        }
        element_type(c, region.input)
    } else {
        let Some(i) = c.summary.param_names.iter().position(|v| v == name) else {
            return false;
        };
        let id = Value::Param(i as u32);
        if !c.direct_parameter(id, name) {
            return false;
        }
        if matches!(chunk, Chunk::Indexed(..)) {
            element_type(c, id)
        } else {
            c.param_type(id)
        }
    };
    ty.is_some_and(|ty| {
        let ty = ty.trim_start_matches('&').trim();
        match chunk {
            Chunk::Padded(_) => primitive(c, ty) && ty.starts_with(['i', 'u']),
            Chunk::Indexed(..) => matches!(ty, "str" | "String") && c.rust_std(ty),
            _ => matches!(ty, "str" | "String") && c.rust_std(ty) || display && primitive(c, ty),
        }
    })
}

fn local_accumulator(c: &Candidate<'_, '_>, name: &str, chunk: Chunk<'_>) -> Option<()> {
    let body = c.enclosing.child_by_field_name("body")?;
    // Restrict the update to a statement or tail expression, optionally
    // guarded by an if. An assignment embedded in an argument, initializer
    // or deferred body has no such execution guarantee.
    let mut stmt = c.node;
    while stmt != body {
        let parent = stmt.parent()?;
        match parent.kind() {
            "block" | "expression_statement" | "else_clause" => {}
            "if_expression" if parent.child_by_field_name("condition") != Some(stmt) => {}
            _ => return None,
        }
        stmt = parent;
    }
    let scope =
        std::iter::successors(c.enclosing.parent(), Node::parent).find(|n| n.kind() == "block")?;
    let decl = children(scope)
        .take_while(|n| n.end_byte() <= c.enclosing.start_byte())
        .find(|n| {
            n.kind() == "let_declaration"
                && n.child_by_field_name("pattern")
                    .is_some_and(|p| c.text(p) == name)
        })?;
    let constructor = call(decl.child_by_field_name("value")?, c.bytes)?;
    let (ty, method) = c.text(constructor.function).rsplit_once("::")?;
    if !matches!(
        ty,
        "String" | "std::string::String" | "alloc::string::String"
    ) || !matches!(method, "new" | "with_capacity" | "from" | "default")
        || !(c.unshadowed)(decl, ty.split("::").next()?)
        || !children(decl).any(|n| n.kind() == "mutable_specifier")
    {
        return None;
    }

    private(c, name, decl, chunk)
}

/// Check the accumulator through the loop back edge, allowing the result to
/// escape afterward. Inspect patterns separately from reads of the suffix so
/// a guard can inspect a chunk, but a destructuring let cannot replace it.
fn private(c: &Candidate<'_, '_>, name: &str, decl: Node<'_>, chunk: Chunk<'_>) -> Option<()> {
    let suffix = chunk.name().map(|v| v.trim_start_matches("r#"));
    let item = c
        .enclosing
        .child_by_field_name("pattern")
        .map(peel)
        .filter(|n| Some(c.text(*n).trim_start_matches("r#")) == suffix);
    let input = item
        .and_then(|_| c.param_name(c.facts.loops.get(c.op.repeated_by? as usize)?.input))
        .map(|v| v.trim_start_matches("r#"));
    let index = match chunk {
        Chunk::Indexed(_, key) => key,
        _ => None,
    };
    let mut integer_index = index.is_none();
    let mut pending = vec![(c.function.child_by_field_name("body")?, false)];
    let mut remaining = 16_384usize;
    while let Some((node, binding)) = pending.pop() {
        remaining = remaining.checked_sub(1)?;
        if node == c.node || node.start_byte() >= c.enclosing.end_byte() {
            continue;
        }
        let target = match node.kind() {
            "macro_invocation" => return None,
            "identifier" | "shorthand_field_identifier" => {
                let ident = c.text(node).trim_start_matches("r#");
                if node.start_byte() >= decl.end_byte() && ident == name.trim_start_matches("r#")
                    || (binding
                        && Some(node) != item
                        && node.start_byte() < c.node.start_byte()
                        && (Some(ident) == suffix || Some(ident) == input))
                {
                    return None;
                }
                // A user-defined index can select a different Index impl.
                // Require a single integer counter or integer range binding.
                if binding && Some(ident) == index && node.start_byte() < c.node.start_byte() {
                    let parent = node.parent()?;
                    if parent.kind() == "compound_assignment_expr"
                        && parent
                            .child_by_field_name("operator")
                            .is_some_and(|op| matches!(op.kind(), "+=" | "-="))
                        && parent
                            .child_by_field_name("right")
                            .is_some_and(|n| n.kind() == "integer_literal")
                    {
                        // A step cannot change the counter's type. Its
                        // declaration still needs to establish that type.
                        continue;
                    }
                    let value = parent.child_by_field_name("value")?;
                    if integer_index
                        || !match parent.kind() {
                            "let_declaration" => {
                                parent.parent() == decl.parent()
                                    && (value.kind() == "integer_literal"
                                        || call(value, c.bytes).is_some_and(|f| {
                                            f.leaf == "len"
                                                && children(f.args).next().is_none()
                                                && f.receiver.is_some_and(|source| {
                                                    Some(c.text(source)) == suffix
                                                })
                                        }))
                            }
                            "for_expression" => {
                                parent == c.enclosing
                                    && value.kind() == "range_expression"
                                    && children(value).next()?.kind() == "integer_literal"
                            }
                            _ => false,
                        }
                    {
                        return None;
                    }
                    integer_index = true;
                }
                continue;
            }
            "function_item" => continue,
            "let_declaration" | "let_condition" | "for_expression" | "match_arm" => {
                node.child_by_field_name("pattern")
            }
            "assignment_expression" | "compound_assignment_expr" => {
                node.child_by_field_name("left")
            }
            _ => None,
        };
        if node.named_child_count().saturating_add(pending.len()) > remaining {
            return None;
        }
        pending.extend(children(node).map(|n| (n, binding || Some(n) == target)));
    }
    integer_index.then_some(())
}
