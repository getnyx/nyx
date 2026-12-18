//! An automatic input stream owns its file until close or scope exit.
use super::*;

fn read_mode(n: Node<'_>, bytes: &[u8]) -> bool {
    matches!(
        text(n, bytes),
        "std::ios::in" | "std::ios::binary" | "std::ios_base::in" | "std::ios_base::binary"
    )
}

fn path(list: Node<'_>, b: &Bindings<'_>) -> Option<Input> {
    let mut values = children(list);
    let mut key = values.next()?;
    if let Some(mode) = values.next() {
        if values.next().is_some() {
            return None;
        }
        let mode = peel(mode);
        if !read_mode(mode, b.bytes)
            && !(mode.kind() == "binary_expression"
                && has(mode, "|")
                && read_mode(peel(mode.child_by_field_name("left")?), b.bytes)
                && read_mode(peel(mode.child_by_field_name("right")?), b.bytes))
        {
            return None;
        }
    }
    // The grammar parses f(path) as a function declarator. The single
    // unqualified name must actually resolve to a visible string value.
    if list.kind() == "parameter_list" {
        key = only(key)?;
        if key.kind() != "type_identifier" {
            return None;
        }
    }
    let (shape, key) = input(key, b)?;
    matches!(shape, Shape::String | Shape::CharPtr).then_some(key)
}

fn method<'a, 't>(stmt: Node<'t>, stream: Node<'_>, b: &Bindings<'a>) -> Option<Call<'a, 't>> {
    let site = call(expression(stmt)?, b.bytes)?;
    (has(site.function, ".") && same(site.receiver?, stream, b)).then_some(site)
}

fn read(stmt: Node<'_>, stream: Node<'_>, b: &Bindings<'_>) -> Option<()> {
    let stmt = if stmt.kind() == "if_statement" {
        let test = stmt.child_by_field_name("condition")?;
        if stmt.child_by_field_name("alternative").is_some() || !same(peel(only(test)?), stream, b)
        {
            return None;
        }
        let body = statements(stmt.child_by_field_name("consequence")?)?;
        let [single] = body.as_slice() else {
            return None;
        };
        *single
    } else {
        stmt
    };
    let site = method(stmt, stream, b)?;
    (matches!(site.leaf, "get" | "peek") && children(site.args).next().is_none()).then_some(())
}

impl<'t> Sequence<'t> {
    pub(super) fn file(&self, node: Node<'t>, b: &Bindings<'_>) -> Option<Input> {
        let ([], [decl, rest @ ..], []) = (&self.before[..], &self.body[..], &self.after[..])
        else {
            return None;
        };
        let ty = decl.child_by_field_name("type")?;
        let d = decl.child_by_field_name("declarator")?;
        if !b.names.header("<fstream>")
            || decl.kind() != "declaration"
            || text(ty, b.bytes) != "std::ifstream"
            || !children(*decl).all(|n| n == ty || n == d)
        {
            return None;
        }
        let (stream, list, mut rest) = match d.kind() {
            "init_declarator" | "function_declarator" if *decl == node => {
                let list = d
                    .child_by_field_name("value")
                    .or_else(|| d.child_by_field_name("parameters"))?;
                if !matches!(
                    list.kind(),
                    "argument_list" | "initializer_list" | "parameter_list"
                ) || children(d).count() != 2
                {
                    return None;
                }
                (d.child_by_field_name("declarator")?, list, rest)
            }
            "identifier" => {
                let (open, tail) = rest.split_first()?;
                let site = method(*open, d, b)?;
                if expression(*open)? != node || site.leaf != "open" {
                    return None;
                }
                (d, site.args, tail)
            }
            _ => return None,
        };
        if stream.kind() != "identifier" {
            return None;
        }
        b.declared(stream)?;
        if let Some((last, head)) = rest.split_last()
            && let Some(close) = method(*last, stream, b)
            && close.leaf == "close"
            && children(close.args).next().is_none()
        {
            rest = head;
        }
        match rest {
            [] => {}
            [one] => read(*one, stream, b)?,
            _ => return None,
        }
        path(list, b)
    }
}
