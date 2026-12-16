//! Model the path, URL or bound value consumed at execution. A changing
//! handle, connection or unrelated helper argument does not drive a read.
mod library;
mod stream;

use super::*;
use io::{Arguments, Input, Kind, Proofs, Source};

fn batched(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    ["batch", "bulk", "chunk", "partition"]
        .iter()
        .any(|word| name.contains(word))
}

// A direct string accessor preserves its receiver's identity. Keep its
// resulting type distinct for variadic curl options.
fn input(n: Node<'_>, b: &Bindings<'_>) -> Option<(Shape, Input)> {
    let mut n = peel(n);
    let accessor = n.kind() == "call_expression";
    if accessor {
        let site = call(n, b.bytes)?;
        if !matches!(site.leaf, "c_str" | "data")
            || !has(site.function, ".")
            || children(site.args).next().is_some()
        {
            return None;
        }
        n = peel(site.receiver?);
    }
    let mut result = Input::default();
    let shape = match n.kind() {
        "identifier" | "type_identifier" if !batched(text(n, b.bytes)) => {
            let value = b.value(n);
            match value {
                Value::Param(i) => result.params = 1u32.checked_shl(i)?,
                Value::Item(i) => result.items = 1u64.checked_shl(i.into())?,
                _ => return None,
            }
            b.shape(value)
        }
        "string_literal" => Shape::CharPtr,
        "number_literal" => Shape::Int,
        _ => return None,
    };
    match (accessor, shape) {
        (true, Shape::String) => Some((Shape::CharPtr, result)),
        (false, Shape::String | Shape::Int | Shape::CharPtr | Shape::Database) => {
            Some((shape, result))
        }
        _ => None,
    }
}

fn statements(block: Node<'_>) -> Option<Vec<Node<'_>>> {
    if block.kind() != "compound_statement" {
        return Some(vec![block]);
    }
    (block.named_child_count() <= 16).then(|| children(block).collect())
}

fn expression(stmt: Node<'_>) -> Option<Node<'_>> {
    (stmt.kind() == "expression_statement").then_some(peel(only(stmt)?))
}

fn same(n: Node<'_>, handle: Node<'_>, b: &Bindings<'_>) -> bool {
    n.kind() == "identifier" && text(n, b.bytes) == text(handle, b.bytes)
}

// Closed sequences also exclude intervening writes, rate limits, cache
// checks and work deferred into a callback. A helper has no outer loop.
struct Sequence<'t> {
    before: Vec<Node<'t>>,
    body: Vec<Node<'t>>,
    after: Vec<Node<'t>>,
}

impl<'t> Sequence<'t> {
    fn at(node: Node<'t>, b: &Bindings<'_>) -> Option<Self> {
        let mut range = None;
        let owner = std::iter::successors(node.parent(), Node::parent).find(|n| {
            if n.kind() == "for_range_loop" {
                range = Some(*n);
            }
            n.kind() == "function_definition"
        })?;
        let mut outer = statements(owner.child_by_field_name("body")?)?;
        let (before, body, after) = if let Some(range) = range {
            if batched(text(range.child_by_field_name("right")?, b.bytes)) {
                return None;
            }
            let i = outer.iter().position(|&n| n == range)?;
            let after = outer.split_off(i + 1);
            outer.pop();
            (
                outer,
                statements(range.child_by_field_name("body")?)?,
                after,
            )
        } else {
            (vec![], outer, vec![])
        };
        Some(Self {
            before,
            body,
            after,
        })
    }

    fn forwards(&self, node: Node<'_>) -> bool {
        self.before.is_empty()
            && self.after.is_empty()
            && matches!(&self.body[..], [stmt]
                if matches!(stmt.kind(), "return_statement" | "expression_statement")
                    && only(*stmt).map(peel) == Some(node))
    }
}

fn source(node: Node<'_>, b: &Bindings<'_>) -> Option<(Kind, Input)> {
    let kind = match node.kind() {
        "declaration" if text(node.child_by_field_name("type")?, b.bytes) == "std::ifstream" => {
            Kind::CppFile
        }
        "call_expression" => match call(node, b.bytes)?.leaf {
            "open" => Kind::CppFile,
            "curl_easy_perform" => Kind::CppHttp,
            "sqlite3_step" => Kind::CppQuery,
            _ => return None,
        },
        _ => return None,
    };
    let seq = Sequence::at(node, b)?;
    let input = match kind {
        Kind::CppFile => seq.file(node, b)?,
        Kind::CppHttp => seq.http(node, b)?,
        Kind::CppQuery => seq.query(node, b)?,
        _ => return None,
    };
    (input != Input::default()).then_some((kind, input))
}

pub(super) fn operation(node: Node<'_>, _bytes: &[u8], b: &Bindings<'_>) -> Option<OperationKind> {
    source(node, b).map(|_| OperationKind::Io)
}

pub(super) fn capture(
    function: Node<'_>,
    bytes: &[u8],
    b: &Bindings<'_>,
    facts: &FunctionFacts,
    full: bool,
    database: bool,
) -> Proofs {
    let mut proofs = Proofs {
        async_body: false,
        sources: vec![],
        blocks: vec![],
        arguments: vec![None; facts.operations.len()],
        synchronous: vec![None; facts.operations.len()],
    };
    for (index, op) in facts.operations.iter().enumerate() {
        if !matches!(op.kind, OperationKind::Io | OperationKind::Call)
            || op.conditional
            || op.enclosing_loop != op.repeated_by
        {
            continue;
        }
        if let Some(i) = op.repeated_by {
            let region = &facts.loops[usize::from(i)];
            if region.parent.is_some()
                || region.early_exit
                || region.conditional
                || !matches!(region.bound, Bound::Length(Value::Param(_)))
            {
                continue;
            }
        }
        let Some(node) = exact(function, op.span) else {
            continue;
        };
        if op.kind == OperationKind::Io {
            if let Some((kind, input)) = source(node, b)
                && (if kind == Kind::CppQuery {
                    database
                } else {
                    full
                })
            {
                proofs.sources.push(Source {
                    op: index as u16,
                    kind,
                    input,
                    independent: kind.file_read(),
                });
            }
            continue;
        }
        let Some(site) = call(node, bytes) else {
            continue;
        };
        if site.function.kind() != "identifier"
            || b.names.builtin(site.leaf)
            || !Sequence::at(node, b).is_some_and(|seq| seq.forwards(node))
        {
            continue;
        }
        let Some(inputs) = args(site.args).and_then(|args| {
            args.into_iter()
                .map(|arg| input(arg, b).map(|(_, input)| input))
                .collect::<Option<Vec<_>>>()
        }) else {
            continue;
        };
        if inputs.len() == op.arguments.len() && inputs.iter().any(|i| *i != Input::default()) {
            proofs.arguments[index] = Some(Box::new(Arguments {
                awaited: false,
                independent: full,
                inputs,
            }));
        }
    }
    proofs
}
