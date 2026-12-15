//! Lower C/C++ subscripts and resolved array aliases to heap operations.

use super::c_data_pointers::AliasPlace;
use super::*;

const STORE: &str = "__index_set__";
const READ: &str = "__index_get__";

pub(super) fn lower(body: &mut BodyCfg, root: Node, code: &[u8], lang: &str) {
    if body.meta.kind == BodyKind::TopLevel {
        return;
    }
    let (start, end) = body.meta.span;
    let root = root
        .named_descendant_for_byte_range(start, end)
        .unwrap_or(root);
    let names = c_data_pointers::automatic_array_names(root, code, lang == "cpp");
    let scope = root.child_by_field_name("body").unwrap_or(root);
    let arrays: HashMap<_, _> = scope
        .named_children(&mut scope.walk())
        .filter_map(|stmt| {
            let (name, _) = local_array(stmt, code)?;
            names
                .contains(name)
                .then_some((name.to_owned(), stmt.start_byte()))
        })
        .collect();
    if arrays.is_empty() {
        return;
    }
    let structured = c_function_pointers::has_structured_local_flow(root, lang, code);
    let graph = &mut body.graph;
    let index_reads: HashMap<_, _> = graph
        .node_weights()
        .filter(|info| info.call.callee.as_deref() == Some(READ))
        .filter_map(|info| Some((info.ast.span, info.taint.defines.clone()?)))
        .collect();
    for node in graph.node_indices().collect::<Vec<_>>() {
        let info = &graph[node];
        let (start, end) = info.ast.span;
        if start >= end || !matches!(info.kind, StmtKind::Seq | StmtKind::Call | StmtKind::Return) {
            continue;
        }
        let Some(ast) = root.named_descendant_for_byte_range(start, end) else {
            continue;
        };
        if ast.start_byte() != start || ast.end_byte() != end {
            continue;
        }
        let stmt = if ast.fkind() == "expression_statement" {
            first_child(ast).unwrap_or(ast)
        } else {
            ast
        };
        let binding = binding(stmt);
        if let Some((name, initialized)) = local_array(stmt, code)
            && arrays.contains_key(name)
        {
            let info = &mut graph[node];
            if !initialized && info.kind == StmtKind::Seq && info.taint.defines.is_none() {
                info.taint.defines = Some(name.to_owned());
                info.taint.uses.clear();
            }
            if info.taint.defines.as_deref() == Some(name) {
                info.c_array_operation = Some(CArrayOperation::Declaration);
                if structured
                    && let Some((_, value)) = binding
                    && info.call.callee.is_none()
                    && info.taint.labels.is_empty()
                {
                    lower_initializer(graph, node, name, value, &arrays, code);
                }
            }
        }
        if graph[node].call.callee.as_deref() == Some(READ) {
            if let Some(place) = access(stmt, load_alias(&graph[node], stmt), &arrays, code) {
                let info = &mut graph[node];
                info.call.arg_string_literals = vec![place.index];
                info.call.arg_uses = vec![Vec::new()];
                info.call.receiver = Some(place.receiver.clone());
                info.taint.uses = vec![place.receiver];
                info.c_array_operation = Some(CArrayOperation::Read);
            }
            continue;
        }
        if graph[node].call.callee.is_some()
            && let Some(args) =
                find_call_node(ast, lang).and_then(|call| call.child_by_field_name("arguments"))
        {
            lower_call_reads(graph, node, args, &arrays, &index_reads, code);
        }
        if let Some((target, value)) = binding
            && let Some(place) = access(target, store_alias(&graph[node], target), &arrays, code)
        {
            let compound = stmt
                .child_by_field_name("operator")
                .is_some_and(|op| op.fkind() != "=");
            lower_write(
                graph, node, value, place, compound, structured, &arrays, lang, code,
            );
        } else if graph[node].call.callee.is_none()
            && let Some(value) = binding.map(|(_, value)| value).or_else(|| {
                (stmt.fkind() == "return_statement")
                    .then(|| first_child(stmt))
                    .flatten()
            })
            && let Some(place) = access(value, load_alias(&graph[node], value), &arrays, code)
        {
            let name = read_before(graph, node, value, place);
            let info = &mut graph[node];
            info.taint.uses.truncate(usize::from(info.rmw_assign));
            info.taint.uses.push(name);
        }
    }
}

fn first_child(node: Node<'_>) -> Option<Node<'_>> {
    node.named_children(&mut node.walk())
        .find(|child| !child.is_extra())
}

fn binding(stmt: Node<'_>) -> Option<(Node<'_>, Node<'_>)> {
    if stmt.fkind() == "assignment_expression" {
        return Some((
            stmt.child_by_field_name("left")?,
            stmt.child_by_field_name("right")?,
        ));
    }
    let decl = single_declarator(stmt)?;
    if decl.fkind() != "init_declarator" {
        return None;
    }
    Some((
        decl.child_by_field_name("declarator")?,
        decl.child_by_field_name("value")?,
    ))
}

struct Subscript {
    receiver: String,
    index: Option<String>,
}

fn single_declarator(stmt: Node<'_>) -> Option<Node<'_>> {
    if stmt.fkind() != "declaration" {
        return None;
    }
    let mut cursor = stmt.walk();
    let mut declarations = stmt.children_by_field_name("declarator", &mut cursor);
    let first = declarations.next()?;
    declarations.next().is_none().then_some(first)
}

fn local_array<'a>(stmt: Node<'_>, code: &'a [u8]) -> Option<(&'a str, bool)> {
    let declaration = single_declarator(stmt)?;
    if stmt.named_children(&mut stmt.walk()).any(|child| {
        child.fkind() == "storage_class_specifier"
            && matches!(
                node_str(child, code),
                Some("static" | "extern" | "thread_local" | "_Thread_local")
            )
    }) {
        return None;
    }
    let (name, shape) = c_data_pointers::declarator(declaration)?;
    if shape != "array_declarator" {
        return None;
    }
    Some((
        node_str(name, code)?,
        declaration.fkind() == "init_declarator",
    ))
}

fn load_alias<'a>(info: &'a NodeInfo, expr: Node<'_>) -> Option<&'a AliasPlace> {
    info.c_data_pointer_accesses.as_ref()?.load(expr)
}

fn store_alias<'a>(info: &'a NodeInfo, expr: Node<'_>) -> Option<&'a AliasPlace> {
    info.c_data_pointer_accesses.as_ref()?.store(expr)
}

fn access(
    expr: Node<'_>,
    alias: Option<&AliasPlace>,
    arrays: &HashMap<String, usize>,
    code: &[u8],
) -> Option<Subscript> {
    let place = match alias {
        Some(AliasPlace::Array { receiver, index }) => Subscript {
            receiver: receiver.clone(),
            index: tracked_index(*index),
        },
        Some(AliasPlace::Local(_)) => return None,
        None => subscript(expr, code)?,
    };
    arrays
        .get(&place.receiver)
        .is_some_and(|&start| start <= expr.start_byte())
        .then_some(place)
}

fn access_node(place: Subscript, callee: &str, ast: AstMeta) -> NodeInfo {
    NodeInfo {
        kind: StmtKind::Call,
        call: CallMeta {
            callee: Some(callee.to_owned()),
            arg_uses: vec![Vec::new()],
            arg_string_literals: vec![place.index],
            receiver: Some(place.receiver.clone()),
            ..Default::default()
        },
        taint: TaintMeta {
            uses: vec![place.receiver],
            ..Default::default()
        },
        c_array_operation: Some(if callee == READ {
            CArrayOperation::Read
        } else {
            CArrayOperation::Write { replaces: true }
        }),
        ast,
        ..Default::default()
    }
}

enum InitializerEntry<'a> {
    Name(String),
    Load(Node<'a>, Subscript),
}

fn lower_initializer(
    graph: &mut Cfg,
    decl: NodeIndex,
    name: &str,
    value: Node,
    arrays: &HashMap<String, usize>,
    code: &[u8],
) {
    if value.fkind() != "initializer_list" {
        return;
    }
    let mut entries = Vec::new();
    let mut cursor = value.walk();
    for entry in value.named_children(&mut cursor).filter(|n| !n.is_extra()) {
        let entry = unwrap_parens(entry);
        match entry.fkind() {
            "identifier" => entries.push(text_of(entry, code).map(InitializerEntry::Name)),
            "string_literal" | "number_literal" | "char_literal" | "null" | "nullptr" => {
                entries.push(None);
            }
            "subscript_expression" => {
                let Some(place) = access(entry, load_alias(&graph[decl], entry), arrays, code)
                else {
                    return;
                };
                entries.push(Some(InitializerEntry::Load(entry, place)));
            }
            _ => return,
        }
        if entries.len() > crate::ssa::heap::MAX_TRACKED_INDICES {
            return;
        }
    }
    graph[decl].c_array_operation = Some(CArrayOperation::InitializedDeclaration);
    let mut previous = decl;
    for (index, entry) in entries.into_iter().enumerate() {
        let Some(entry) = entry else { continue };
        let entry = match entry {
            InitializerEntry::Name(name) => name,
            InitializerEntry::Load(expr, place) => {
                let (read, result) = element_read(graph, previous, expr, place);
                previous = insert_after(graph, previous, read);
                result
            }
        };
        let place = Subscript {
            receiver: name.to_owned(),
            index: Some(index.to_string()),
        };
        let mut store = access_node(place, STORE, graph[decl].ast.clone());
        store.taint.uses.push(entry.clone());
        store.call.arg_uses.push(vec![entry]);
        previous = insert_after(graph, previous, store);
    }
}

fn insert_after(graph: &mut Cfg, before: NodeIndex, info: NodeInfo) -> NodeIndex {
    let after = graph.add_node(info);
    let mut outgoing: Vec<_> = graph
        .edges(before)
        .filter(|edge| *edge.weight() != EdgeKind::Exception)
        .map(|edge| (edge.id(), edge.target(), *edge.weight()))
        .collect();
    outgoing.sort_unstable_by_key(|(edge, _, _)| std::cmp::Reverse(edge.index()));
    for &(edge, _, _) in &outgoing {
        graph.remove_edge(edge);
    }
    for (_, target, kind) in outgoing {
        graph.add_edge(after, target, kind);
    }
    graph.add_edge(before, after, EdgeKind::Seq);
    after
}

fn element_read(
    graph: &Cfg,
    anchor: NodeIndex,
    expr: Node,
    place: Subscript,
) -> (NodeInfo, String) {
    let name = format!("__nyx_c_element_{}", graph.node_count());
    let ast = AstMeta {
        span: (expr.start_byte(), expr.end_byte()),
        enclosing_func: graph[anchor].ast.enclosing_func.clone(),
    };
    let mut read = access_node(place, READ, ast);
    read.taint.defines = Some(name.clone());
    (read, name)
}

fn read_before(graph: &mut Cfg, consumer: NodeIndex, expr: Node, place: Subscript) -> String {
    let (read, name) = element_read(graph, consumer, expr, place);
    let read = graph.add_node(read);
    let mut incoming: Vec<_> = graph
        .edges_directed(consumer, petgraph::Incoming)
        .map(|edge| (edge.id(), edge.source(), *edge.weight()))
        .collect();
    incoming.sort_unstable_by_key(|(edge, _, _)| std::cmp::Reverse(edge.index()));
    for &(edge, _, _) in &incoming {
        graph.remove_edge(edge);
    }
    for (_, source, kind) in incoming {
        graph.add_edge(source, read, kind);
    }
    graph.add_edge(read, consumer, EdgeKind::Seq);
    name
}

fn lower_call_reads(
    graph: &mut Cfg,
    node: NodeIndex,
    args: Node,
    arrays: &HashMap<String, usize>,
    index_reads: &HashMap<(usize, usize), String>,
    code: &[u8],
) {
    let mut cursor = args.walk();
    let mut replaced = HashSet::new();
    let mut names = Vec::new();
    for (pos, arg) in args
        .named_children(&mut cursor)
        .filter(|arg| !arg.is_extra())
        .enumerate()
    {
        if pos >= graph[node].call.arg_uses.len() {
            break;
        }
        if let Some(place) = access(arg, load_alias(&graph[node], arg), arrays, code) {
            let existing = subscript(arg, code)
                .filter(|syntax| syntax.receiver == place.receiver && syntax.index == place.index)
                .and_then(|_| index_reads.get(&(arg.start_byte(), arg.end_byte())))
                .filter(|name| graph[node].call.arg_uses[pos].contains(name))
                .cloned();
            let result = existing.unwrap_or_else(|| read_before(graph, node, arg, place));
            replaced.extend(std::mem::replace(
                &mut graph[node].call.arg_uses[pos],
                vec![result.clone()],
            ));
            names.push(result);
        }
    }
    if !names.is_empty() {
        let info = &mut graph[node];
        info.taint.uses.retain(|name| {
            !replaced.contains(name) || info.call.arg_uses.iter().any(|group| group.contains(name))
        });
        info.taint.uses.extend(names);
    }
}

#[allow(clippy::too_many_arguments)]
fn lower_write(
    graph: &mut Cfg,
    node: NodeIndex,
    value: Node,
    place: Subscript,
    compound: bool,
    structured: bool,
    arrays: &HashMap<String, usize>,
    lang: &str,
    code: &[u8],
) {
    let mut write = access_node(place, STORE, graph[node].ast.clone());
    write.rmw_assign = compound;
    write.c_array_operation = Some(CArrayOperation::Write {
        replaces: structured && !compound,
    });
    if unwrap_parens(value).fkind() == "call_expression" {
        if compound || graph[node].call.callee.is_none() {
            return;
        }
        // Keep the original call and its labels, and store its return value.
        let result = format!("__nyx_c_store_value_{}", graph.node_count());
        graph[node].taint.defines = Some(result.clone());
        write.taint.uses.push(result.clone());
        write.call.arg_uses.push(vec![result]);
        insert_after(graph, node, write);
    } else if !has_call_descendant(value, lang) {
        let mut rhs = Vec::new();
        collect_store_uses(graph, node, value, arrays, code, &mut rhs, 0);
        write.taint.uses.extend(rhs.iter().cloned());
        write.call.arg_uses.push(rhs);
        // Keep resource-analysis metadata attached to the original store.
        let info = &mut graph[node];
        info.kind = write.kind;
        info.call = write.call;
        info.taint = write.taint;
        info.c_array_operation = write.c_array_operation;
        info.rmw_assign = compound;
    }
}

fn collect_store_uses(
    graph: &mut Cfg,
    node: NodeIndex,
    value: Node,
    arrays: &HashMap<String, usize>,
    code: &[u8],
    uses: &mut Vec<String>,
    depth: usize,
) {
    let value = unwrap_parens(value);
    let alias = load_alias(&graph[node], value);
    if let Some(place) = access(value, alias, arrays, code) {
        uses.push(read_before(graph, node, value, place));
    } else if let Some(AliasPlace::Local(alias)) = alias {
        uses.push(alias.clone());
    } else if depth < 24
        && matches!(
            value.fkind(),
            "binary_expression" | "conditional_expression" | "unary_expression"
        )
    {
        for child in value.named_children(&mut value.walk()) {
            collect_store_uses(graph, node, child, arrays, code, uses, depth + 1);
        }
    } else if depth < 24
        && value.fkind() == "cast_expression"
        && let Some(operand) = value.child_by_field_name("value")
    {
        collect_store_uses(graph, node, operand, arrays, code, uses, depth + 1);
    } else {
        collect_idents(value, code, uses);
    }
}

fn subscript(node: Node, code: &[u8]) -> Option<Subscript> {
    let node = unwrap_parens(node);
    if node.fkind() != "subscript_expression" {
        return None;
    }
    let receiver = unwrap_parens(node.child_by_field_name("argument")?);
    if receiver.fkind() != "identifier" {
        return None;
    }
    let index = node.child_by_field_name("index").or_else(|| {
        let indices = node.child_by_field_name("indices")?;
        let mut cursor = indices.walk();
        let mut children = indices
            .named_children(&mut cursor)
            .filter(|n| !n.is_extra());
        let first = children.next()?;
        children.next().is_none().then_some(first)
    })?;
    if has_call_descendant(index, "c") {
        return None;
    }
    Some(Subscript {
        receiver: text_of(receiver, code)?,
        index: tracked_index(c_index_literal(unwrap_parens(index), code)),
    })
}

fn tracked_index(index: Option<u64>) -> Option<String> {
    index
        .filter(|&index| index < crate::ssa::heap::MAX_TRACKED_INDICES as u64)
        .map(|index| index.to_string())
}

pub(super) fn c_index_literal(index: Node, code: &[u8]) -> Option<u64> {
    if index.fkind() != "number_literal" {
        return None;
    }
    let raw = node_str(index, code)?.trim_end_matches(['u', 'U', 'l', 'L', 'z', 'Z']);
    let (digits, radix) = match raw.as_bytes() {
        [b'0', b'x' | b'X', ..] => (&raw[2..], 16),
        [b'0', b'b' | b'B', ..] => (&raw[2..], 2),
        [b'0', ..] => (raw, 8),
        _ => (raw, 10),
    };
    u64::from_str_radix(&digits.replace('\'', ""), radix).ok()
}
