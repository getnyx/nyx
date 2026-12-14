//! Synchronous callback edges for closed, local Node EventEmitter schedules.
//!
//! Assumes the standard Node built-in behavior. Locally visible loader aliases,
//! reflective constructor access, and dynamic code invalidate the proof.

use super::{BodyCfg, EdgeKind, FuncSummaries, NodeInfo, StmtKind};
use petgraph::Direction::Outgoing;
use petgraph::graph::NodeIndex;
use petgraph::visit::EdgeRef;
use std::collections::{HashMap, HashSet};
use tree_sitter::Node;

fn children(node: Node<'_>) -> impl Iterator<Item = Node<'_>> {
    node.named_children(&mut node.walk())
        .filter(|child| !child.is_extra())
        .collect::<Vec<_>>()
        .into_iter()
}

fn span(node: Node<'_>) -> (usize, usize) {
    (node.start_byte(), node.end_byte())
}

fn text<'a>(node: Node<'_>, code: &'a [u8]) -> Option<&'a str> {
    node.utf8_text(code).ok()
}

fn simple_string<'a>(node: Node<'_>, code: &'a [u8]) -> Option<&'a str> {
    if node.kind() != "string" {
        return None;
    }
    let raw = text(node, code)?;
    let first = raw.as_bytes().first()?;
    if raw.len() < 2 || !matches!(first, b'\'' | b'"') || raw.as_bytes().last()? != first {
        return None;
    }
    let inner = &raw[1..raw.len() - 1];
    (inner.is_ascii() && !inner.contains('\\')).then_some(inner)
}

fn declarator(node: Node<'_>) -> Option<(Node<'_>, Node<'_>)> {
    let decl = node.parent()?;
    if node.kind() != "variable_declarator"
        || decl.kind() != "lexical_declaration"
        || decl.child(0)?.kind() != "const"
    {
        return None;
    }
    Some((
        node.child_by_field_name("name")?,
        node.child_by_field_name("value")?,
    ))
}

fn direct_scope<'a>(node: Node<'a>, root: Node<'a>) -> Option<Node<'a>> {
    let scope = node.parent()?.parent()?;
    if scope == root {
        return Some(root);
    }
    let function = scope.parent()?;
    (scope.kind() == "statement_block"
        && matches!(
            function.kind(),
            "function_declaration" | "function_expression" | "arrow_function" | "method_definition"
        )
        && function.child_by_field_name("body") == Some(scope))
    .then_some(scope)
}

fn constructor_binding<'a>(node: Node<'a>, root: Node<'a>, code: &[u8]) -> Option<Node<'a>> {
    let (name, value) = declarator(node)?;
    if node.parent()?.parent()? != root
        || name.kind() != "object_pattern"
        || value.kind() != "call_expression"
        || optional(value)
    {
        return None;
    }
    let func = value.child_by_field_name("function")?;
    if func.kind() != "identifier" || text(func, code)? != "require" {
        return None;
    }
    let mut args = children(value.child_by_field_name("arguments")?);
    if simple_string(args.next()?, code)? != "node:events" || args.next().is_some() {
        return None;
    }
    let mut fields = children(name);
    let first = fields.next()?;
    if fields.next().is_some() {
        return None;
    }
    match first.kind() {
        "shorthand_property_identifier_pattern" if text(first, code)? == "EventEmitter" => {
            Some(first)
        }
        "pair_pattern" if text(first.child_by_field_name("key")?, code)? == "EventEmitter" => {
            let alias = first.child_by_field_name("value")?;
            (alias.kind() == "identifier").then_some(alias)
        }
        _ => None,
    }
}

fn arguments(node: Node<'_>) -> Option<Vec<Node<'_>>> {
    let args = node.child_by_field_name("arguments")?;
    if args.kind() != "arguments" {
        return None;
    }
    Some(children(args).collect())
}

fn optional(node: Node<'_>) -> bool {
    children(node).any(|child| child.kind() == "optional_chain")
}

fn is_module_exports(reference: Node<'_>, code: &[u8]) -> bool {
    reference.parent().is_some_and(|member| {
        member.kind() == "member_expression"
            && member.child_by_field_name("object") == Some(reference)
            && member
                .child_by_field_name("property")
                .and_then(|property| text(property, code))
                == Some("exports")
    })
}

fn direct_member_call<'a>(reference: Node<'a>, scope: Node<'a>) -> Option<(Node<'a>, Node<'a>)> {
    let member = reference.parent()?;
    if member.kind() != "member_expression"
        || member.child_by_field_name("object")? != reference
        || optional(member)
    {
        return None;
    }
    let call = member.parent()?;
    let statement = call.parent()?;
    if call.kind() != "call_expression"
        || call.child_by_field_name("function")? != member
        || optional(call)
        || statement.kind() != "expression_statement"
        || statement.parent()? != scope
    {
        return None;
    }
    Some((call, member.child_by_field_name("property")?))
}

#[derive(Clone, Copy)]
struct Listener {
    body_index: usize,
    once: bool,
}

struct Dispatch {
    original: NodeIndex,
    continuation: petgraph::graph::EdgeIndex,
    successor: NodeIndex,
    callbacks: Vec<NodeInfo>,
}

/// Record only calls whose complete listener schedule is visible. A failed
/// proof leaves every node and handler seed for the emitter untouched.
fn plan_emitter(
    reference_sites: &[Node<'_>],
    binding: Node<'_>,
    scope: Node<'_>,
    bodies: &[BodyCfg],
    owner: usize,
    code: &[u8],
) -> Option<(Vec<usize>, Vec<Dispatch>)> {
    let graph = &bodies[owner].graph;
    let emit_nodes: HashMap<_, _> = graph
        .node_indices()
        .filter(|&idx| {
            graph[idx].kind == StmtKind::Call
                && graph[idx]
                    .call
                    .callee
                    .as_deref()
                    .is_some_and(|callee| callee.ends_with(".emit"))
        })
        .fold(HashMap::new(), |mut nodes, idx| {
            nodes
                .entry(graph[idx].ast.span.0)
                .and_modify(|entry| *entry = None)
                .or_insert(Some(idx));
            nodes
        });
    let mut callbacks = Vec::new();
    let mut dispatches = Vec::new();
    let mut schedule: HashMap<&str, Vec<Listener>> = HashMap::new();

    for &reference in reference_sites {
        if reference == binding {
            continue;
        }
        if reference.start_byte() <= binding.start_byte() {
            return None;
        }
        let (call, method) = direct_member_call(reference, scope)?;
        let args = arguments(call)?;
        let event = if let Some(&first) = args.first() {
            let event = simple_string(first, code)?;
            if matches!(event, "error" | "newListener" | "removeListener") {
                return None;
            }
            Some(event)
        } else {
            None
        };
        match text(method, code)? {
            "on" | "addListener" | "once" if args.len() == 2 => {
                let handler = args[1];
                if handler.kind() != "arrow_function" {
                    return None;
                }
                let index = bodies.iter().position(|body| {
                    body.meta.span == span(handler)
                        && body.meta.parent_body_id == Some(bodies[owner].meta.id)
                        && body.meta.kind == super::BodyKind::AnonymousFunction
                })?;
                // Plain positional formals. Defaults and rest parameters need
                // more than a one-to-one argument transfer.
                if let Some(params) = handler.child_by_field_name("parameters")
                    && children(params).any(|p| {
                        !matches!(p.kind(), "identifier" | "required_parameter")
                            || (p.kind() == "required_parameter"
                                && (p.child_by_field_name("value").is_some()
                                    || p.child_by_field_name("pattern")
                                        .is_none_or(|pattern| pattern.kind() != "identifier")))
                    })
                {
                    return None;
                }
                callbacks.push(index);
                schedule.entry(event?).or_default().push(Listener {
                    body_index: index,
                    once: text(method, code)? == "once",
                });
            }
            "removeAllListeners" if args.len() <= 1 => {
                if let Some(event) = event {
                    schedule.remove(event);
                } else {
                    schedule.clear();
                }
            }
            "emit" => {
                let Some(listeners) = schedule.get_mut(event?) else {
                    continue;
                };
                // Synthetic calls report at the emit span. A single span
                // cannot attribute separate sinks for multiple listeners.
                if listeners.len() > 1 {
                    return None;
                }
                // Payloads must retain the positional information of the
                // existing emit node, rather than re-evaluating expressions.
                let original = emit_nodes.get(&call.start_byte()).copied().flatten()?;
                let call_meta = &graph[original].call;
                if call_meta.arg_uses.len() != args.len()
                    || !args[1..].iter().all(|arg| {
                        matches!(
                            arg.kind(),
                            "identifier" | "string" | "number" | "true" | "false" | "null"
                        )
                    })
                {
                    return None;
                }
                let mut outgoing = graph.edges_directed(original, Outgoing);
                let next = outgoing.next()?;
                if *next.weight() != EdgeKind::Seq || outgoing.next().is_some() {
                    return None;
                }
                let mut invoked = Vec::new();
                for listener in listeners.iter() {
                    let body = &bodies[listener.body_index];
                    if body.meta.param_count != args.len() - 1 {
                        return None;
                    }
                    let mut node = super::make_empty_node_info(
                        StmtKind::Call,
                        span(call),
                        graph[original].ast.enclosing_func.as_deref(),
                    );
                    node.call.callee = Some(body.meta.func_key.as_ref()?.name.clone());
                    node.call.arg_uses = call_meta.arg_uses[1..].to_vec();
                    node.call.arg_string_literals = call_meta
                        .arg_string_literals
                        .iter()
                        .skip(1)
                        .cloned()
                        .collect();
                    node.call.arg_bare_names = call_meta.arg_bare_names >> 1;
                    node.taint.uses = node.call.arg_uses.iter().flatten().cloned().collect();
                    node.all_args_literal = args[1..].iter().all(|arg| arg.kind() != "identifier");
                    invoked.push(node);
                }
                listeners.retain(|listener| !listener.once);
                if !invoked.is_empty() {
                    dispatches.push(Dispatch {
                        original,
                        continuation: next.id(),
                        successor: next.target(),
                        callbacks: invoked,
                    });
                }
            }
            _ => return None,
        }
    }
    Some((callbacks, dispatches))
}

pub(super) fn lower(
    bodies: &mut [BodyCfg],
    summaries: &mut FuncSummaries,
    root: Node<'_>,
    code: &[u8],
    lang: &str,
) {
    if root.has_error() {
        return;
    }
    let imports = crate::resolve::walk_js_runtime_imports(root, code);
    let event_imports = |source: &str| matches!(source, "node:events" | "events");
    // A second module can supply a loader or change the shared prototype.
    // Limit this proof to a single runtime module binding.
    if imports.len() != 1 || imports[0].source_spec != "node:events" {
        return;
    }

    let mut names: HashMap<&str, Vec<Node<'_>>> = HashMap::new();
    let mut declarators = Vec::new();
    let mut events_specifiers = 0;
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        match node.kind() {
            "with_statement" | "import" | "import_require_clause" | "meta_property" => return,
            "property_identifier" | "string"
                if text(node, code).is_some_and(|spelling| {
                    matches!(
                        spelling.trim_matches(['\'', '"']),
                        "constructor" | "__proto__" | "getPrototypeOf" | "setPrototypeOf"
                    )
                }) =>
            {
                return;
            }
            "export_statement" if node.child_by_field_name("source").is_some() => return,
            "import_statement" | "export_statement"
                if node.child_by_field_name("source").is_some_and(|source| {
                    text(source, code).is_none_or(|value| value.contains('\\'))
                }) =>
            {
                return;
            }
            "string" if simple_string(node, code).is_some_and(event_imports) => {
                events_specifiers += 1;
                if events_specifiers > 1 {
                    return;
                }
            }
            "variable_declarator" => declarators.push(node),
            "type_identifier"
                if node.parent().is_some_and(|parent| {
                    matches!(
                        parent.kind(),
                        "class"
                            | "class_declaration"
                            | "abstract_class_declaration"
                            | "enum_declaration"
                            | "internal_module"
                    ) && parent.child_by_field_name("name") == Some(node)
                }) =>
            {
                let Some(name) = text(node, code) else {
                    return;
                };
                if name.contains('\\') {
                    return;
                }
                names.entry(name).or_default().push(node);
            }
            "identifier"
            | "shorthand_property_identifier"
            | "shorthand_property_identifier_pattern" => {
                let Some(name) = text(node, code) else {
                    return;
                };
                // Escapes can refer to the same binding under a different
                // spelling or disguise a direct eval in this scope.
                if name.contains('\\')
                    || matches!(
                        name,
                        "eval" | "Function" | "arguments" | "process" | "global" | "globalThis"
                    )
                    || (name == "module" && !is_module_exports(node, code))
                {
                    return;
                }
                names.entry(name).or_default().push(node);
            }
            _ => {}
        }
        stack.extend(children(node));
    }
    for references in names.values_mut() {
        references.sort_unstable_by_key(Node::start_byte);
    }

    let mut constructors: HashMap<&str, Node<'_>> = HashMap::new();
    for raw in imports
        .iter()
        .filter(|raw| raw.source_spec == "node:events" && raw.exported == "EventEmitter")
    {
        if imports
            .iter()
            .filter(|other| other.local == raw.local)
            .count()
            != 1
        {
            continue;
        }
        if let Some(decl) = names.get(raw.local.as_str()).and_then(|sites| {
            sites.iter().copied().find(|node| {
                let Some(specifier) = node
                    .parent()
                    .filter(|parent| parent.kind() == "import_specifier")
                else {
                    return false;
                };
                let imported_name = specifier.child_by_field_name("name");
                let source = specifier
                    .parent()
                    .and_then(|named| named.parent())
                    .and_then(|clause| clause.parent())
                    .filter(|statement| statement.kind() == "import_statement")
                    .and_then(|statement| statement.child_by_field_name("source"));
                source.and_then(|source| simple_string(source, code)) == Some("node:events")
                    && imported_name.and_then(|name| text(name, code)) == Some("EventEmitter")
                    && specifier.child_by_field_name("alias").or(imported_name) == Some(*node)
            })
        }) {
            constructors.insert(text(decl, code).expect("indexed identifier"), decl);
        }
    }
    if let Some(requires) = names.get("require") {
        // The sole CommonJS load must be the proven constructor binding.
        // Other loads can obtain a second reference to the shared prototype,
        // including through a computed module name or an inner scope.
        if requires.len() != 1 || !constructors.is_empty() {
            return;
        }
        let Some(alias) = declarators
            .iter()
            .copied()
            .find_map(|node| constructor_binding(node, root, code))
        else {
            return;
        };
        constructors.insert(text(alias, code).expect("parsed identifier"), alias);
    }
    constructors.retain(|name, binding| {
        let references = &names[*name];
        // The only runtime use of the constructor in this file is the
        // candidate instance. A second instance could expose its prototype.
        references.len() == 2
            && references.iter().all(|&node| {
                node == *binding
                    || node.parent().is_some_and(|new| {
                        new.kind() == "new_expression"
                            && new.child_by_field_name("constructor") == Some(node)
                    })
            })
    });

    let body_by_span: HashMap<_, _> = bodies
        .iter()
        .enumerate()
        .map(|(i, body)| (body.meta.span, i))
        .collect();
    let mut plans = Vec::new();
    let mut claimed_emitters = HashSet::new();
    for node in declarators {
        let Some((binding, new)) = declarator(node) else {
            continue;
        };
        if binding.kind() != "identifier" || new.kind() != "new_expression" {
            continue;
        }
        let Some(ctor) = new
            .child_by_field_name("constructor")
            .and_then(|ctor| text(ctor, code))
        else {
            continue;
        };
        if !constructors.contains_key(ctor) || arguments(new).is_none_or(|args| !args.is_empty()) {
            continue;
        }
        let Some(scope) = direct_scope(node, root) else {
            continue;
        };
        let Some(owner) = (if scope == root {
            Some(0)
        } else {
            scope
                .parent()
                .and_then(|parent| body_by_span.get(&span(parent)).copied())
        }) else {
            continue;
        };
        let Some(name) = text(binding, code) else {
            continue;
        };
        if !claimed_emitters.insert(name) {
            continue;
        }
        if let Some((callbacks, dispatches)) =
            plan_emitter(&names[name], binding, scope, bodies, owner, code)
        {
            plans.push((owner, callbacks, dispatches));
        }
    }
    // Remove edges by descending index because petgraph fills holes with
    // the last edge when an edge is removed.
    plans.sort_unstable_by_key(|(owner, _, _)| *owner);
    let mut dispatches_by_owner: HashMap<usize, Vec<Dispatch>> = HashMap::new();
    for (owner, callbacks, dispatches) in plans {
        for callback in callbacks {
            bodies[callback].meta.local_event_callback = true;
        }
        dispatches_by_owner
            .entry(owner)
            .or_default()
            .extend(dispatches);
    }
    for (owner, mut dispatches) in dispatches_by_owner {
        let body = &mut bodies[owner];
        let mut summary = body
            .meta
            .func_key
            .as_ref()
            .and_then(|key| summaries.get_mut(key));
        let graph = &mut body.graph;
        let mut ordinal = graph
            .node_weights()
            .map(|node| node.call.call_ordinal)
            .max()
            .unwrap_or(0);
        for dispatch in &mut dispatches {
            for callback in &mut dispatch.callbacks {
                ordinal += 1;
                callback.call.call_ordinal = ordinal;
                if let Some(summary) = summary.as_deref_mut()
                    && let Some(callee) = callback.call.callee.as_deref()
                {
                    summary.callees.push(super::summaries::build_callee_site(
                        callee, callback, lang, code,
                    ));
                }
            }
        }
        dispatches
            .sort_unstable_by_key(|dispatch| std::cmp::Reverse(dispatch.continuation.index()));
        for dispatch in dispatches {
            graph.remove_edge(dispatch.continuation);
            let mut predecessor = dispatch.original;
            for callback in dispatch.callbacks {
                let next = graph.add_node(callback);
                graph.add_edge(predecessor, next, EdgeKind::Seq);
                predecessor = next;
            }
            graph.add_edge(predecessor, dispatch.successor, EdgeKind::Seq);
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::utils::config::{AnalysisMode, CapName, Config, ConfigLabelRule, RuleKind};
    use std::collections::BTreeSet;

    const COMMON_JS: &str = "const { EventEmitter } = require('node:events');\n";
    const MODULE_JS: &str = "import { EventEmitter as Emitter } from 'node:events';\n";

    fn proof_count(source: &str) -> usize {
        proof_count_for(
            source,
            "javascript",
            tree_sitter_javascript::LANGUAGE.into(),
        )
    }

    fn proof_count_for(source: &str, slug: &str, language: tree_sitter::Language) -> usize {
        let mut parser = tree_sitter::Parser::new();
        parser.set_language(&language).unwrap();
        let tree = parser.parse(source, None).unwrap();
        assert!(!tree.root_node().has_error(), "test input did not parse");
        let cfg = crate::cfg::build_cfg(&tree, source.as_bytes(), slug, "test", None);
        cfg.bodies
            .iter()
            .filter(|body| body.meta.local_event_callback)
            .count()
    }

    #[test]
    fn node_event_callbacks_decline_unproven_dispatch() {
        let closed = "const bus = new EventEmitter(); bus.on('item', v => observe(v));";
        assert_eq!(proof_count(&format!("{COMMON_JS}{closed}")), 1);
        for suffix in [
            "registerElsewhere(bus);",
            "const generated = Function('return 1'); generated();",
            "const generated = (() => null).constructor('return 1'); generated();",
            "if (ready) bus.emit('item', value);",
            "bus.emit(topic, value);",
            "bus.emit('item', ...values);",
            "bus?.emit('item', value);",
            "bus.on('newListener', v => observe(v));",
            "const aliases = {bus};",
            "const replacement = () => { bus.emit('item', value); };",
            r"registerElsewhere(b\u0075s);",
            "bus.on('item', x => observe(x)); bus.emit('item', value);",
            "patchPrototype(new EventEmitter());",
            "const extra = require('node:events');",
            "require('node:events').EventEmitter.prototype.on = registerElsewhere;",
            "function alternate() { return require('events'); }",
            "require('node:' + 'events').EventEmitter.prototype.on = registerElsewhere;",
            "import('node:' + 'events').then(patch);",
            "module.require('node:events').EventEmitter.prototype.on = registerElsewhere;",
            "process.getBuiltinModule('node:' + 'events').EventEmitter.prototype.on = registerElsewhere;",
        ] {
            assert_eq!(
                proof_count(&format!("{COMMON_JS}{closed}{suffix}")),
                0,
                "{suffix}"
            );
        }
        for source in [
            format!("const require = otherLoader;\n{COMMON_JS}{closed}"),
            format!("{MODULE_JS}function run(Emitter) {{ const bus = new Emitter(); bus.on('item', v => observe(v)); }}"),
            "const bus = new EventEmitter(); bus.on('item', v => observe(v));".into(),
            "import { EventEmitter } from './unrelated'; const bus = new EventEmitter(); bus.on('item', v => observe(v));".into(),
        ] {
            assert_eq!(proof_count(&source), 0, "{source}");
        }
    }

    #[test]
    fn node_event_callbacks_reject_typescript_runtime_shadows_and_loader_aliases() {
        let closed = "const bus = new Emitter(); bus.on('item', v => observe(v));";
        let count = |source: &str| {
            proof_count_for(
                source,
                "typescript",
                tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into(),
            )
        };
        assert_eq!(count(&format!("{MODULE_JS}{closed}")), 1);
        assert_eq!(count(&format!("{MODULE_JS}function run() {{
            class Emitter {{ on(event: string, callback: (v: string) => void) {{ callback(paint()); }} }}
            {closed}
        }}")), 0);
        for suffix in [
            r"import alternate = require('node:events');",
            r"import * as alternate from 'node:events';",
            r"export * from 'node:events';",
            "import { createRequire as load } from 'node:module'; const alternate = load(import.meta.url)('node:' + 'events');",
        ] {
            assert_eq!(
                count(&format!("{MODULE_JS}{closed}{suffix}")),
                0,
                "{suffix}"
            );
        }
    }

    #[test]
    fn node_event_callbacks_follow_payload_and_listener_lifetime() {
        let directory = tempfile::tempdir().unwrap();
        for formal in ["input", "callbackValue"] {
            let setup = "const bus = new EventEmitter(); const marker = paint();\n";
            for (case, operations) in [
                (
                    "receive",
                    format!(
                        "bus.on('item', {formal} => observe({formal}));\nbus.emit('item', marker);"
                    ),
                ),
                (
                    "clean",
                    format!(
                        "bus.on('item', {formal} => observe({formal}));\nbus.emit('item', 'ordinary');"
                    ),
                ),
                (
                    "different",
                    format!(
                        "bus.on('item', {formal} => observe({formal}));\nbus.emit('other', marker);"
                    ),
                ),
                (
                    "too_early",
                    format!(
                        "bus.emit('item', marker);\nbus.on('item', {formal} => observe({formal}));"
                    ),
                ),
                (
                    "once",
                    format!(
                        "bus.once('item', {formal} => observe({formal}));\nbus.emit('item', 'ordinary');\nbus.emit('item', marker);"
                    ),
                ),
                (
                    "cleared",
                    format!(
                        "bus.on('item', {formal} => observe({formal}));\nbus.removeAllListeners('item');\nbus.emit('item', marker);"
                    ),
                ),
                (
                    "cleared_other",
                    format!(
                        "bus.on('item', {formal} => observe({formal}));\nbus.removeAllListeners('other');\nbus.emit('item', marker);"
                    ),
                ),
            ] {
                let name = format!("{case}_{formal}.js");
                std::fs::write(
                    directory.path().join(name),
                    format!("{COMMON_JS}{setup}{operations}"),
                )
                .unwrap();
            }
        }
        std::fs::write(
            directory.path().join("alias.ts"),
            format!("{MODULE_JS}function run() {{\nconst bus = new Emitter();\nconst marker = paint();\nbus.on('item', (value: string) => observe(value));\nbus.emit('item', marker);\n}}\nrun();"),
        ).unwrap();
        let mut config = Config::default();
        config.scanner.mode = AnalysisMode::Taint;
        config.scanner.enable_state_analysis = false;
        config.scanner.enable_auth_analysis = false;
        config.scanner.verify = false;
        for language in ["javascript", "typescript"] {
            let rules = &mut config
                .analysis
                .languages
                .entry(language.into())
                .or_default()
                .rules;
            for (name, kind) in [("paint", RuleKind::Source), ("observe", RuleKind::Sink)] {
                rules.push(ConfigLabelRule {
                    matchers: vec![name.into()],
                    kind,
                    cap: CapName::HtmlEscape,
                    case_sensitive: true,
                });
            }
        }
        let observed = |findings: &[crate::commands::scan::Diag]| {
            findings
                .iter()
                .filter(|finding| finding.id.starts_with("taint-"))
                .map(|finding| {
                    std::path::Path::new(&finding.path)
                        .file_name()
                        .unwrap()
                        .to_str()
                        .unwrap()
                        .to_owned()
                })
                .collect::<BTreeSet<_>>()
        };
        let expected = [
            "alias.ts",
            "receive_callbackValue.js",
            "receive_input.js",
            "cleared_other_callbackValue.js",
            "cleared_other_input.js",
        ]
        .map(str::to_owned)
        .into_iter()
        .collect();
        let findings = crate::scan_no_index(directory.path(), &config).unwrap();
        assert_eq!(observed(&findings), expected, "{findings:#?}");

        let index = tempfile::tempdir().unwrap();
        let db = index.path().join("events.sqlite");
        crate::commands::index::build_index("events", directory.path(), &db, &config, false)
            .unwrap();
        let pool = crate::database::index::Indexer::init(&db).unwrap();
        for _ in 0..2 {
            let findings = crate::commands::scan::scan_with_index_parallel(
                "events",
                pool.clone(),
                &config,
                false,
                directory.path(),
            )
            .unwrap();
            assert_eq!(observed(&findings), expected, "{findings:#?}");
        }
    }
}
