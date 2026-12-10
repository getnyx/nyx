//! The request keys a marshmallow schema loads, and whether each loaded value can be free text.

use super::hooks::ParserHooks;
use super::{PythonBindings, call_path, named, project, string_key};
use crate::cfg::python_literal_collections::constant;
use std::collections::{BTreeMap, BTreeSet};
use tree_sitter::Node;

/// Loaded key to "the value can be arbitrary request text".
pub(super) type Fields = BTreeMap<String, bool>;

/// Methods whose override changes how a schema loads its input.
const LOAD_OVERRIDES: &[&str] = &[
    "__init__",
    "__new__",
    "__init_subclass__",
    "load",
    "loads",
    "_do_load",
    "_deserialize",
    "_invoke_load_processors",
    "_invoke_field_validators",
    "on_bind_field",
];

/// The fields of a parser's schema argument: a dictionary of fields, a schema class, a schema
/// instance, or a module-level name bound to one of these here or in an imported project module.
pub(super) fn resolve(schema: Node, code: &[u8], bindings: &PythonBindings) -> Option<Fields> {
    let mut schema = super::super::unwrap_parens(schema);
    for _ in 0..8 {
        match schema.kind() {
            "dictionary" => return dictionary(schema, code, bindings),
            "call" => return instance(schema, code, bindings),
            "identifier" | "attribute" => {
                if let Some(class) = bindings.module_class(schema, code) {
                    return class_fields(class, code, bindings, 4);
                }
                if let Some(path) = bindings.qualify_imported_alias(schema, code) {
                    return project::schema(&path);
                }
                schema = super::super::unwrap_parens(bindings.constant_candidate(schema, code)?);
            }
            _ => return None,
        }
    }
    None
}

fn dictionary(schema: Node, code: &[u8], bindings: &PythonBindings) -> Option<Fields> {
    let mut fields = Fields::new();
    for pair in named(schema) {
        let key = string_key(pair.child_by_field_name("key")?, code)?;
        let (name, text) = field(pair.child_by_field_name("value")?, code, bindings)?;
        if fields
            .insert(name.unwrap_or(key).to_owned(), text)
            .is_some()
        {
            return None;
        }
    }
    Some(fields)
}

/// `UserSchema(...)`: the class fields narrowed by the instance options.
fn instance(call: Node, code: &[u8], bindings: &PythonBindings) -> Option<Fields> {
    let class = call.child_by_field_name("function")?;
    let mut fields = if let Some(class) = bindings.module_class(class, code) {
        class_fields(class, code, bindings, 4)?
    } else {
        project::schema(&bindings.qualify_imported_alias(class, code)?)?
    };
    for arg in named(call.child_by_field_name("arguments")?) {
        // Options are keyword-only. `many` changes the shape of the loaded value.
        let name = arg.child_by_field_name("name")?.utf8_text(code).ok()?;
        let value = arg.child_by_field_name("value")?;
        match name {
            "only" => {
                let keep = names(value, code)?;
                fields.retain(|key, _| keep.contains(key.as_str()));
            }
            "exclude" | "dump_only" => {
                for key in names(value, code)? {
                    fields.remove(key);
                }
            }
            "many" if value.kind() == "false" => {}
            "partial" | "unknown" | "context" | "load_only" => {}
            _ => return None,
        }
    }
    Some(fields)
}

fn names<'a>(value: Node, code: &'a [u8]) -> Option<BTreeSet<&'a str>> {
    if !matches!(value.kind(), "tuple" | "list" | "set") {
        return None;
    }
    named(value).map(|item| string_key(item, code)).collect()
}

/// Declared fields of a module-level `Schema` subclass, after its options and load hooks.
pub(super) fn class_fields(
    class: Node,
    code: &[u8],
    bindings: &PythonBindings,
    depth: u8,
) -> Option<Fields> {
    if depth == 0 || class.has_error() || class.parent()?.kind() != "module" {
        return None;
    }
    let mut fields = Fields::new();
    let mut schema = false;
    for base in named(class.child_by_field_name("superclasses")?) {
        if let Some(parent) = bindings.module_class(base, code) {
            fields.extend(class_fields(parent, code, bindings, depth - 1)?);
        } else if !matches!(
            call_path_of(base, code, bindings).as_deref(),
            Some("marshmallow.Schema" | "marshmallow.schema.Schema")
        ) {
            // Keyword bases (a metaclass) and unknown bases can load anything.
            return None;
        }
        schema = true;
    }
    if !schema {
        return None;
    }
    let mut hooks = Vec::new();
    for statement in named(class.child_by_field_name("body")?) {
        match statement.kind() {
            "expression_statement" => {
                let expression = statement.named_child(0)?;
                if expression.kind() != "assignment" {
                    continue;
                }
                let target = expression.child_by_field_name("left")?;
                if target.kind() != "identifier" {
                    return None;
                }
                let name = target.utf8_text(code).ok()?;
                fields.remove(name);
                // Other class attributes are not fields; an unknown field class loads nothing proven.
                if let Some((key, text)) = expression
                    .child_by_field_name("right")
                    .and_then(|value| field(value, code, bindings))
                {
                    fields.insert(key.unwrap_or(name).to_owned(), text);
                }
            }
            "class_definition" => {
                if statement.child_by_field_name("name")?.utf8_text(code) == Ok("Meta") {
                    meta(statement, code, &mut fields)?;
                }
            }
            "function_definition" => {
                if LOAD_OVERRIDES.contains(
                    &statement
                        .child_by_field_name("name")?
                        .utf8_text(code)
                        .ok()?,
                ) {
                    return None;
                }
            }
            "decorated_definition" => {
                let def = statement.child_by_field_name("definition")?;
                if def.kind() != "function_definition"
                    || LOAD_OVERRIDES
                        .contains(&def.child_by_field_name("name")?.utf8_text(code).ok()?)
                {
                    return None;
                }
                for decorator in named(statement).filter(|n| n.kind() == "decorator") {
                    let expression = decorator.named_child(0)?;
                    let target = if expression.kind() == "call" {
                        expression.child_by_field_name("function")?
                    } else {
                        expression
                    };
                    match call_path_of(target, code, bindings).as_deref() {
                        Some("marshmallow.pre_load" | "marshmallow.decorators.pre_load") => {
                            hooks.push((def, false))
                        }
                        Some("marshmallow.post_load" | "marshmallow.decorators.post_load") => {
                            hooks.push((def, true))
                        }
                        _ => {}
                    }
                }
            }
            "pass_statement" | "comment" => {}
            _ => return None,
        }
    }
    for (hook, post) in hooks {
        for key in fixed_keys(hook, post, code, &fields)? {
            fields.insert(key, false);
        }
    }
    Some(fields)
}

fn call_path_of(node: Node, code: &[u8], bindings: &PythonBindings) -> Option<String> {
    let path = bindings.qualify_imported_alias(node, code)?;
    project::external(&path).then_some(path)
}

/// `class Meta` options that only narrow the loaded keys. Options that add fields or change
/// loading refuse the schema.
fn meta(class: Node, code: &[u8], fields: &mut Fields) -> Option<()> {
    for statement in named(class.child_by_field_name("body")?) {
        let assignment = match statement.kind() {
            "expression_statement" => statement.named_child(0)?,
            "pass_statement" | "comment" => continue,
            _ => return None,
        };
        if assignment.kind() != "assignment" {
            continue;
        }
        let name = assignment
            .child_by_field_name("left")?
            .utf8_text(code)
            .ok()?;
        let value = assignment.child_by_field_name("right")?;
        match name {
            "exclude" | "dump_only" => {
                for key in names(value, code)? {
                    fields.remove(key);
                }
            }
            "strict" | "ordered" | "unknown" | "load_only" | "dateformat" | "datetimeformat"
            | "timeformat" | "render_module" | "index_errors" | "register" => {}
            _ => return None,
        }
    }
    Some(())
}

/// The output key and text-ness of a marshmallow or webargs field declaration. `None` when the
/// value is not a known field (its key then loads nothing that is proven).
fn field<'a>(
    field: Node,
    code: &'a [u8],
    bindings: &PythonBindings,
) -> Option<(Option<&'a str>, bool)> {
    let path = call_path(field, code, bindings)?;
    let (module, kind) = path.rsplit_once('.')?;
    if !matches!(module, "marshmallow.fields" | "webargs.fields") {
        return None;
    }
    let mut args = named(field.child_by_field_name("arguments")?);
    let mut text = match kind {
        "String" | "Str" | "Email" | "Url" | "URL" | "Raw" | "Nested" | "Dict" | "Mapping" => true,
        "List" => field_text(args.next()?, code, bindings)?,
        // Numbers, flags, dates, identifiers and enumerations are not free text.
        "Integer" | "Int" | "Float" | "Decimal" | "Number" | "Boolean" | "Bool" | "DateTime"
        | "NaiveDateTime" | "AwareDateTime" | "Date" | "Time" | "TimeDelta" | "UUID" | "Enum"
        | "IP" | "IPv4" | "IPv6" | "IPInterface" | "IPv4Interface" | "IPv6Interface" => false,
        "Constant" => {
            args.next()?;
            false
        }
        _ => return None,
    };
    if ParserHooks::get(field, code, bindings).field_changed(kind) {
        return None;
    }
    let mut key = None;
    for arg in args.filter(|arg| arg.kind() == "keyword_argument") {
        let name = arg.child_by_field_name("name")?.utf8_text(code).ok()?;
        let value = arg.child_by_field_name("value")?;
        match name {
            "dump_only" if value.kind() == "true" => text = false,
            "dump_only" if value.kind() != "false" => return None,
            "validate" if closed(value, code, bindings) => text = false,
            "attribute" => key = Some(string_key(value, code)?),
            _ => {}
        }
    }
    Some((key, text))
}

fn field_text(inner: Node, code: &[u8], bindings: &PythonBindings) -> Option<bool> {
    field(inner, code, bindings).map(|(_, text)| text)
}

/// `OneOf(...)` and `Equal(...)` accept only values the program lists.
fn closed(validator: Node, code: &[u8], bindings: &PythonBindings) -> bool {
    match validator.kind() {
        "list" | "tuple" => named(validator).any(|item| closed(item, code, bindings)),
        "call" => validator
            .child_by_field_name("function")
            .and_then(|function| call_path_of(function, code, bindings))
            .is_some_and(|path| {
                matches!(
                    path.as_str(),
                    "marshmallow.validate.OneOf"
                        | "marshmallow.validate.Equal"
                        | "webargs.validate.OneOf"
                        | "webargs.validate.Equal"
                )
            }),
        _ => false,
    }
}

/// Keys whose loaded value a `pre_load` or `post_load` hook replaces with a constant on every
/// return. `None` when a `post_load` hook returns something other than a mapping of fields.
fn fixed_keys(hook: Node, post: bool, code: &[u8], fields: &Fields) -> Option<BTreeSet<String>> {
    let body = hook.child_by_field_name("body")?;
    let mut returns = Vec::new();
    let mut loops = false;
    let mut work = vec![body];
    while let Some(node) = work.pop() {
        match node.kind() {
            "function_definition" | "lambda" | "class_definition" => continue,
            "for_statement" | "while_statement" => loops = true,
            "return_statement" => returns.push(node),
            _ => {}
        }
        work.extend(named(node));
    }
    let mut fixed: Option<BTreeSet<String>> = None;
    for ret in returns {
        let Some(value) = ret.named_child(0).map(super::super::unwrap_parens) else {
            // Returning nothing gives marshmallow no payload to load.
            if post {
                return None;
            }
            continue;
        };
        let here: BTreeSet<String> = match value.kind() {
            "dictionary" => {
                let mut open = false;
                let mut kept = BTreeSet::new();
                for pair in named(value) {
                    if pair.kind() != "pair" {
                        open = true;
                        continue;
                    }
                    let key = pair
                        .child_by_field_name("key")
                        .and_then(|k| string_key(k, code));
                    match key {
                        Some(_) if pair.child_by_field_name("value").is_some_and(constant) => {}
                        Some(key) => {
                            kept.insert(key);
                        }
                        None => open = true,
                    }
                }
                if open {
                    BTreeSet::new()
                } else {
                    fields
                        .keys()
                        .filter(|key| !kept.contains(key.as_str()))
                        .cloned()
                        .collect()
                }
            }
            "identifier" if !loops => written_constants(body, ret, value, code),
            "identifier" => BTreeSet::new(),
            _ if post => return None,
            _ => BTreeSet::new(),
        };
        fixed = Some(match fixed {
            None => here,
            Some(prior) => prior.intersection(&here).cloned().collect(),
        });
    }
    Some(fixed.unwrap_or_default())
}

/// Keys of `payload` set to a constant by a top-level statement of the hook before `ret`, with no
/// later write to the payload before the return.
fn written_constants(body: Node, ret: Node, payload: Node, code: &[u8]) -> BTreeSet<String> {
    let Ok(name) = payload.utf8_text(code) else {
        return BTreeSet::new();
    };
    let mut fixed = BTreeMap::new();
    let mut work = vec![body];
    let mut writes = Vec::new();
    while let Some(node) = work.pop() {
        if node.start_byte() >= ret.start_byte() {
            continue;
        }
        // Code that receives the payload, an alias of it or a closure over it can write any
        // key later, so no key is proven constant.
        if matches!(
            node.kind(),
            "function_definition" | "lambda" | "class_definition"
        ) {
            if mentions(node, name, code) {
                return BTreeSet::new();
            }
            continue;
        }
        if node.kind() == "identifier" && node.utf8_text(code) == Ok(name) && escapes(node) {
            return BTreeSet::new();
        }
        if let Some(write) = payload_write(node, name, code) {
            writes.push((node, write));
        }
        work.extend(named(node));
    }
    writes.sort_by_key(|(node, _)| node.start_byte());
    for (node, key) in writes {
        let top_level = node.parent().is_some_and(|statement| {
            statement.kind() == "expression_statement" && statement.parent() == Some(body)
        });
        match key {
            Some((key, true)) if top_level => {
                fixed.insert(key, ());
            }
            Some((key, _)) => {
                fixed.remove(&key);
            }
            None => fixed.clear(),
        }
    }
    fixed.into_keys().collect()
}

fn mentions(node: Node, name: &str, code: &[u8]) -> bool {
    let mut work = vec![node];
    while let Some(node) = work.pop() {
        if node.kind() == "identifier" && node.utf8_text(code) == Ok(name) {
            return true;
        }
        work.extend(named(node));
    }
    false
}

/// A use of the payload other than a key access, a method call, a test or a return. It can
/// hand the mapping to code that writes it later.
fn escapes(use_site: Node) -> bool {
    let Some(parent) = use_site.parent() else {
        return true;
    };
    let at = |field: &str| parent.child_by_field_name(field) == Some(use_site);
    match parent.kind() {
        "subscript" => !at("value"),
        "attribute" => {
            !at("object")
                || parent.parent().is_none_or(|call| {
                    call.kind() != "call" || call.child_by_field_name("function") != Some(parent)
                })
        }
        "assignment" | "augmented_assignment" => !at("left"),
        "if_statement" | "elif_clause" | "while_statement" => !at("condition"),
        "return_statement" | "not_operator" | "comparison_operator" | "dictionary_splat" => false,
        _ => true,
    }
}

/// A write to `name` or one of its keys: `Some(Some((key, constant)))` for `name[key] = value`,
/// `Some(None)` for a write of unknown keys.
fn payload_write(node: Node, name: &str, code: &[u8]) -> Option<Option<(String, bool)>> {
    let named_payload = |n: Node| n.kind() == "identifier" && n.utf8_text(code) == Ok(name);
    match node.kind() {
        "assignment" | "augmented_assignment" => {
            let target = node.child_by_field_name("left")?;
            if target.kind() == "subscript"
                && target
                    .child_by_field_name("value")
                    .is_some_and(named_payload)
            {
                let key = target
                    .child_by_field_name("subscript")
                    .and_then(|key| string_key(key, code));
                let value = node.child_by_field_name("right");
                return Some(key.map(|key| {
                    (
                        key.to_owned(),
                        node.kind() == "assignment" && value.is_some_and(constant),
                    )
                }));
            }
            let mut hit = false;
            super::super::python_bindings::visit_assignment_targets(target, &mut |n| {
                hit |= named_payload(n)
            });
            hit.then_some(None)
        }
        "delete_statement" => named(node)
            .any(|target| {
                target.kind() == "subscript"
                    && target
                        .child_by_field_name("value")
                        .is_some_and(named_payload)
            })
            .then_some(None),
        "call" => {
            let function = node.child_by_field_name("function")?;
            (function.kind() == "attribute"
                && function
                    .child_by_field_name("object")
                    .is_some_and(named_payload)
                && !matches!(
                    function
                        .child_by_field_name("attribute")?
                        .utf8_text(code)
                        .ok()?,
                    "get" | "keys" | "values" | "items" | "copy"
                ))
            .then_some(None)
        }
        _ => None,
    }
}
