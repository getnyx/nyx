//! Request fields passed to a Flask view by a webargs or flask-apispec parser decorator.

use super::python_bindings::{BINDINGS, PythonBindings, unparen};
use super::python_flask_html::{named, route_receiver};
use super::python_literal_collections::string_key;
use std::collections::BTreeSet;
use std::sync::Arc;
use tree_sitter::Node;

mod hooks;
mod project;
mod schema;
pub(super) use hooks::ParserHooks;
pub(crate) use project::FlaskRegistrationScope;
pub use project::FlaskRegistrations;

fn call_path(call: Node, code: &[u8], bindings: &PythonBindings) -> Option<String> {
    let path = bindings.imported_callable(call.child_by_field_name("function")?, code)?;
    if !project::external(&path)
        || path
            .split('.')
            .skip(1)
            .any(|part| bindings.attributes_may_be_written(&[part]))
    {
        return None;
    }
    Some(path)
}

fn route<'t>(call: Node<'t>, code: &[u8], bindings: &PythonBindings) -> Option<Node<'t>> {
    let target = call.child_by_field_name("function")?;
    let method = target
        .child_by_field_name("attribute")?
        .utf8_text(code)
        .ok()?;
    if !matches!(
        method,
        "route" | "get" | "post" | "put" | "patch" | "delete"
    ) || bindings.attributes_may_be_written(&[method, "Flask", "Blueprint", "current_app"])
    {
        return None;
    }
    let receiver = target.child_by_field_name("object")?;
    if !project::external("flask") || !route_receiver(receiver, method, code, bindings) {
        return None;
    }
    let mut args = named(call.child_by_field_name("arguments")?);
    if !string_key(args.next()?, code)?.starts_with('/') {
        return None;
    }
    args.all(|arg| {
        method == "route"
            && arg
                .child_by_field_name("name")
                .is_some_and(|n| n.utf8_text(code) == Ok("methods"))
    })
    .then_some(receiver)
}

/// Library decorators that call the view with the arguments they receive.
fn passes_arguments(decorator: Node, code: &[u8], bindings: &PythonBindings) -> bool {
    let target = if decorator.kind() == "call" {
        decorator.child_by_field_name("function")
    } else {
        Some(decorator)
    };
    let Some(path) = target.and_then(|target| bindings.imported_callable(target, code)) else {
        return false;
    };
    project::external(&path)
        && !path
            .split('.')
            .skip(1)
            .any(|part| bindings.attributes_may_be_written(&[part]))
        && matches!(
            path.as_str(),
            "flask_jwt_extended.jwt_required"
                | "flask_jwt_extended.jwt_optional"
                | "flask_jwt_extended.fresh_jwt_required"
                | "flask_jwt_extended.jwt_refresh_token_required"
                | "flask_jwt_extended.view_decorators.jwt_required"
                | "flask_login.login_required"
                | "flask_login.fresh_login_required"
                | "flask_login.utils.login_required"
                | "flask_login.utils.fresh_login_required"
                | "flask_apispec.marshal_with"
                | "flask_apispec.doc"
                | "flask_apispec.annotations.marshal_with"
                | "flask_apispec.annotations.doc"
                | "flask_cors.cross_origin"
                | "flask_cors.decorator.cross_origin"
        )
}

/// A parser decorator: the fields it loads and whether it passes them as keywords.
struct Parser {
    fields: schema::Fields,
    keywords: bool,
    apispec: bool,
}

fn parser(
    call: Node,
    code: &[u8],
    bindings: &PythonBindings,
    hooks: &ParserHooks,
    app: hooks::AppSettings,
) -> Option<Parser> {
    if call.kind() != "call" {
        return None;
    }
    let path = call_path(call, code, bindings)?;
    let mut keywords = match path.as_str() {
        "flask_apispec.use_kwargs"
        | "flask_apispec.annotations.use_kwargs"
        | "webargs.flaskparser.use_kwargs"
        | "webargs.flaskparser.parser.use_kwargs" => true,
        "webargs.flaskparser.use_args" | "webargs.flaskparser.parser.use_args" => false,
        _ => return None,
    };
    let apispec = path.starts_with("flask_apispec.");
    let mut location = None;
    let mut args = named(call.child_by_field_name("arguments")?);
    let schema = args.next()?;
    if schema.kind() == "keyword_argument" {
        return None;
    }
    // Custom loaders, explicit request objects and disabled parsing change the source.
    for arg in args {
        let name = arg.child_by_field_name("name")?.utf8_text(code).ok()?;
        let value = arg.child_by_field_name("value")?;
        match name {
            "as_kwargs" if path.ends_with(".use_args") && value.kind() == "true" => keywords = true,
            "location" => {
                let name = string_key(value, code)?;
                if !matches!(
                    name,
                    "query"
                        | "querystring"
                        | "json"
                        | "form"
                        | "json_or_form"
                        | "headers"
                        | "cookies"
                ) {
                    return None;
                }
                location = Some(name);
            }
            _ => return None,
        }
    }
    if hooks.overrides_input(location) || (apispec && app.parser) {
        return None;
    }
    Some(Parser {
        fields: schema::resolve(schema, code, bindings)?,
        keywords,
        apispec,
    })
}

/// The request values a parser decorator stack passes to a module-level Flask view.
#[derive(Debug, Default)]
pub(in crate::cfg) struct View {
    /// Named formals that receive a loaded text field.
    formals: BTreeSet<String>,
    /// The `**kwargs` formal, or the formal that receives a `use_args` mapping (by declaration
    /// start), with the loaded text keys a read may select from it.
    mapping: Option<(usize, BTreeSet<String>)>,
    /// flask-apispec's default formatter JSON-encodes ordinary return values.
    json_formatter: bool,
}

fn view(func: Node, code: &[u8], bindings: &PythonBindings) -> Option<View> {
    let decorated = func.parent()?;
    if decorated.kind() != "decorated_definition" || decorated.parent()?.kind() != "module" {
        return None;
    }
    // Decorators apply bottom up. Flask must register the outermost wrapper.
    let mut decorators = named(decorated).filter(|n| n.kind() == "decorator");
    let register = decorators.next()?.named_child(0)?;
    let receiver = route(register, code, bindings)?;
    let hooks = ParserHooks::get(func, code, bindings);
    let mut app = hooks.app(receiver, code, bindings);
    if let Ok(name) = receiver.utf8_text(code) {
        let registered = project::settings(name);
        app.parser |= registered.parser;
        app.formatter |= registered.formatter;
    }
    let mut keyword_fields: Option<schema::Fields> = None;
    let mut positional: Option<schema::Fields> = None;
    let mut apispec = false;
    for decorator in decorators {
        let expression = decorator.named_child(0)?;
        if expression.has_error() {
            return None;
        }
        if passes_arguments(expression, code, bindings) {
            continue;
        }
        let parsed = parser(expression, code, bindings, hooks, app)?;
        apispec |= parsed.apispec;
        if !parsed.keywords {
            // Stacked mappings are appended in an order this model does not track.
            if positional.is_some() || keyword_fields.is_some() {
                return None;
            }
            positional = Some(parsed.fields);
            continue;
        }
        if positional.is_some() {
            return None;
        }
        let merged = keyword_fields.get_or_insert_with(Default::default);
        for (key, text) in parsed.fields {
            // Two parsers that load the same key: either value may win.
            *merged.entry(key).or_insert(text) &= text;
        }
    }
    let text_keys = |fields: &schema::Fields| -> BTreeSet<String> {
        fields
            .iter()
            .filter(|(_, text)| **text)
            .map(|(key, _)| key.clone())
            .collect()
    };
    let mut view = View {
        json_formatter: apispec && !app.formatter,
        ..View::default()
    };
    let mut first = true;
    for param in named(func.child_by_field_name("parameters")?) {
        let name = match param.kind() {
            "positional_separator" => {
                view.formals.clear();
                continue;
            }
            "dictionary_splat_pattern" => {
                if let Some(fields) = &keyword_fields {
                    view.mapping = Some((param.start_byte(), text_keys(fields)));
                }
                continue;
            }
            "identifier" => Some(param),
            "typed_parameter" => param.named_child(0),
            "default_parameter" | "typed_default_parameter" => param.child_by_field_name("name"),
            _ => None,
        };
        let is_first = std::mem::take(&mut first);
        let Some(name) = name.filter(|n| n.kind() == "identifier") else {
            continue;
        };
        if let Some(fields) = &positional {
            // webargs appends the mapping after the positional arguments, and Flask passes
            // none: the mapping is the first formal.
            if is_first {
                view.mapping = Some((param.start_byte(), text_keys(fields)));
            }
            continue;
        }
        let name = name.utf8_text(code).ok()?;
        if keyword_fields
            .as_ref()
            .is_some_and(|fields| fields.get(name) == Some(&true))
        {
            view.formals.insert(name.to_owned());
        }
    }
    if let Some(start) = view.mapping.as_ref().map(|(start, _)| *start) {
        let formal = named(func.child_by_field_name("parameters")?)
            .find(|param| param.start_byte() == start)?;
        match mapping_writes(func, formal, code, bindings) {
            Some(written) => {
                if let Some((_, keys)) = &mut view.mapping {
                    keys.retain(|key| !written.contains(key));
                }
            }
            None => view.mapping = None,
        }
    }
    (keyword_fields.is_some() || positional.is_some()).then_some(view)
}

/// Keys the view may store into its request mapping. `None` when the mapping escapes or is
/// written with keys this model does not resolve.
fn mapping_writes(
    func: Node,
    formal: Node,
    code: &[u8],
    bindings: &PythonBindings,
) -> Option<BTreeSet<String>> {
    let identifier = if formal.kind() == "dictionary_splat_pattern" {
        formal.named_child(0)?
    } else {
        formal
            .child_by_field_name("name")
            .or_else(|| {
                (formal.kind() == "typed_parameter")
                    .then(|| formal.named_child(0))
                    .flatten()
            })
            .unwrap_or(formal)
    };
    let name = identifier.utf8_text(code).ok()?;
    let mut written = BTreeSet::new();
    let mut work = vec![func.child_by_field_name("body")?];
    while let Some(node) = work.pop() {
        work.extend(named(node));
        if node.kind() != "identifier"
            || node.utf8_text(code) != Ok(name)
            || bindings.parameter(node, code) != Some(formal)
        {
            continue;
        }
        let mut use_site = node;
        let parent = loop {
            let parent = use_site.parent()?;
            if parent.kind() != "parenthesized_expression" {
                break parent;
            }
            use_site = parent;
        };
        match parent.kind() {
            "subscript" if parent.child_by_field_name("value") == Some(use_site) => {
                if mapping_target(parent) {
                    let key = parent
                        .child_by_field_name("subscript")
                        .and_then(|key| string_key(key, code))?;
                    written.insert(key.to_owned());
                }
            }
            "attribute" if parent.child_by_field_name("object") == Some(use_site) => {
                let method = parent
                    .child_by_field_name("attribute")?
                    .utf8_text(code)
                    .ok()?;
                let call = parent.parent().filter(|call| call.kind() == "call")?;
                match method {
                    "get" | "pop" | "keys" | "values" | "items" | "copy" => {}
                    "setdefault" => {
                        let key = named(call.child_by_field_name("arguments")?).next()?;
                        written.insert(string_key(key, code)?.to_owned());
                    }
                    _ => return None,
                }
            }
            // A splat or membership test copies or reads the mapping, and the view reads
            // nothing after returning it.
            "dictionary_splat" | "comparison_operator" | "return_statement" => {}
            _ => return None,
        }
    }
    Some(written)
}

fn mapping_target(subscript: Node) -> bool {
    let mut node = subscript;
    while let Some(parent) = node.parent() {
        match parent.kind() {
            "assignment" | "augmented_assignment" | "for_statement" | "for_in_clause" => {
                return parent.child_by_field_name("left") == Some(node);
            }
            "delete_statement" => return true,
            "pattern_list"
            | "tuple_pattern"
            | "list_pattern"
            | "parenthesized_expression"
            | "expression_list" => node = parent,
            _ => return false,
        }
    }
    false
}

fn cached_view(func: Node, code: &[u8], bindings: &PythonBindings) -> Option<Arc<View>> {
    if let Some(view) = bindings.flask_views.borrow().get(&func.start_byte()) {
        return view.clone();
    }
    let view = view(func, code, bindings).map(Arc::new);
    bindings
        .flask_views
        .borrow_mut()
        .insert(func.start_byte(), view.clone());
    view
}

pub(super) fn mark_bound_formals(func: Node, code: &[u8], names: &[String], flags: &mut [bool]) {
    BINDINGS.with_borrow(|bindings| {
        if let Some(view) = bindings
            .as_ref()
            .and_then(|bindings| cached_view(func, code, bindings))
        {
            for (name, flag) in names.iter().zip(flags) {
                *flag |= view.formals.contains(name);
            }
        }
    });
}

/// A read of a loaded text key from a view's request mapping: `kwargs["key"]`,
/// `kwargs.get("key")` or `kwargs.pop("key")`.
#[inline(never)]
pub(in crate::cfg) fn request_field_read(read: Node, code: &[u8]) -> bool {
    let (object, key) = match read.kind() {
        "subscript" => (
            read.child_by_field_name("value"),
            read.child_by_field_name("subscript"),
        ),
        "call" => {
            let Some(function) = read.child_by_field_name("function") else {
                return false;
            };
            if function.kind() != "attribute"
                || !function
                    .child_by_field_name("attribute")
                    .is_some_and(|m| matches!(m.utf8_text(code), Ok("get" | "pop")))
            {
                return false;
            }
            (
                function.child_by_field_name("object"),
                read.child_by_field_name("arguments")
                    .and_then(|args| named(args).next()),
            )
        }
        _ => return false,
    };
    let (Some(object), Some(key)) = (object.map(unparen), key) else {
        return false;
    };
    let Some(key) = string_key(key, code) else {
        return false;
    };
    if object.kind() != "identifier"
        || (read.kind() == "subscript" && read.children(&mut read.walk()).any(|n| n.kind() == ","))
    {
        return false;
    }
    BINDINGS.with_borrow(|bindings| {
        let Some(bindings) = bindings.as_ref() else {
            return false;
        };
        let Some(formal) = bindings.parameter(object, code) else {
            return false;
        };
        let Some(func) = formal
            .parent()
            .and_then(|params| params.parent())
            .filter(|func| func.kind() == "function_definition")
        else {
            return false;
        };
        cached_view(func, code, bindings).is_some_and(|view| {
            view.mapping
                .as_ref()
                .is_some_and(|(start, keys)| *start == formal.start_byte() && keys.contains(key))
        })
    })
}

/// The default flask-apispec formatter JSON-encodes ordinary return values.
/// Response objects bypass it and explicit response headers can change the media type.
pub(super) fn returns_json_field(
    ret: Node,
    value: Node,
    code: &[u8],
    bindings: &PythonBindings,
) -> bool {
    let Some(func) = std::iter::successors(ret.parent(), |node| node.parent())
        .find(|node| node.kind() == "function_definition")
    else {
        return false;
    };
    let Some(view) = cached_view(func, code, bindings).filter(|view| view.json_formatter) else {
        return false;
    };
    let mut value = super::unwrap_parens(value);
    if matches!(value.kind(), "tuple" | "expression_list") {
        let mut parts = named(value);
        let Some(body) = parts.next() else {
            return false;
        };
        if !parts
            .next()
            .is_some_and(|status| status.kind() == "integer")
            || parts.next().is_some()
        {
            return false;
        }
        value = super::unwrap_parens(body);
    }
    encoded_request_text(value, code, bindings, &view.formals, 8) == Some(true)
}

// Only refine returns made from these request fields. Unrelated values can be
// Response objects, and explicit response objects bypass the formatter.
fn encoded_request_text(
    value: Node,
    code: &[u8],
    bindings: &PythonBindings,
    fields: &BTreeSet<String>,
    depth: u8,
) -> Option<bool> {
    if depth == 0 {
        return None;
    }
    let value = super::unwrap_parens(value);
    let read = |child| encoded_request_text(child, code, bindings, fields, depth - 1);
    match value.kind() {
        "identifier" if bindings.parameter(value, code).is_some() => {
            fields.contains(value.utf8_text(code).ok()?).then_some(true)
        }
        "identifier" => read(bindings.constant_candidate(value, code)?),
        "subscript" | "call" if request_field_read(value, code) => Some(true),
        "string" | "concatenated_string" | "interpolation" | "binary_operator" => {
            let mut field = false;
            for child in named(value) {
                match child.kind() {
                    "string_start" | "string_end" | "string_content" | "type_conversion" => {}
                    _ => field |= read(child)?,
                }
            }
            Some(field)
        }
        _ => None,
    }
}
