//! External general entities in Python XML parses.
//!
//! The standard library parsers do not fetch external entities unless the
//! program asks for it. Since Python 3.7.1 a SAX parser from
//! `xml.sax.make_parser()` leaves `feature_external_ges` off until
//! `setFeature(feature_external_ges, True)` is called on it;
//! `xml.sax.parse` / `parseString` and `xml.dom.pulldom` make such a parser
//! for each call, and `xml.dom.minidom` without a parser argument parses
//! with expat, which returns external entities unexpanded. lxml (5.0 and
//! later) resolves external entities only for a parser built with
//! `resolve_entities=True`.
//!
//! This module decides, for one parse call, which of the two holds. A
//! parser argument is followed only when it is made by a zero-argument
//! `make_parser()` held in a local of the enclosing function; every other
//! use of that local is either a call this module knows cannot turn the
//! feature on, or counts as one that may. A parser from a parameter, a
//! global, a capture or any other expression gives no answer.

use super::python_argv::{
    MAX_REFERENCES, collect_references, contains, enclosing_function, is_nested_scope,
};
use super::python_bindings::{BINDINGS, LocalValue, unparen};
use crate::labels::{Cap, DataLabel};
use tree_sitter::Node;

/// What a parse call does with external general entities, when proven.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::cfg) enum ExternalEntities {
    /// The parser that runs the call does not include them.
    Ignored,
    /// A parser that includes them may run the call.
    Resolved,
}

const GES_URL: &str = "http://xml.org/sax/features/external-general-entities";
const GES_CONSTANT: &str = "xml.sax.handler.feature_external_ges";

/// Standard library parse functions with an optional SAX parser at
/// position 1 or keyword `parser`.
fn takes_sax_parser(path: &str) -> bool {
    matches!(
        path,
        "xml.dom.minidom.parse"
            | "xml.dom.minidom.parseString"
            | "xml.dom.pulldom.parse"
            | "xml.dom.pulldom.parseString"
    )
}

/// lxml parse functions with an optional parser at position 1 or keyword
/// `parser`.
fn takes_lxml_parser(path: &str) -> bool {
    matches!(
        path,
        "lxml.etree.fromstring"
            | "lxml.etree.fromstringlist"
            | "lxml.etree.XML"
            | "lxml.etree.XMLID"
            | "lxml.etree.parse"
    )
}

fn qualified(expression: Node, code: &[u8]) -> Option<String> {
    BINDINGS.with_borrow(|bindings| {
        bindings
            .as_ref()?
            .qualify_imported_alias(unparen(expression), code)
    })
}

fn named_args(call: Node) -> Option<Vec<Node>> {
    let args = call.child_by_field_name("arguments")?;
    if args.kind() != "argument_list" {
        return None;
    }
    let mut cursor = args.walk();
    Some(
        args.named_children(&mut cursor)
            .filter(|n| !n.is_extra())
            .collect(),
    )
}

/// The parser argument of a parse call: `Some(None)` when there is none,
/// `None` when a splat may supply it.
fn parser_argument<'t>(call: Node<'t>, code: &[u8]) -> Option<Option<Node<'t>>> {
    let mut position = 0;
    let mut found = None;
    let mut keyword_splat = false;
    for arg in named_args(call)? {
        match arg.kind() {
            "list_splat" => return None,
            "dictionary_splat" => keyword_splat = true,
            "keyword_argument" => {
                if arg
                    .child_by_field_name("name")
                    .and_then(|n| n.utf8_text(code).ok())
                    == Some("parser")
                {
                    found = arg.child_by_field_name("value");
                }
            }
            _ => {
                if position == 1 {
                    found = Some(arg);
                }
                position += 1;
            }
        }
    }
    if found.is_none() && keyword_splat {
        return None;
    }
    Some(found)
}

/// `xml.sax.make_parser()` with no arguments (a parser list can select a
/// parser module other than expat), or expat's own `create_parser()`.
fn makes_default_sax_parser(call: Node, code: &[u8]) -> bool {
    call.kind() == "call"
        && call
            .child_by_field_name("function")
            .and_then(|f| qualified(f, code))
            .is_some_and(|path| {
                matches!(
                    path.as_str(),
                    "xml.sax.make_parser" | "xml.sax.expatreader.create_parser"
                )
            })
        && named_args(call).is_some_and(|args| args.is_empty())
}

/// Truth value of a literal argument.
fn literal_truth(node: Node, code: &[u8]) -> Option<bool> {
    let node = unparen(node);
    match node.kind() {
        "true" => Some(true),
        "false" | "none" => Some(false),
        "integer" => node
            .utf8_text(code)
            .ok()?
            .replace('_', "")
            .parse::<i64>()
            .ok()
            .map(|n| n != 0),
        _ => None,
    }
}

/// Whether a feature name is `feature_external_ges`: `Some(false)` only
/// when it is proven to name another feature.
fn names_external_ges(name: Node, code: &[u8]) -> Option<bool> {
    let name = unparen(name);
    match name.kind() {
        "string" => {
            let body = super::python_shapes::plain_string_body(name, code)?;
            if body.contains(['\\', '"', '\'']) {
                return None;
            }
            Some(body == GES_URL)
        }
        "identifier" | "attribute" => {
            if let Some(path) = qualified(name, code) {
                if path == GES_CONSTANT {
                    return Some(true);
                }
                if path.starts_with("xml.sax.handler.feature_") {
                    return Some(false);
                }
            }
            // The handler constant under an import this file does not show.
            let text = name.utf8_text(code).ok()?;
            (text.rsplit('.').next() == Some("feature_external_ges")).then_some(true)
        }
        _ => None,
    }
}

/// One occurrence of the parser local.
enum Reference<'t> {
    /// `name = make_parser()`, the statement.
    Init(Node<'t>),
    /// A use that cannot turn external entities on.
    Inert,
    /// A use that may turn them on; `proven` when it certainly does.
    Enables { at: Node<'t>, proven: bool },
}

fn set_feature_effect<'t>(call: Node<'t>, code: &[u8]) -> Reference<'t> {
    let unknown = Reference::Enables {
        at: call,
        proven: false,
    };
    let Some(args) = named_args(call) else {
        return unknown;
    };
    let [name, state] = args.as_slice() else {
        return unknown;
    };
    if matches!(
        name.kind(),
        "list_splat" | "dictionary_splat" | "keyword_argument"
    ) || matches!(
        state.kind(),
        "list_splat" | "dictionary_splat" | "keyword_argument"
    ) {
        return unknown;
    }
    let state = literal_truth(*state, code);
    if state == Some(false) {
        return Reference::Inert;
    }
    match (names_external_ges(*name, code), state) {
        (Some(false), _) => Reference::Inert,
        (Some(true), Some(true)) => Reference::Enables {
            at: call,
            proven: true,
        },
        _ => unknown,
    }
}

fn classify_reference<'t>(ident: Node<'t>, code: &[u8]) -> Option<Reference<'t>> {
    let parent = ident.parent()?;
    match parent.kind() {
        "assignment" if parent.child_by_field_name("left") == Some(ident) => {
            let right = parent.child_by_field_name("right")?;
            let statement = parent.parent()?;
            (statement.kind() == "expression_statement" && makes_default_sax_parser(right, code))
                .then_some(Reference::Init(statement))
        }
        "attribute" if parent.child_by_field_name("object") == Some(ident) => {
            let call = parent.parent().filter(|call| {
                call.kind() == "call" && call.child_by_field_name("function") == Some(parent)
            });
            let method = parent
                .child_by_field_name("attribute")
                .and_then(|m| m.utf8_text(code).ok());
            Some(match (call, method) {
                (Some(call), Some("setFeature")) => set_feature_effect(call, code),
                (
                    Some(_),
                    Some(
                        "parse" | "feed" | "close" | "reset" | "setContentHandler"
                        | "setErrorHandler" | "setDTDHandler" | "setEntityResolver" | "setLocale"
                        | "setProperty" | "getFeature" | "getProperty" | "getContentHandler"
                        | "getErrorHandler" | "getDTDHandler" | "getEntityResolver",
                    ),
                ) => Reference::Inert,
                (call, _) => Reference::Enables {
                    at: call.unwrap_or(parent),
                    proven: false,
                },
            })
        }
        "argument_list" | "keyword_argument" => {
            let call = if parent.kind() == "keyword_argument" {
                parent.parent()?.parent()?
            } else {
                parent.parent()?
            };
            let parses = call.kind() == "call"
                && call
                    .child_by_field_name("function")
                    .and_then(|f| qualified(f, code))
                    .is_some_and(|path| takes_sax_parser(&path))
                && parser_argument(call, code).flatten() == Some(ident);
            Some(if parses {
                Reference::Inert
            } else {
                Reference::Enables {
                    at: call,
                    proven: false,
                }
            })
        }
        _ => Some(Reference::Enables {
            at: ident,
            proven: false,
        }),
    }
}

/// `xml.dom.pulldom` returns an event stream and parses only while it is
/// read, so the parser's features count as they are then, not at the call.
fn parses_lazily(path: &str) -> bool {
    matches!(
        path,
        "xml.dom.pulldom.parse" | "xml.dom.pulldom.parseString"
    )
}

/// Whether code at `at` can run before `call` in one run of `function`: it
/// is in the statement that holds the call (its arguments and the rest of
/// the expression may run first) or comes before it, or a loop of the
/// function holds both.
fn may_run_before(at: Node, call: Node, function: Node) -> bool {
    let statement = std::iter::successors(Some(call), |n| n.parent())
        .take_while(|n| n.id() != function.id())
        .find(|n| n.parent().is_some_and(|p| p.kind() == "block"))
        .unwrap_or(call);
    at.start_byte() < statement.end_byte()
        || std::iter::successors(call.parent(), |n| n.parent())
            .take_while(|n| n.id() != function.id())
            .any(|n| matches!(n.kind(), "for_statement" | "while_statement") && contains(n, at))
}

/// The state of a SAX parser held in local `ident` when `call` parses
/// with it. With `lazy`, a use anywhere in the function may come before
/// the parse.
fn local_sax_parser(ident: Node, call: Node, code: &[u8], lazy: bool) -> Option<ExternalEntities> {
    let name = ident.utf8_text(code).ok()?;
    let function = enclosing_function(call)?;
    // Python normalizes identifiers; another spelling could name this local.
    if !function.utf8_text(code).ok()?.is_ascii() {
        return None;
    }
    let mut params = Vec::new();
    collect_references(
        function.child_by_field_name("parameters")?,
        name.as_bytes(),
        code,
        &mut params,
    );
    if !params.is_empty() {
        return None;
    }
    let body = function.child_by_field_name("body")?;
    let mut references = Vec::new();
    collect_references(body, name.as_bytes(), code, &mut references);
    if references.len() > MAX_REFERENCES {
        return None;
    }
    let mut init = None;
    let mut resolved = false;
    for reference in references {
        if std::iter::successors(reference.parent(), |n| n.parent())
            .take_while(|n| n.id() != function.id())
            .any(is_nested_scope)
        {
            return None;
        }
        match classify_reference(reference, code)? {
            Reference::Init(statement) => {
                if init.replace(statement).is_some() {
                    return None;
                }
            }
            Reference::Inert => {}
            Reference::Enables { at, proven } => {
                if lazy || may_run_before(at, call, function) {
                    if !proven {
                        return None;
                    }
                    resolved = true;
                }
            }
        }
    }
    let init = init?;
    let suite = init.parent()?;
    if suite.kind() != "block" || !contains(suite, call) || init.end_byte() > call.start_byte() {
        return None;
    }
    Some(if resolved {
        ExternalEntities::Resolved
    } else {
        ExternalEntities::Ignored
    })
}

fn sax_parser_argument(
    parser: Node,
    call: Node,
    code: &[u8],
    lazy: bool,
) -> Option<ExternalEntities> {
    let parser = unparen(parser);
    match parser.kind() {
        "none" => Some(ExternalEntities::Ignored),
        "call" => makes_default_sax_parser(parser, code).then_some(ExternalEntities::Ignored),
        "identifier" => local_sax_parser(parser, call, code, lazy),
        _ => None,
    }
}

/// `lxml.etree.XMLParser(..., resolve_entities=True, ...)`.
fn lxml_parser_resolves(call: Node, code: &[u8]) -> bool {
    call.kind() == "call"
        && call
            .child_by_field_name("function")
            .and_then(|f| qualified(f, code))
            .is_some_and(|path| path == "lxml.etree.XMLParser")
        && named_args(call).is_some_and(|args| {
            args.iter().any(|arg| {
                arg.kind() == "keyword_argument"
                    && arg
                        .child_by_field_name("name")
                        .and_then(|n| n.utf8_text(code).ok())
                        == Some("resolve_entities")
                    && arg
                        .child_by_field_name("value")
                        .is_some_and(|v| unparen(v).kind() == "true")
            })
        })
}

fn lxml_parser_argument(parser: Node, code: &[u8]) -> bool {
    let parser = unparen(parser);
    match parser.kind() {
        "call" => lxml_parser_resolves(parser, code),
        "identifier" => BINDINGS.with_borrow(|bindings| {
            bindings.as_ref().is_some_and(|bindings| {
                bindings.all_local_values(parser, code, |value| match value {
                    LocalValue::Assignment(value) => lxml_parser_resolves(unparen(value), code),
                    LocalValue::Iteration(_) => false,
                })
            })
        }),
        _ => false,
    }
}

/// Whether a Python call that parses XML includes external general
/// entities, when that is proven. `None` keeps the call's labels as they
/// are.
pub(in crate::cfg) fn parse_external_entities(call: Node, code: &[u8]) -> Option<ExternalEntities> {
    // Every proof needs the file's import bindings.
    if call.kind() != "call" || BINDINGS.with_borrow(|bindings| bindings.is_none()) {
        return None;
    }
    let function = unparen(call.child_by_field_name("function")?);
    let text = function.utf8_text(code).ok()?;
    // Cheap rejection: every parse entry point ends in one of these names.
    let leaf = text.rsplit('.').next()?;
    if !matches!(
        leaf,
        "parse" | "parseString" | "feed" | "fromstring" | "fromstringlist" | "XML" | "XMLID"
    ) {
        return None;
    }
    if let Some(path) = qualified(function, code) {
        if matches!(path.as_str(), "xml.sax.parse" | "xml.sax.parseString") {
            return Some(ExternalEntities::Ignored);
        }
        if takes_sax_parser(&path) {
            return match parser_argument(call, code)? {
                None => Some(ExternalEntities::Ignored),
                Some(parser) => sax_parser_argument(parser, call, code, parses_lazily(&path)),
            };
        }
        if takes_lxml_parser(&path) {
            let parser = parser_argument(call, code)??;
            return lxml_parser_argument(parser, code).then_some(ExternalEntities::Resolved);
        }
        return None;
    }
    // `parser.parse(source)` / `parser.feed(data)` on a SAX parser that was
    // turned to include external entities.
    if function.kind() == "attribute"
        && matches!(leaf, "parse" | "feed")
        && let Some(object) = function.child_by_field_name("object")
        && object.kind() == "identifier"
    {
        return (local_sax_parser(object, call, code, false)? == ExternalEntities::Resolved)
            .then_some(ExternalEntities::Resolved);
    }
    None
}

/// Whether a call nested in `call` is a standard library parse entry point
/// not proven to ignore external entities, or a parse proven to resolve
/// them. Its sink shares the node of `call`, so it keeps the XXE label.
fn nested_parse_may_resolve(call: Node, code: &[u8]) -> bool {
    let mut cursor = call.walk();
    let mut stack: Vec<Node> = call.named_children(&mut cursor).collect();
    while let Some(node) = stack.pop() {
        if node.kind() == "call" {
            let verdict = parse_external_entities(node, code);
            if verdict == Some(ExternalEntities::Resolved) {
                return true;
            }
            if verdict.is_none()
                && node
                    .child_by_field_name("function")
                    .and_then(|f| qualified(f, code))
                    .is_some_and(|path| {
                        takes_sax_parser(&path)
                            || matches!(path.as_str(), "xml.sax.parse" | "xml.sax.parseString")
                    })
            {
                return true;
            }
        }
        let mut cursor = node.walk();
        stack.extend(node.named_children(&mut cursor));
    }
    false
}

/// Drop the XXE sink of a parse proven to ignore external entities, or add
/// one to a parse proven to resolve them. Kept out of line so the
/// recursive node lowering frame does not grow.
#[inline(never)]
pub(in crate::cfg) fn adjust_xxe_sink(
    call: Node,
    code: &[u8],
    labels: &mut smallvec::SmallVec<[DataLabel; 2]>,
) {
    match parse_external_entities(call, code) {
        Some(ExternalEntities::Ignored) if !nested_parse_may_resolve(call, code) => {
            labels.retain_mut(|label| match label {
                DataLabel::Sink(caps) => {
                    caps.remove(Cap::XXE);
                    !caps.is_empty()
                }
                _ => true,
            });
        }
        Some(ExternalEntities::Resolved)
            if !labels
                .iter()
                .any(|l| matches!(l, DataLabel::Sink(caps) if caps.contains(Cap::XXE))) =>
        {
            labels.push(DataLabel::Sink(Cap::XXE));
        }
        Some(ExternalEntities::Ignored | ExternalEntities::Resolved) | None => {}
    }
}
