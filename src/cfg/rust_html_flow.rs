//! Rust HTML response bodies built with `format!`: where each substitution
//! lands in the markup, which character rewrites a value went through on its
//! way there, and which response constructors in return position receive the
//! text as their body.
//!
//! Escaping is judged per substitution. Element text needs `<` neutralised,
//! a quoted attribute its quote, a URL attribute its quote and every
//! character a scheme needs, and a script, style, event handler, unquoted
//! attribute or tag position a word alphabet: entity escaping does not make
//! a value safe there.
use super::html_template::{HOLE, HolePlace, hole_place};
use super::literals::rust_encoded_maps::{MapShape, char_map_shape, rust_method_receiver};
use super::rust_format_dirs::StringAccessor;
use crate::cfg::BodyCfg;
use crate::labels::{Cap, DataLabel};
use std::cell::Cell;
use std::collections::{HashMap, HashSet};
use tree_sitter::Node;

/// What an escaper has to remove or escape for a substitution to be inert.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Need {
    /// Element text or raw text other than script and style: `<`.
    Lt,
    /// Inside a comment: `>`.
    Gt,
    /// A plain attribute value delimited by this quote.
    Quote(u8),
    /// A URL attribute delimited by this quote whose value the substitution
    /// starts: the quote, `:` and `&` (an entity can spell a colon).
    Url(u8),
    /// A JavaScript string delimited by this quote inside a script block.
    ScriptString(u8),
    /// Script, style, event handler, unquoted attribute or tag position:
    /// only a word alphabet is inert.
    Alphabet,
}

impl Need {
    /// Whether a value escaped for HTML text and quoted attributes (the
    /// meaning of the `HTML_ESCAPE` capability) is inert here.
    pub fn met_by_entity_escaping(self) -> bool {
        matches!(self, Self::Lt | Self::Gt | Self::Quote(_))
    }
}

/// How a substitution reads its value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HoleOperand {
    /// A literal constant.
    Literal,
    /// A variable or a field path below it, optionally passed through one
    /// function call (`escape(&x)`).
    Value {
        root: String,
        wrapper: Option<HoleWrapper>,
    },
    /// A positional argument of a local function that returns the template.
    Argument(usize),
    /// Anything else.
    Opaque,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HoleWrapper {
    Call(String),
    HtmlTextEncoder,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TemplateHole {
    pub operand: HoleOperand,
    pub need: Need,
}

/// A `format!` whose template is HTML, with one entry per substitution.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HtmlTemplate {
    pub holes: Vec<TemplateHole>,
    /// The annotation describes the value returned by a renderer call.
    pub is_renderer_result: bool,
}

thread_local! {
    static RENDERER_MACRO_PROVEN: Cell<bool> = const { Cell::new(false) };
}

/// File-local authorization for claims that depend on a renderer's macro.
/// Project-dependent facts are checked after preparing the CFG, so a cached
/// CFG cannot keep a proof after a different file changes the macro scope.
pub(crate) struct RendererMacroScope(bool);

impl RendererMacroScope {
    pub(crate) fn enter(proven: bool) -> Self {
        Self(RENDERER_MACRO_PROVEN.replace(proven))
    }

    pub(crate) fn proven() -> bool {
        RENDERER_MACRO_PROVEN.get()
    }
}

impl Drop for RendererMacroScope {
    fn drop(&mut self) {
        RENDERER_MACRO_PROVEN.set(self.0);
    }
}

/// One rewrite of a character escaping chain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Hop {
    /// `.replace(old, new)` with literal arguments.
    Replace { old: String, new: String },
    /// A per-character map (see [`MapShape`]).
    Map {
        mapped: u128,
        written: u128,
        passed: u128,
        default_pass: bool,
    },
}

/// A chain of character rewrites applied to the variable `input`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EscapeChain {
    pub input: String,
    pub hops: Vec<Hop>,
}

const ALL: u128 = u128::MAX;

fn bits(s: &str) -> u128 {
    s.chars()
        .filter(char::is_ascii)
        .fold(0, |b, c| b | (1u128 << (c as u32)))
}

fn bit(c: char) -> u128 {
    if c.is_ascii() { 1u128 << (c as u32) } else { 0 }
}

fn html_text_escape() -> Hop {
    Hop::Map {
        mapped: bits("&<>"),
        written: bits("&amp;ltg"),
        passed: 0,
        default_pass: true,
    }
}

/// What is known about the characters of a string value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EscapeFact {
    /// ASCII characters the value cannot contain.
    pub absent: u128,
    /// Characters that only occur preceded by an escaping backslash.
    pub backslashed: u128,
    /// Every backslash in the value starts an escape pair.
    pub backslashes_paired: bool,
}

impl EscapeFact {
    /// Text that can hold anything.
    pub const RAW: Self = Self {
        absent: 0,
        backslashed: 0,
        backslashes_paired: false,
    };
    /// Identity of [`Self::meet`]: a value that holds no input.
    pub const TOP: Self = Self {
        absent: ALL,
        backslashed: ALL,
        backslashes_paired: true,
    };

    pub fn meet(self, other: Self) -> Self {
        Self {
            absent: self.absent & other.absent,
            backslashed: self.backslashed & other.backslashed,
            backslashes_paired: self.backslashes_paired && other.backslashes_paired,
        }
    }

    pub fn apply(mut self, hop: &Hop) -> Self {
        match hop {
            Hop::Replace { old, new } => {
                let introduced = bits(new);
                let mut chars = old.chars();
                match (chars.next(), chars.next()) {
                    (Some(c), None) => {
                        self.absent = (self.absent | bit(c)) & !introduced;
                        let pair = new.strip_prefix('\\').and_then(|rest| {
                            let mut it = rest.chars();
                            it.next().filter(|_| it.next().is_none())
                        });
                        if c == '\\' && pair == Some('\\') {
                            // Doubling every backslash unpairs earlier escapes.
                            self.backslashes_paired = true;
                            self.backslashed = 0;
                        } else if pair == Some(c) {
                            self.backslashed &= !introduced;
                            if self.backslashes_paired {
                                self.backslashed |= bit(c);
                            }
                        } else {
                            self.backslashed &= !introduced;
                            // Rewriting a character that only occurred after
                            // a backslash leaves that backslash to escape
                            // whatever follows, the closing quote included.
                            if c == '\\'
                                || trailing_backslash(new)
                                || self.backslashed & bit(c) != 0
                            {
                                self.backslashes_paired = false;
                                self.backslashed = 0;
                            }
                        }
                    }
                    _ => {
                        // Removing a longer string can join its neighbours.
                        self.absent &= !introduced;
                        self.backslashed = 0;
                        self.backslashes_paired = false;
                    }
                }
            }
            Hop::Map {
                mapped,
                written,
                passed,
                default_pass,
            } => {
                self.absent = if *default_pass {
                    (self.absent | mapped) & !written
                } else {
                    ALL & !written & !(passed & !self.absent)
                };
                self.backslashed = 0;
                self.backslashes_paired = self.absent & bit('\\') != 0;
            }
        }
        self
    }

    pub fn html_text() -> Self {
        Self::RAW.apply(&html_text_escape())
    }

    pub fn has_no(self, chars: &str) -> bool {
        let b = bits(chars);
        self.absent & b == b
    }

    pub fn meets(self, need: Need) -> bool {
        match need {
            Need::Lt => self.has_no("<"),
            Need::Gt => self.has_no(">"),
            Need::Quote(q) => self.has_no(&(q as char).to_string()),
            Need::Url(q) => self.has_no(":&") && self.has_no(&(q as char).to_string()),
            Need::ScriptString(q) => {
                let q = bit(q as char);
                self.has_no("<")
                    && (self.absent & q != 0 || self.backslashed & q != 0)
                    && (self.backslashes_paired || self.has_no("\\"))
            }
            Need::Alphabet => {
                let word =
                    bits("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-.~%");
                self.absent | word == ALL
            }
        }
    }
}

/// Whether `s` ends in an odd run of backslashes, which would escape the
/// character that follows it.
fn trailing_backslash(s: &str) -> bool {
    s.chars().rev().take_while(|&c| c == '\\').count() % 2 == 1
}

/// Methods that return the receiver's text unchanged or with case or
/// surrounding whitespace changed, which no escaper relies on.
fn transparent_method(name: &str) -> bool {
    matches!(
        name,
        "as_str"
            | "as_ref"
            | "as_deref"
            | "clone"
            | "to_string"
            | "to_owned"
            | "trim"
            | "trim_start"
            | "trim_end"
            | "to_lowercase"
            | "to_uppercase"
            | "to_ascii_lowercase"
            | "to_ascii_uppercase"
            | "unwrap"
            | "unwrap_or_default"
    )
}

/// The method name after the last `.` of an SSA callee.
pub fn callee_is_transparent(callee: &str) -> bool {
    transparent_method(callee.rsplit('.').next().unwrap_or(callee))
}

/// Annotate Rust format nodes with their HTML template, character rewrite
/// chains with their hops, and response constructors in return position
/// with the HTML body sink they are.
pub(super) fn mark(bodies: &mut [BodyCfg], root: Node, code: &[u8]) {
    let mut static_macros = None;
    let renderers = local_renderers(root, code, &mut static_macros);
    let mut renderer_scopes = HashMap::new();
    let mut rebound = HashMap::new();
    let mut mutated = HashMap::new();
    let mut shadows = HashMap::new();
    let file_fns = file_functions(root, code);
    for body in bodies.iter_mut() {
        let (start, end) = body.meta.span;
        let mut shadowed = None;
        if let Some(func) = root.descendant_for_byte_range(start, end).and_then(|n| {
            std::iter::successors(Some(n), |n| n.parent()).find(|n| n.kind() == "function_item")
        }) {
            let written = mutated
                .entry(func.start_byte())
                .or_insert_with(|| mutated_locals(func, code));
            if !written.is_empty() {
                for info in body.graph.node_weights_mut() {
                    info.rust_text_mutated = info
                        .taint
                        .defines
                        .iter()
                        .chain(&info.taint.extra_defines)
                        .any(|d| written.contains(d.trim_start_matches("r#")));
                }
            }
            if !file_fns.is_empty() {
                shadowed = Some(
                    &*shadows
                        .entry(func.start_byte())
                        .or_insert_with(|| local_shadows(func, &file_fns, code)),
                );
            }
        }
        for info in body.graph.node_weights_mut() {
            // A call through a local closure or function pointer that has
            // the name of a function of this file is not a call of that
            // function.
            if let Some(shadowed) = shadowed.filter(|s| !s.is_empty()) {
                let at = info.ast.span.0;
                if info.taint.labels.is_empty()
                    && let Some(name) = info.call.callee.as_deref()
                    && is_shadowed(shadowed, name, at)
                {
                    info.call.callee = Some(format!("(*{name})"));
                }
                for arg in info.arg_callees.iter_mut().flatten() {
                    if is_shadowed(shadowed, arg, at) {
                        *arg = format!("(*{arg})");
                    }
                }
            }
            let Some(callee) = info.call.callee.as_deref() else {
                continue;
            };
            if info
                .taint
                .labels
                .iter()
                .any(|l| matches!(l, DataLabel::Source(_)))
                && let Some(method) = callee.rsplit_once('.').map(|(_, m)| m)
            {
                let (start, end) = info.ast.span;
                info.rust_source_accessor = root
                    .descendant_for_byte_range(start, end)
                    .and_then(statement_value)
                    .and_then(|call| source_accessor(call, method, code, &mut rebound))
                    .map(Box::new);
            }
            let template = callee == "format";
            let chain = callee.contains("replace")
                || callee.contains("collect")
                || callee.contains("encode_text");
            let ctor = callee.contains("::")
                && !info
                    .taint
                    .labels
                    .iter()
                    .any(|l| matches!(l, DataLabel::Sink(_)));
            let body_sink = info
                .taint
                .labels
                .contains(&DataLabel::Sink(Cap::HTML_ESCAPE));
            let renderer = renderers.get(callee);
            if !template && !chain && !ctor && !body_sink && renderer.is_none() {
                continue;
            }
            let callee = callee.to_owned();
            let (start, end) = info.ast.span;
            let Some(node) = root.descendant_for_byte_range(start, end) else {
                continue;
            };
            let Some(value) = statement_value(node) else {
                continue;
            };
            if template {
                let static_macros =
                    *static_macros.get_or_insert_with(|| only_static_macros(root, code));
                info.rust_html_template = html_template(value, code, static_macros)
                    .map(|t| unshadowed_wrappers(t, shadowed, value.start_byte()))
                    .map(Box::new);
            } else if let Some((arity, template)) = renderer
                && info.call.arg_uses.len() == *arity
                && renderer_call(value, &callee, *arity, code, &mut renderer_scopes)
            {
                info.rust_html_template = Some(Box::new(template.clone()));
            } else if chain {
                info.rust_escape_chain = escape_chain(value, code, false).map(Box::new);
            }
            let sink = if ctor && let Some(accessor) = response_constructor(value, code) {
                info.taint.labels.push(DataLabel::Sink(Cap::HTML_ESCAPE));
                info.call.sink_payload_args = Some(vec![0]);
                info.rust_html_response_ctor = Some(Box::new(accessor));
                true
            } else if body_sink && non_html_body(value, code) {
                info.non_html_response_write = true;
                false
            } else {
                body_sink
            };
            // A template written inline as the body is judged at the sink.
            if sink
                && let Some(mac) = axum_html_tuple_body(value, code)
                    .and_then(statement_value)
                    .filter(|body| body.kind() == "macro_invocation")
                    .or_else(|| inline_template(value, &callee, code))
            {
                let static_macros =
                    *static_macros.get_or_insert_with(|| only_static_macros(root, code));
                info.rust_html_template = html_template(mac, code, static_macros)
                    .map(|t| unshadowed_wrappers(t, shadowed, mac.start_byte()))
                    .map(Box::new);
            }
        }
    }
}

/// Templates returned by unambiguously resolved bare calls to this module's
/// functions. A hole uses a literal or displays a string formal unchanged.
fn local_renderers(
    root: Node,
    code: &[u8],
    static_macros: &mut Option<bool>,
) -> HashMap<String, (usize, HtmlTemplate)> {
    let mut renderers = HashMap::new();
    for func in root.named_children(&mut root.walk()) {
        if func.kind() == "function_item"
            && !crate::rust_resolve::has_uncertain_attribute(func, code)
            && let Some(name) = func.child_by_field_name("name")
            && let Ok(name) = name.utf8_text(code)
            && let Some(template) = returned_template(func, root, code, static_macros)
        {
            renderers.insert(name.to_owned(), template);
        }
    }
    if !renderers.is_empty() {
        let resolved = super::language::rust_returns::resolved_functions(root, code, |f, code| {
            f.parent() == Some(root)
                && f.child_by_field_name("name")
                    .and_then(|n| n.utf8_text(code).ok())
                    .is_some_and(|name| renderers.contains_key(name))
        });
        renderers.retain(|name, _| resolved.contains(name));
    }
    renderers
}

fn returned_template(
    func: Node,
    root: Node,
    code: &[u8],
    static_macros: &mut Option<bool>,
) -> Option<(usize, HtmlTemplate)> {
    let body = func.child_by_field_name("body")?;
    let mut cursor = body.walk();
    let mut statements = body.named_children(&mut cursor).filter(|n| !n.is_extra());
    let stmt = statements.next()?;
    if statements.next().is_some() {
        return None;
    }
    let mac = match stmt.kind() {
        "macro_invocation" => stmt,
        "expression_statement" => stmt
            .named_child(0)
            .filter(|n| n.kind() == "return_expression")?
            .named_child(0)?,
        _ => return None,
    };
    if mac.kind() != "macro_invocation"
        || func.child_by_field_name("type_parameters").is_some()
        || func.named_children(&mut func.walk()).any(|n| {
            n.kind() == "function_modifiers"
                && n.children(&mut n.walk()).any(|m| m.kind() == "async")
        })
        || !super::language::rust_returns::standard_string_type(
            func.child_by_field_name("return_type")?
                .utf8_text(code)
                .ok()?,
        )
    {
        return None;
    }
    let params = func.child_by_field_name("parameters")?;
    let formals: Vec<_> = params
        .named_children(&mut params.walk())
        .filter(|n| !n.is_extra())
        .map(|p| {
            let name = p
                .child_by_field_name("pattern")
                .filter(|n| n.kind() == "identifier")?;
            let mut ty = p.child_by_field_name("type")?;
            if ty.kind() == "reference_type" {
                ty = ty.child_by_field_name("type")?;
            }
            let ty = ty.utf8_text(code).ok()?;
            let string = super::language::rust_returns::standard_string_type(ty)
                || ty == "str" && super::language::rust_returns::standard_name("str");
            name.utf8_text(code).ok().filter(|_| string)
        })
        .collect();
    let static_macros = *static_macros.get_or_insert_with(|| only_static_macros(root, code));
    let template = parse_html_template(mac, code, static_macros, Some(&formals))?;
    Some((formals.len(), template))
}

/// Check that the CFG call is the corresponding bare call expression and
/// that no enclosing block has an expansion that could introduce a binding.
fn renderer_call(
    call: Node,
    name: &str,
    arity: usize,
    code: &[u8],
    scopes: &mut HashMap<usize, bool>,
) -> bool {
    if call.kind() != "call_expression"
        || !call
            .child_by_field_name("function")
            .is_some_and(|f| f.kind() == "identifier" && f.utf8_text(code) == Ok(name))
        || !call.child_by_field_name("arguments").is_some_and(|args| {
            let mut cursor = args.walk();
            let mut args = args.named_children(&mut cursor).filter(|a| !a.is_extra());
            (0..arity).all(|_| args.next().is_some_and(simple_renderer_arg))
                && args.next().is_none()
        })
    {
        return false;
    }
    std::iter::successors(call.parent(), |n| n.parent())
        .take_while(|n| n.kind() != "source_file")
        .filter(|n| matches!(n.kind(), "block" | "function_item"))
        .all(|scope| {
            *scopes.entry(scope.id()).or_insert_with(|| {
                if scope.kind() == "function_item" {
                    return !crate::rust_resolve::has_uncertain_attribute(scope, code);
                }
                crate::rust_resolve::parse_scope_uses(code, scope)
                    .wildcards
                    .is_empty()
                    && !scope
                        .named_children(&mut scope.walk())
                        .any(|item| match item.kind() {
                            "attribute_item" | "inner_attribute_item" => {
                                crate::rust_resolve::uncertain_attribute(item, code)
                            }
                            "macro_invocation" => true,
                            "expression_statement" => item
                                .named_child(0)
                                .is_some_and(|n| n.kind() == "macro_invocation"),
                            _ => false,
                        })
            })
        })
}

fn simple_renderer_arg(mut arg: Node) -> bool {
    loop {
        arg = match arg.kind() {
            "identifier" | "string_literal" | "raw_string_literal" => return true,
            "reference_expression"
                if !arg
                    .named_children(&mut arg.walk())
                    .any(|n| n.kind() == "mutable_specifier") =>
            {
                match arg.child_by_field_name("value") {
                    Some(value) => value,
                    None => return false,
                }
            }
            _ => return false,
        };
    }
}

/// Names of the functions this file declares at module level.
fn file_functions(root: Node, code: &[u8]) -> HashSet<String> {
    let mut cursor = root.walk();
    root.named_children(&mut cursor)
        .filter(|n| n.kind() == "function_item")
        .filter_map(|n| n.child_by_field_name("name"))
        .filter_map(|n| super::helpers::node_str(n, code))
        .map(|s| s.trim_start_matches("r#").to_owned())
        .collect()
}

/// Local bindings in `func` of names in `fns`: for each name, the byte
/// ranges in which a binding hides the function. A `let` binding is
/// visible after its statement, a parameter or pattern binding after the
/// binding itself, up to the end of the block, closure, arm or loop that
/// holds it.
fn local_shadows(
    func: Node,
    fns: &HashSet<String>,
    code: &[u8],
) -> HashMap<String, Vec<(usize, usize)>> {
    let mut shadows: HashMap<String, Vec<(usize, usize)>> = HashMap::new();
    let mut stack: Vec<Node> = {
        let mut cursor = func.walk();
        func.named_children(&mut cursor).collect()
    };
    while let Some(n) = stack.pop() {
        if n.kind() == "function_item" {
            continue;
        }
        if n.kind() == "identifier"
            && let Some(name) =
                super::helpers::node_str(n, code).map(|s| s.trim_start_matches("r#"))
            && fns.contains(name)
            && let Some(parent) = n.parent()
            && ((matches!(
                parent.kind(),
                "let_declaration" | "for_expression" | "let_condition" | "parameter"
            ) && parent.child_by_field_name("pattern") == Some(n))
                || (BINDING_PARENTS.contains(&parent.kind())
                    && parent.child_by_field_name("type") != Some(n)))
        {
            let from = if parent.kind() == "let_declaration" {
                parent.end_byte()
            } else {
                n.end_byte()
            };
            let scope = std::iter::successors(Some(parent), |p| p.parent()).find(|p| {
                matches!(
                    p.kind(),
                    "block"
                        | "closure_expression"
                        | "match_arm"
                        | "for_expression"
                        | "if_expression"
                        | "while_expression"
                        | "function_item"
                )
            });
            if let Some(scope) = scope {
                shadows
                    .entry(name.to_owned())
                    .or_default()
                    .push((from, scope.end_byte()));
            }
        }
        let mut cursor = n.walk();
        stack.extend(n.named_children(&mut cursor));
    }
    shadows
}

/// Whether a local binding hides the function `name` at byte `at`.
fn is_shadowed(shadows: &HashMap<String, Vec<(usize, usize)>>, name: &str, at: usize) -> bool {
    shadows
        .get(name.trim_start_matches("r#"))
        .is_some_and(|ranges| ranges.iter().any(|&(from, to)| from <= at && at < to))
}

/// A template whose wrapper calls a local that hides a function of the
/// same name names the local, `(*name)`, as a call through it is named.
fn unshadowed_wrappers(
    mut template: HtmlTemplate,
    shadows: Option<&HashMap<String, Vec<(usize, usize)>>>,
    at: usize,
) -> HtmlTemplate {
    let Some(shadows) = shadows else {
        return template;
    };
    for hole in &mut template.holes {
        if let HoleOperand::Value {
            wrapper: Some(HoleWrapper::Call(w)),
            ..
        } = &mut hole.operand
            && is_shadowed(shadows, w, at)
        {
            *w = format!("(*{w})");
        }
    }
    template
}

/// Patterns that bind names, other than a plain `let` or parameter pattern.
const BINDING_PARENTS: &[&str] = &[
    "closure_parameters",
    "match_pattern",
    "tuple_pattern",
    "tuple_struct_pattern",
    "struct_pattern",
    "field_pattern",
    "ref_pattern",
    "mut_pattern",
    "slice_pattern",
    "or_pattern",
    "captured_pattern",
    "reference_pattern",
];

/// Standard macros whose arguments are expressions and bind nothing.
const EXPRESSION_MACROS: &[&str] = &[
    "format",
    "format_args",
    "print",
    "println",
    "eprint",
    "eprintln",
    "write",
    "writeln",
    "assert",
    "assert_eq",
    "assert_ne",
    "debug_assert",
    "debug_assert_eq",
    "debug_assert_ne",
    "panic",
    "vec",
];

/// The declared receiver type of the request read `call`, a call of
/// `method` on a formal of the module-level function around it that no
/// pattern, closure or macro in that function binds again. `rebound`
/// caches each function's names in such positions.
fn source_accessor(
    call: Node,
    method: &str,
    code: &[u8],
    rebound: &mut HashMap<usize, HashSet<String>>,
) -> Option<StringAccessor> {
    let (recv, name, _) = super::rust_format_dirs::method(call, code)?;
    if recv.kind() != "identifier" || name != method {
        return None;
    }
    let formal = super::helpers::node_str(recv, code)?.trim_start_matches("r#");
    let mut func = call.parent()?;
    while func.kind() != "function_item" {
        if func.kind() == "closure_expression" {
            return None;
        }
        func = func.parent()?;
    }
    let names = rebound
        .entry(func.start_byte())
        .or_insert_with(|| rebound_names(func, code));
    if names.contains(formal) {
        return None;
    }
    super::rust_format_dirs::formal_type_accessor(func, formal, method, code)
}

/// Names that a pattern, closure parameter or macro other than an
/// expression macro in the body of `func` can bind.
fn rebound_names(func: Node, code: &[u8]) -> HashSet<String> {
    let mut names = HashSet::new();
    let Some(body) = func.child_by_field_name("body") else {
        return names;
    };
    let spelling = |n: Node| super::helpers::node_str(n, code).map(|s| s.trim_start_matches("r#"));
    let mut stack = vec![(body, false)];
    while let Some((n, opaque)) = stack.pop() {
        if n.kind() == "function_item" {
            continue;
        }
        let mut opaque = opaque;
        if n.kind() == "macro_invocation" {
            let name = n
                .child_by_field_name("macro")
                .and_then(|m| super::helpers::node_str(m, code))
                .unwrap_or("");
            opaque |= !EXPRESSION_MACROS.contains(&name)
                || !super::language::rust_returns::standard_name(name);
        }
        if matches!(n.kind(), "identifier" | "shorthand_field_identifier")
            && let Some(parent) = n.parent()
        {
            let pattern = matches!(
                parent.kind(),
                "let_declaration" | "for_expression" | "let_condition" | "parameter"
            ) && parent.child_by_field_name("pattern") == Some(n);
            if (opaque && parent.kind() == "token_tree")
                || pattern
                || BINDING_PARENTS.contains(&parent.kind())
            {
                names.extend(spelling(n).map(str::to_owned));
            }
        }
        let mut cursor = n.walk();
        stack.extend(n.named_children(&mut cursor).map(|c| (c, opaque)));
    }
    names
}

/// Methods that read a string or build a new value from it and leave the
/// receiver as it was.
const READING_METHODS: &[&str] = &[
    "as_bytes",
    "as_deref",
    "as_ref",
    "as_str",
    "bytes",
    "char_indices",
    "chars",
    "clone",
    "contains",
    "ends_with",
    "eq",
    "eq_ignore_ascii_case",
    "find",
    "is_ascii",
    "is_empty",
    "len",
    "lines",
    "matches",
    "ne",
    "parse",
    "repeat",
    "replace",
    "replacen",
    "rfind",
    "split",
    "split_whitespace",
    "splitn",
    "starts_with",
    "strip_prefix",
    "strip_suffix",
    "to_ascii_lowercase",
    "to_ascii_uppercase",
    "to_lowercase",
    "to_owned",
    "to_string",
    "to_uppercase",
    "trim",
    "trim_end",
    "trim_end_matches",
    "trim_matches",
    "trim_start",
    "trim_start_matches",
];

/// Locals of `func` that it can write in place, closures included and
/// nested items not: the receiver of a method outside [`READING_METHODS`],
/// a `&mut` borrow, the left side of a compound assignment, the names in a
/// `write!` or `writeln!` that writes a name's text, and any name in the
/// arguments of a macro that is not a standard expression macro. Appending
/// literal text (`push_str("</p>")`, `+= "\n"`) is not counted.
fn mutated_locals(func: Node, code: &[u8]) -> HashSet<String> {
    let mut names = HashSet::new();
    let Some(body) = func.child_by_field_name("body") else {
        return names;
    };
    let text = |n: Node| super::helpers::node_str(n, code).map(|s| s.trim_start_matches("r#"));
    let literal = |n: Node| {
        matches!(
            n.kind(),
            "string_literal" | "raw_string_literal" | "char_literal"
        )
    };
    let add = |n: Option<Node>, names: &mut HashSet<String>| {
        if let Some(n) = n.filter(|n| n.kind() == "identifier")
            && let Some(name) = text(n)
        {
            names.insert(name.to_owned());
        }
    };
    let mut stack = vec![(body, false)];
    while let Some((n, opaque)) = stack.pop() {
        if matches!(
            n.kind(),
            "function_item" | "impl_item" | "trait_item" | "mod_item"
        ) {
            continue;
        }
        let mut opaque = opaque;
        match n.kind() {
            "call_expression" => {
                if let Some(f) = n
                    .child_by_field_name("function")
                    .filter(|f| f.kind() == "field_expression")
                {
                    let method = f.child_by_field_name("field").and_then(text);
                    let appends_literal = matches!(method, Some("push" | "push_str"))
                        && n.child_by_field_name("arguments").is_some_and(|a| {
                            let mut cursor = a.walk();
                            a.named_children(&mut cursor).all(literal)
                        });
                    if method.is_none_or(|m| !READING_METHODS.contains(&m)) && !appends_literal {
                        add(f.child_by_field_name("value"), &mut names);
                    }
                }
            }
            "reference_expression" => {
                let mut cursor = n.walk();
                if n.children(&mut cursor)
                    .any(|c| c.kind() == "mutable_specifier")
                {
                    add(n.child_by_field_name("value"), &mut names);
                }
            }
            "compound_assignment_expr"
                if n.child_by_field_name("right").is_none_or(|r| !literal(r)) =>
            {
                add(n.child_by_field_name("left"), &mut names)
            }
            "macro_invocation" => {
                let name = n.child_by_field_name("macro").and_then(text).unwrap_or("");
                if matches!(name, "write" | "writeln") {
                    // The target is the first name; any other name is text
                    // written into it.
                    let mut written = Vec::new();
                    let mut inner = vec![n];
                    while let Some(t) = inner.pop() {
                        if t.kind() == "identifier"
                            && t.parent().is_some_and(|p| p.kind() == "token_tree")
                        {
                            written.push(t);
                        }
                        let mut cursor = t.walk();
                        inner.extend(t.named_children(&mut cursor));
                    }
                    if written.len() > 1 {
                        for t in written {
                            add(Some(t), &mut names);
                        }
                    }
                    continue;
                }
                opaque |= !EXPRESSION_MACROS.contains(&name)
                    || !super::language::rust_returns::standard_name(name);
            }
            "identifier" if opaque && n.parent().is_some_and(|p| p.kind() == "token_tree") => {
                add(Some(n), &mut names);
            }
            _ => {}
        }
        let mut cursor = n.walk();
        stack.extend(n.named_children(&mut cursor).map(|c| (c, opaque)));
    }
    names
}

/// A headers array and body returned through Axum's `IntoResponse`. The
/// array overrides the body's content type, and only the body is rendered.
pub(in crate::cfg) fn axum_html_tuple_body<'t>(call: Node<'t>, code: &[u8]) -> Option<Node<'t>> {
    let method = call
        .child_by_field_name("function")
        .filter(|f| f.kind() == "field_expression")?;
    let args = call.child_by_field_name("arguments")?;
    if super::helpers::node_str(method.child_by_field_name("field")?, code) != Some("into_response")
        || args
            .named_children(&mut args.walk())
            .any(|arg| !arg.is_extra())
    {
        return None;
    }
    let tuple = method.child_by_field_name("value")?;
    if tuple.kind() != "tuple_expression" {
        return None;
    }
    let function = returned_from(call)?;
    if !super::rust_request::axum_into_response_in_scope(function) {
        return None;
    }
    let mut cursor = tuple.walk();
    let mut parts = tuple.named_children(&mut cursor).filter(|n| !n.is_extra());
    let headers = parts.next().filter(|n| n.kind() == "array_expression")?;
    let body = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    let mut content_type = None;
    for pair in headers
        .named_children(&mut headers.walk())
        .filter(|n| !n.is_extra())
    {
        if pair.kind() != "tuple_expression" {
            return None;
        }
        let mut cursor = pair.walk();
        let mut fields = pair.named_children(&mut cursor).filter(|n| !n.is_extra());
        let name = fields.next()?;
        let value = fields.next()?;
        if fields.next().is_some() {
            return None;
        }
        let is_content_type = if let Some(name) = literal_text(name, code) {
            name.eq_ignore_ascii_case("content-type")
        } else if let Some(name) = super::helpers::node_str(name, code)
            && super::rust_request::content_type_header(function, name)
        {
            true
        } else {
            // An unknown header name can override a prior Content-Type.
            return None;
        };
        if is_content_type {
            content_type = literal_text(value, code);
        }
    }
    let media = content_type?;
    let essence = media.split(';').next()?.trim();
    (essence.eq_ignore_ascii_case("text/html")
        || essence.eq_ignore_ascii_case("application/xhtml+xml"))
    .then_some(body)
}

/// The `format!` that is the single argument of the sink call `call`, whose
/// method or function is the last segment of `callee`.
fn inline_template<'t>(call: Node<'t>, callee: &str, code: &[u8]) -> Option<Node<'t>> {
    if call.kind() != "call_expression" {
        return None;
    }
    let func = call.child_by_field_name("function")?;
    let name = match func.kind() {
        "field_expression" => func.child_by_field_name("field")?,
        "scoped_identifier" => func.child_by_field_name("name")?,
        "identifier" => func,
        _ => return None,
    };
    let last = callee.rsplit(['.', ':']).next().unwrap_or(callee);
    if super::helpers::node_str(name, code) != Some(last) {
        return None;
    }
    let args = call.child_by_field_name("arguments")?;
    if args.named_child_count() != 1 {
        return None;
    }
    let mut arg = args.named_child(0)?;
    while arg.kind() == "reference_expression" {
        arg = arg.child_by_field_name("value")?;
    }
    (arg.kind() == "macro_invocation").then_some(arg)
}

/// Whether the file's standard names are unknown only because of item
/// macros that define statics (`lazy_static!`, `thread_local!`), which
/// cannot rebind `format!`. An include, a glob import, an extern crate or
/// `macro_use` can.
fn only_static_macros(root: Node, code: &[u8]) -> bool {
    let mut stack = vec![root];
    let mut seen = 0usize;
    while let Some(scope) = stack.pop() {
        let mut c = scope.walk();
        for mut item in scope.named_children(&mut c) {
            if item.kind() == "expression_statement"
                && let Some(inner) = item.named_child(0)
            {
                item = inner;
            }
            seen += 1;
            if seen > 4096 {
                return false;
            }
            match item.kind() {
                "macro_invocation" => {
                    let name = item
                        .child_by_field_name("macro")
                        .and_then(|m| super::helpers::node_str(m, code))
                        .unwrap_or("");
                    if !matches!(
                        name.trim_start_matches("::"),
                        "lazy_static"
                            | "lazy_static::lazy_static"
                            | "thread_local"
                            | "std::thread_local"
                    ) {
                        return false;
                    }
                }
                "extern_crate_declaration" | "macro_definition" => return false,
                "use_declaration" => {
                    let mut uc = item.walk();
                    let mut stack = vec![item];
                    while let Some(n) = stack.pop() {
                        if n.kind() == "use_wildcard" {
                            return false;
                        }
                        stack.extend(n.named_children(&mut uc).collect::<Vec<_>>());
                    }
                }
                "attribute_item" | "inner_attribute_item" => {
                    if super::helpers::node_str(item, code).is_none_or(|t| {
                        t.contains("macro_use") || t.contains("no_implicit_prelude")
                    }) {
                        return false;
                    }
                }
                "mod_item" => {
                    if let Some(body) = item.child_by_field_name("body") {
                        stack.push(body);
                    }
                }
                _ => {}
            }
        }
    }
    true
}

/// The expression a statement evaluates: the value of `let x = <v>;`, of an
/// assignment or of a `return`, or the expression itself.
fn statement_value(mut n: Node) -> Option<Node> {
    loop {
        n = match n.kind() {
            "expression_statement" | "return_expression" => n.named_child(0)?,
            "let_declaration" => n.child_by_field_name("value")?,
            "assignment_expression" => n.child_by_field_name("right")?,
            "reference_expression" => n.child_by_field_name("value")?,
            _ => return Some(n),
        };
    }
}

fn literal_text(n: Node, code: &[u8]) -> Option<String> {
    match n.kind() {
        "string_literal" | "raw_string_literal" | "char_literal" => {
            super::literals::rust_literal_value(n, code)
        }
        _ => None,
    }
}

/// The hops of `x.replace(..)..` and `x.chars().map(..).collect()` chains,
/// with transparent methods between them.
///
/// With `typed_input`, a character map must read a variable declared a
/// standard string, as a sanitizer capability requires.
fn escape_chain(value: Node, code: &[u8], typed_input: bool) -> Option<EscapeChain> {
    let mut hops = Vec::new();
    let mut node = value;
    for _ in 0..24 {
        match node.kind() {
            "identifier" => return base(hops, super::helpers::node_str(node, code)?),
            "reference_expression" | "parenthesized_expression" => {
                node = node
                    .child_by_field_name("value")
                    .or_else(|| node.named_child(0))?;
            }
            "call_expression" => {
                let func = node.child_by_field_name("function")?;
                let args = node.child_by_field_name("arguments")?;
                if args.named_child_count() == 1
                    && super::helpers::node_str(func, code)
                        .filter(|path| path.ends_with("::encode_text"))
                        .is_some_and(|path| {
                            super::rust_request::html_text_encoder(node, path, code)
                        })
                {
                    hops.push(html_text_escape());
                    node = args.named_child(0)?;
                    continue;
                }
                let method = match func.kind() {
                    "field_expression" => {
                        super::helpers::node_str(func.child_by_field_name("field")?, code)?
                    }
                    "generic_function" => {
                        let inner = func.child_by_field_name("function")?;
                        if inner.kind() != "field_expression" {
                            return None;
                        }
                        super::helpers::node_str(inner.child_by_field_name("field")?, code)?
                    }
                    _ => return None,
                };
                let count = args.named_child_count();
                match method {
                    "replace" if count == 2 => {
                        let old = literal_text(args.named_child(0)?, code)?;
                        let new = literal_text(args.named_child(1)?, code)?;
                        if old.is_empty() {
                            return None;
                        }
                        hops.push(Hop::Replace { old, new });
                        node = rust_method_receiver(node, "replace", code)?;
                    }
                    "collect" if count == 0 => {
                        let map = rust_method_receiver(node, "collect", code)?;
                        let iter = rust_method_receiver(map, "map", code)?;
                        let MapShape {
                            mapped,
                            written,
                            passed,
                            default_pass,
                        } = char_map_shape(
                            node,
                            iter,
                            map.child_by_field_name("arguments")?,
                            code,
                            typed_input,
                        )?;
                        hops.push(Hop::Map {
                            mapped,
                            written,
                            passed,
                            default_pass,
                        });
                        node = rust_method_receiver(iter, "chars", code)
                            .or_else(|| rust_method_receiver(iter, "bytes", code))?;
                    }
                    m if count == 0 && transparent_method(m) => {
                        node = func.child_by_field_name("value")?;
                    }
                    _ => return base(hops, ""),
                }
            }
            _ => return base(hops, ""),
        }
    }
    None
}

/// The chain that ends at a base expression. A base other than a variable
/// (`input` empty) can hold any text.
fn base(mut hops: Vec<Hop>, input: &str) -> Option<EscapeChain> {
    if hops.is_empty() {
        return None;
    }
    hops.reverse();
    Some(EscapeChain {
        input: input.to_owned(),
        hops,
    })
}

/// Whether a chain applied to arbitrary text leaves no `<`, `>`, `"` or `'`
/// in it, which makes it an escaper for element text and quoted attributes.
///
/// Only a chain a function returns is credited, which makes the function an
/// escape helper. A chain bound to a local is judged by its characters where
/// a template substitution reads it; a capability would also clear it for a
/// sink whose markup context is not judged, such as a URL attribute of a
/// template written inline in the sink's arguments.
pub(in crate::cfg) fn entity_escape_cap(call: Node, code: &[u8]) -> Option<Cap> {
    returned_from(call)?;
    let chain = escape_chain(call, code, true)?;
    let fact = chain
        .hops
        .iter()
        .fold(EscapeFact::RAW, |fact, hop| fact.apply(hop));
    fact.has_no("<>\"'").then_some(Cap::HTML_ESCAPE)
}

/// The statement `out.push(c)` in the catch-all arm of
/// `for c in s.chars() { match c { .. } }` whose other arms each write
/// literal text with `out.push_str`, and which together rewrite `&`, `<`,
/// `>`, `"` and `'` without writing any of the last four, where `out` starts
/// empty just before the loop. The character pushed there is none of them,
/// so the string the loop builds is escaped for element text and quoted
/// attributes.
pub(in crate::cfg) fn loop_escape_push_cap(stmt: Node, code: &[u8]) -> Option<Cap> {
    let call = statement_value(stmt)?;
    let text = |n: Node| super::helpers::node_str(n, code);
    let out = rust_method_receiver(call, "push", code)?;
    let args = call.child_by_field_name("arguments")?;
    let pushed = text(
        args.named_child(0)
            .filter(|_| args.named_child_count() == 1)?,
    )?;
    if out.kind() != "identifier" {
        return None;
    }
    let out = text(out)?;
    // The catch-all arm, its match and the loop around it.
    let mut arm = call.parent()?;
    if arm.kind() == "expression_statement" || arm.kind() == "block" {
        if arm.named_child_count() != 1 {
            return None;
        }
        arm = arm.parent()?;
        if arm.kind() == "block" {
            if arm.named_child_count() != 1 {
                return None;
            }
            arm = arm.parent()?;
        }
    }
    if arm.kind() != "match_arm" {
        return None;
    }
    let pattern = arm.child_by_field_name("pattern")?;
    if pattern.child_by_field_name("condition").is_some() || pattern.named_child_count() != 1 {
        return None;
    }
    let binding = pattern.named_child(0)?;
    let arms = arm.parent().filter(|b| b.kind() == "match_block")?;
    let matched = arms.parent().filter(|m| m.kind() == "match_expression")?;
    let subject = matched.child_by_field_name("value")?;
    if subject.kind() != "identifier" {
        return None;
    }
    let var = text(subject)?;
    if binding.kind() != "identifier" || text(binding)? != pushed {
        return None;
    }
    let mut lp = matched.parent()?;
    if lp.kind() == "expression_statement" {
        lp = lp.parent()?;
    }
    if lp.kind() != "block" || lp.named_child_count() != 1 {
        return None;
    }
    let lp = lp.parent().filter(|l| l.kind() == "for_expression")?;
    if lp.child_by_field_name("pattern").and_then(&text) != Some(var) {
        return None;
    }
    let iter = lp.child_by_field_name("value")?;
    rust_method_receiver(iter, "chars", code)?;
    if !starts_empty(lp, out, code) {
        return None;
    }
    // Every earlier arm writes a literal; the catch-all must come last.
    let mut rewritten: u128 = 0;
    let mut cursor = arms.walk();
    let all: Vec<Node> = arms.named_children(&mut cursor).collect();
    if all.last() != Some(&arm) {
        return None;
    }
    for other in &all[..all.len() - 1] {
        if other.kind() != "match_arm" {
            return None;
        }
        let pat = other.child_by_field_name("pattern")?;
        if pat.child_by_field_name("condition").is_some() {
            return None;
        }
        let mut stack = vec![pat.named_child(0)?];
        while let Some(p) = stack.pop() {
            match p.kind() {
                "or_pattern" => {
                    let mut c = p.walk();
                    stack.extend(p.named_children(&mut c));
                }
                "char_literal" => {
                    let c = literal_text(p, code)?;
                    rewritten |= bits(&c);
                }
                _ => return None,
            }
        }
        let mut value = other.child_by_field_name("value")?;
        while matches!(value.kind(), "block" | "expression_statement") {
            if value.named_child_count() != 1 {
                return None;
            }
            value = value.named_child(0)?;
        }
        let written = rust_method_receiver(value, "push_str", code)?;
        if written.kind() != "identifier" || text(written)? != out {
            return None;
        }
        let lit = value
            .child_by_field_name("arguments")
            .filter(|a| a.named_child_count() == 1)
            .and_then(|a| a.named_child(0))
            .and_then(|a| literal_text(a, code))?;
        if lit.contains(['<', '>', '"', '\'']) {
            return None;
        }
    }
    let needed = bits("&<>\"'");
    (rewritten & needed == needed).then_some(Cap::HTML_ESCAPE)
}

/// The parameter that the function `func` escapes for HTML text and quoted
/// attributes when its whole body is
/// `let mut out = String::new(); for c in param.chars() { match c { .. } } out`
/// with the loop [`loop_escape_push_cap`] accepts.
pub(in crate::cfg) fn loop_escaper_param(func: Node, code: &[u8]) -> Option<String> {
    let text = |n: Node| super::helpers::node_str(n, code);
    let body = func.child_by_field_name("body")?;
    let mut cursor = body.walk();
    let stmts: Vec<Node> = body
        .named_children(&mut cursor)
        .filter(|n| !n.is_extra())
        .collect();
    let [init, lp, tail] = stmts.as_slice() else {
        return None;
    };
    if init.kind() != "let_declaration" || tail.kind() != "identifier" {
        return None;
    }
    let out = text(init.child_by_field_name("pattern")?)?;
    if text(*tail)? != out {
        return None;
    }
    let lp = if lp.kind() == "expression_statement" {
        lp.named_child(0)?
    } else {
        *lp
    };
    if lp.kind() != "for_expression" {
        return None;
    }
    let input = rust_method_receiver(lp.child_by_field_name("value")?, "chars", code)?;
    if input.kind() != "identifier" {
        return None;
    }
    let input = text(input)?;
    let params = func.child_by_field_name("parameters")?;
    let mut cursor = params.walk();
    if !params.named_children(&mut cursor).any(|p| {
        p.child_by_field_name("pattern")
            .is_some_and(|pat| pat.kind() == "identifier" && text(pat) == Some(input))
    }) {
        return None;
    }
    let mut matched = lp.child_by_field_name("body")?.named_child(0)?;
    if matched.kind() == "expression_statement" {
        matched = matched.named_child(0)?;
    }
    let arms = matched.child_by_field_name("body")?;
    let mut cursor = arms.walk();
    let last = arms.named_children(&mut cursor).last()?;
    let mut push = last.child_by_field_name("value")?;
    while matches!(push.kind(), "block" | "expression_statement") {
        if push.named_child_count() != 1 {
            return None;
        }
        push = push.named_child(0)?;
    }
    let receiver = rust_method_receiver(push, "push", code)?;
    (text(receiver)? == out && loop_escape_push_cap(push, code) == Some(Cap::HTML_ESCAPE))
        .then(|| input.to_owned())
}

/// Whether `name` is declared `String::new()` or `String::with_capacity(..)`
/// in the block holding `stmt`, with no statement between that reads it.
fn starts_empty(stmt: Node, name: &str, code: &[u8]) -> bool {
    let text = |n: Node| super::helpers::node_str(n, code);
    let mut at = stmt;
    if at
        .parent()
        .is_some_and(|p| p.kind() == "expression_statement")
    {
        at = at.parent().unwrap_or(at);
    }
    let mends = |n: Node| {
        let mut stack = vec![n];
        while let Some(n) = stack.pop() {
            if n.kind() == "identifier" && text(n) == Some(name) {
                return true;
            }
            let mut c = n.walk();
            stack.extend(n.named_children(&mut c));
        }
        false
    };
    let mut prev = at.prev_named_sibling();
    while let Some(p) = prev {
        if p.kind() == "let_declaration"
            && p.child_by_field_name("pattern").and_then(&text) == Some(name)
        {
            return p.child_by_field_name("value").is_some_and(|v| {
                v.kind() == "call_expression"
                    && v.child_by_field_name("function")
                        .and_then(&text)
                        .is_some_and(|f| matches!(f, "String::new" | "String::with_capacity"))
            });
        }
        if mends(p) {
            return false;
        }
        prev = p.prev_named_sibling();
    }
    false
}

/// A `format!` whose template is HTML.
fn html_template(mac: Node, code: &[u8], static_macros: bool) -> Option<HtmlTemplate> {
    parse_html_template(mac, code, static_macros, None)
}

fn parse_html_template(
    mac: Node,
    code: &[u8],
    static_macros: bool,
    formals: Option<&[Option<&str>]>,
) -> Option<HtmlTemplate> {
    // Projected templates can repeat the same literal many times. Bound
    // their expanded text before classifying the substitution.
    const MAX_RENDERER_BYTES: usize = 64 * 1024;
    if !super::rust_request::unshadowed_format(mac, code)
        || !(static_macros || super::language::rust_returns::standard_name("format"))
    {
        return None;
    }
    let tokens = mac.named_child(1).filter(|n| n.kind() == "token_tree")?;
    let segments = super::expressions::numeric_values::split_format_macro_segments(tokens);
    let (first, args) = segments.split_first()?;
    let [template] = first.as_slice() else {
        return None;
    };
    if !matches!(template.kind(), "string_literal" | "raw_string_literal") {
        return None;
    }
    let template = super::literals::rust_literal_value(*template, code)?;
    if formals.is_some() && template.len() > MAX_RENDERER_BYTES {
        return None;
    }

    // Positional and named arguments.
    let mut positional: Vec<&[Node]> = Vec::new();
    let mut named: Vec<(&str, &[Node])> = Vec::new();
    for arg in args {
        match arg.as_slice() {
            [name, eq, rest @ ..]
                if name.kind() == "identifier" && eq.kind() == "=" && !rest.is_empty() =>
            {
                named.push((super::helpers::node_str(*name, code)?, rest));
            }
            tokens => {
                if !named.is_empty() {
                    return None;
                }
                positional.push(tokens);
            }
        }
    }

    enum Arg<'a> {
        Index(usize),
        Name(&'a str),
    }
    let mut text = String::with_capacity(template.len());
    let mut holes = Vec::new();
    let mut next = 0usize;
    let mut rest = template.as_str();
    while let Some(c) = rest.chars().next() {
        rest = &rest[c.len_utf8()..];
        match c {
            '{' | '}' if rest.starts_with(c) => {
                rest = &rest[1..];
                text.push(c);
            }
            '{' => {
                let close = rest.find('}')?;
                let inner = &rest[..close];
                rest = &rest[close + 1..];
                let (arg, spec) = inner.split_once(':').unwrap_or((inner, ""));
                if spec.contains(['$', '*'])
                    || inner.contains('{')
                    || formals.is_some() && !spec.is_empty()
                {
                    return None;
                }
                let arg = arg.trim();
                let r = if arg.is_empty() {
                    next += 1;
                    Arg::Index(next - 1)
                } else if let Ok(i) = arg.parse::<usize>() {
                    Arg::Index(i)
                } else {
                    Arg::Name(arg)
                };
                let tokens = match r {
                    Arg::Index(i) => Some(*positional.get(i)?),
                    Arg::Name(name) => named.iter().find(|(n, _)| *n == name).map(|(_, t)| *t),
                };
                let operand = match (tokens, r, formals) {
                    (Some([id]), _, Some(formals)) if id.kind() == "identifier" => {
                        let name = id.utf8_text(code).ok()?;
                        HoleOperand::Argument(formals.iter().position(|p| *p == Some(name))?)
                    }
                    (Some([literal]), _, Some(_)) => {
                        // A constant can open or close markup around later
                        // substitutions. Use its Display text when it is known.
                        let literal = literal_text(*literal, code)?;
                        if literal.contains(HOLE)
                            || text.len().saturating_add(literal.len()) > MAX_RENDERER_BYTES
                        {
                            return None;
                        }
                        text.push_str(&literal);
                        continue;
                    }
                    (None, Arg::Name(name), Some(formals)) => {
                        HoleOperand::Argument(formals.iter().position(|p| *p == Some(name))?)
                    }
                    (_, _, Some(_)) => return None,
                    (Some(tokens), _, None) => match hole_operand(tokens, code) {
                        HoleOperand::Value {
                            root,
                            wrapper: None,
                        } => {
                            let wrapper = first_field(tokens, code)
                                .and_then(|field| field_wrapper(mac, &root, field, code))
                                .map(HoleWrapper::Call);
                            HoleOperand::Value { root, wrapper }
                        }
                        HoleOperand::Value {
                            root,
                            wrapper: Some(HoleWrapper::Call(path)),
                        } if path.ends_with("::encode_text")
                            && super::rust_request::html_text_encoder(mac, &path, code) =>
                        {
                            HoleOperand::Value {
                                root,
                                wrapper: Some(HoleWrapper::HtmlTextEncoder),
                            }
                        }
                        operand => operand,
                    },
                    (None, Arg::Name(name), None) => HoleOperand::Value {
                        root: name.to_owned(),
                        wrapper: None,
                    },
                    (None, Arg::Index(_), None) => return None,
                };
                // Only judge a projected argument in fixed markup. An
                // earlier argument can change the next one's HTML context.
                if formals.is_some() && !holes.is_empty() {
                    return None;
                }
                holes.push((text.len(), operand));
                text.push(HOLE);
            }
            '}' | HOLE => return None,
            c => text.push(c),
        }
    }
    if holes.is_empty() || formals.is_some() && text.len() > MAX_RENDERER_BYTES {
        return None;
    }
    let holes = holes
        .into_iter()
        .map(|(offset, operand)| {
            let need = need_at(&text, offset)?;
            Some(TemplateHole { operand, need })
        })
        .collect::<Option<_>>()?;
    Some(HtmlTemplate {
        holes,
        is_renderer_result: formals.is_some(),
    })
}

/// The field read by an operand `root.field..`.
fn first_field<'c>(tokens: &[Node], code: &'c [u8]) -> Option<&'c str> {
    let start = tokens
        .iter()
        .position(|t| !matches!(t.kind(), "&" | "mutable_specifier" | "mut"))?;
    match tokens.get(start..start + 3)? {
        [root, dot, field]
            if root.kind() == "identifier" && dot.kind() == "." && field.kind() == "identifier" =>
        {
            super::helpers::node_str(*field, code)
        }
        _ => None,
    }
}

/// The function that wraps the initializer of `root.field` when `root` is
/// bound earlier in the same block by `let root = Type { field: f(..), .. }`.
/// The operand then reads that function's result.
fn field_wrapper(scope: Node, root: &str, field: &str, code: &[u8]) -> Option<String> {
    let mut stmt = scope;
    while stmt.parent()?.kind() != "block" {
        stmt = stmt.parent()?;
    }
    let mut prev = stmt.prev_named_sibling();
    while let Some(decl) = prev {
        prev = decl.prev_named_sibling();
        if decl.kind() != "let_declaration" {
            continue;
        }
        let pattern = decl.child_by_field_name("pattern")?;
        if pattern.kind() != "identifier" || super::helpers::node_str(pattern, code)? != root {
            continue;
        }
        let value = decl.child_by_field_name("value")?;
        if value.kind() != "struct_expression" {
            return None;
        }
        let body = value.child_by_field_name("body")?;
        let mut c = body.walk();
        let init = body
            .named_children(&mut c)
            .filter(|f| f.kind() == "field_initializer")
            .find(|f| {
                f.child_by_field_name("field")
                    .and_then(|n| super::helpers::node_str(n, code))
                    == Some(field)
            })?;
        let call = init.child_by_field_name("value")?;
        if call.kind() != "call_expression"
            || call
                .child_by_field_name("arguments")
                .is_none_or(|a| a.named_child_count() != 1)
        {
            return None;
        }
        let func = call.child_by_field_name("function")?;
        if !matches!(func.kind(), "identifier" | "scoped_identifier") {
            return None;
        }
        return super::helpers::node_str(func, code).map(str::to_owned);
    }
    None
}

/// URL-valued attributes, where a value that starts the attribute can pick
/// the scheme.
const URL_ATTRIBUTES: &[&str] = &[
    "action",
    "archive",
    "background",
    "cite",
    "classid",
    "codebase",
    "data",
    "dynsrc",
    "formaction",
    "href",
    "icon",
    "longdesc",
    "lowsrc",
    "manifest",
    "ping",
    "poster",
    "profile",
    "src",
    "srcset",
    "usemap",
    "xlink:href",
];

fn need_at(text: &str, offset: usize) -> Option<Need> {
    Some(match hole_place(text, offset)? {
        HolePlace::Text => Need::Lt,
        HolePlace::Comment => Need::Gt,
        HolePlace::Tag => Need::Alphabet,
        HolePlace::RawText { element, start } => {
            if element.eq_ignore_ascii_case("script") {
                match script_string_quote(&text[start..offset]) {
                    Some(q) => Need::ScriptString(q),
                    None => Need::Alphabet,
                }
            } else if element.eq_ignore_ascii_case("style") {
                Need::Alphabet
            } else {
                Need::Lt
            }
        }
        HolePlace::Attribute { name, quote, .. } => {
            let Some(q) = quote else {
                return Some(Need::Alphabet);
            };
            let name = name.to_ascii_lowercase();
            // `srcdoc` holds a document whose markup is read after entities
            // are decoded.
            if name.starts_with("on") || name == "style" || name == "srcdoc" {
                Need::Alphabet
            } else if URL_ATTRIBUTES.contains(&name.as_str()) {
                let open = text[..offset].rfind(q as char)?;
                let prefix = &text[open + 1..offset];
                // URL parsing drops leading spaces and control characters,
                // and tabs and newlines anywhere, before it reads the scheme.
                if prefix.chars().all(|c| {
                    c.is_ascii_alphanumeric()
                        || c.is_ascii_whitespace()
                        || c.is_ascii_control()
                        || matches!(c, '+' | '-' | '.' | HOLE)
                }) {
                    Need::Url(q)
                } else {
                    Need::Quote(q)
                }
            } else {
                Need::Quote(q)
            }
        }
    })
}

/// The quote of the JavaScript string literal that is open at the end of
/// `code`, or `None` when the end lies outside every string. A template
/// literal or a comment counts as outside.
fn script_string_quote(code: &str) -> Option<u8> {
    let bytes = code.as_bytes();
    let mut open: Option<u8> = None;
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        match open {
            Some(q) => {
                if b == b'\\' {
                    i += 1;
                } else if b == q || b == b'\n' {
                    open = None;
                }
            }
            None => match b {
                b'"' | b'\'' => open = Some(b),
                b'`' => return None,
                b'/' if matches!(bytes.get(i + 1), Some(b'/' | b'*')) => return None,
                _ => {}
            },
        }
        i += 1;
    }
    open
}

/// The operand tokens of one format argument.
fn hole_operand(tokens: &[Node], code: &[u8]) -> HoleOperand {
    let mut tokens = tokens;
    while let [first, rest @ ..] = tokens
        && matches!(first.kind(), "&" | "mutable_specifier" | "mut")
    {
        tokens = rest;
    }
    let text = |n: &Node| super::helpers::node_str(*n, code);
    match tokens {
        [single] => match single.kind() {
            "string_literal" | "raw_string_literal" | "char_literal" | "integer_literal"
            | "float_literal" | "boolean_literal" => HoleOperand::Literal,
            "identifier" | "self" => match text(single) {
                Some(name) => HoleOperand::Value {
                    root: name.to_owned(),
                    wrapper: None,
                },
                None => HoleOperand::Opaque,
            },
            _ => HoleOperand::Opaque,
        },
        [head, ..] if matches!(head.kind(), "identifier" | "self") => {
            path_operand(tokens, code).unwrap_or(HoleOperand::Opaque)
        }
        _ => HoleOperand::Opaque,
    }
}

/// `a.b.c`, `a.b.method()` with a transparent method, or `f(&a.b)` /
/// `m::f(a)` with one plain argument.
fn path_operand(tokens: &[Node], code: &[u8]) -> Option<HoleOperand> {
    let text = |n: &Node| super::helpers::node_str(*n, code);
    let mut i = 0;
    let mut path = String::new();
    // A leading `a::b::f` names a function.
    while let (Some(name), Some(sep)) = (tokens.get(i), tokens.get(i + 1)) {
        if sep.kind() != "::" || name.kind() != "identifier" {
            break;
        }
        path.push_str(text(name)?);
        path.push_str("::");
        i += 2;
    }
    let first = tokens.get(i)?;
    if !matches!(first.kind(), "identifier" | "self") {
        return None;
    }
    if let Some(call) = tokens.get(i + 1).filter(|t| t.kind() == "token_tree") {
        if i + 2 != tokens.len() {
            return None;
        }
        path.push_str(text(first)?);
        let mut c = call.walk();
        let inner: Vec<Node> = call
            .children(&mut c)
            .filter(|n| !matches!(n.kind(), "(" | ")"))
            .collect();
        return match hole_operand(&inner, code) {
            HoleOperand::Value {
                root,
                wrapper: None,
            } => Some(HoleOperand::Value {
                root,
                wrapper: Some(HoleWrapper::Call(path)),
            }),
            _ => None,
        };
    }
    if !path.is_empty() {
        return None;
    }
    let root = text(first)?.to_owned();
    i += 1;
    // `.field` steps, optionally ending in a transparent method call.
    while i < tokens.len() {
        if tokens[i].kind() != "." {
            return None;
        }
        let name = tokens.get(i + 1).filter(|n| n.kind() == "identifier")?;
        match tokens.get(i + 2) {
            Some(args) if args.kind() == "token_tree" => {
                if args.named_child_count() != 0 || !transparent_method(text(name)?) {
                    return None;
                }
                i += 3;
            }
            _ => i += 2,
        }
    }
    Some(HoleOperand::Value {
        root,
        wrapper: None,
    })
}

/// `Type::ctor(arg)` returned from a function declared to return `Type`,
/// either as its value or from a `return`. The constructor still has to be
/// shown to store `arg` as the response body.
fn response_constructor(call: Node, code: &[u8]) -> Option<StringAccessor> {
    if call.kind() != "call_expression" {
        return None;
    }
    let callee = call.child_by_field_name("function")?;
    if callee.kind() != "scoped_identifier" {
        return None;
    }
    let args = call.child_by_field_name("arguments")?;
    if args.named_child_count() != 1 {
        return None;
    }
    let ty = super::helpers::node_str(callee.child_by_field_name("path")?, code)?;
    let method = super::helpers::node_str(callee.child_by_field_name("name")?, code)?;
    let function = returned_from(call)?;
    let declared = super::helpers::node_str(function.child_by_field_name("return_type")?, code)?;
    // A generic parameter can share the name of the response type.
    let response = super::rust_request::is_handler_response_type(function, ty)
        && (function.child_by_field_name("type_parameters").is_none() || ty.contains("::"));
    (declared == ty && response).then(|| StringAccessor {
        receiver_type: ty.to_owned(),
        method: method.to_owned(),
    })
}

/// The function whose result `expr` is: its tail value through blocks,
/// `if` branches and `match` arms, or the value of a `return`.
fn returned_from(expr: Node) -> Option<Node> {
    let mut n = expr;
    for _ in 0..64 {
        let parent = n.parent()?;
        match parent.kind() {
            "return_expression" => {
                let mut up = parent;
                loop {
                    up = up.parent()?;
                    match up.kind() {
                        "function_item" => return Some(up),
                        "closure_expression" | "async_block" => return None,
                        _ => {}
                    }
                }
            }
            "block" => {
                let last = parent
                    .named_child(u32::try_from(parent.named_child_count().checked_sub(1)?).ok()?)?;
                if last != n {
                    return None;
                }
            }
            "expression_statement" => {
                // A block-like expression in tail position is wrapped
                // without a semicolon.
                let mut c = parent.walk();
                if parent.children(&mut c).any(|t| t.kind() == ";") {
                    return None;
                }
            }
            "if_expression" => {
                if parent.child_by_field_name("condition") == Some(n) {
                    return None;
                }
            }
            "else_clause" | "match_block" => {}
            "match_arm" => {
                if parent.child_by_field_name("value") != Some(n) {
                    return None;
                }
            }
            "match_expression" => {
                if parent.child_by_field_name("body") != Some(n) {
                    return None;
                }
            }
            "function_item" => {
                return (parent.child_by_field_name("body") == Some(n)).then_some(parent);
            }
            _ => return None,
        }
        n = parent;
    }
    None
}

/// A body sink whose response is not HTML: a literal non-HTML content type
/// on the builder that receives the body, or a body serialized by
/// `serde_json`.
fn non_html_body(call: Node, code: &[u8]) -> bool {
    if call.kind() != "call_expression" {
        return false;
    }
    let Some(args) = call.child_by_field_name("arguments") else {
        return false;
    };
    // Walk the builder chain below the body call. The last media type set
    // before the body decides; a header written on the way may replace it.
    let mut node = call
        .child_by_field_name("function")
        .filter(|f| f.kind() == "field_expression")
        .and_then(|f| f.child_by_field_name("value"));
    let mut rooted = false;
    for _ in 0..16 {
        // A builder held in a variable may have had its type set earlier.
        let Some(n) = node.filter(|n| n.kind() == "call_expression") else {
            return false;
        };
        let Some(func) = n.child_by_field_name("function") else {
            return false;
        };
        if func.kind() != "field_expression" {
            rooted = true;
            break;
        }
        let name = func
            .child_by_field_name("field")
            .and_then(|f| super::helpers::node_str(f, code));
        if name.is_some_and(|name| name.contains("header")) {
            return false;
        }
        if name == Some("content_type") {
            return n
                .child_by_field_name("arguments")
                .filter(|a| a.named_child_count() == 1)
                .and_then(|a| a.named_child(0))
                .and_then(|arg| literal_text(arg, code))
                .is_some_and(|t| non_html_media(&t));
        }
        node = func.child_by_field_name("value");
    }
    // Without a media type on the builder, JSON text does not start with
    // markup a browser would sniff as HTML.
    rooted
        && args.named_child_count() == 1
        && args
            .named_child(0)
            .and_then(|a| statement_value(a))
            .is_some_and(|a| serde_json_text(a, code))
}

fn non_html_media(media: &str) -> bool {
    let essence = media
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    essence == "application/json"
        || essence == "text/plain"
        || essence == "text/csv"
        || essence == "application/octet-stream"
}

/// `serde_json::to_string(..)` and friends, with `unwrap`, `expect`,
/// `unwrap_or_default` or `?` after them.
fn serde_json_text(mut n: Node, code: &[u8]) -> bool {
    for _ in 0..4 {
        match n.kind() {
            "try_expression" => match n.named_child(0) {
                Some(inner) => n = inner,
                None => return false,
            },
            "call_expression" => {
                let Some(func) = n.child_by_field_name("function") else {
                    return false;
                };
                match func.kind() {
                    "field_expression" => {
                        let name = func
                            .child_by_field_name("field")
                            .and_then(|f| super::helpers::node_str(f, code));
                        if !matches!(name, Some("unwrap" | "expect" | "unwrap_or_default")) {
                            return false;
                        }
                        match func.child_by_field_name("value") {
                            Some(inner) => n = inner,
                            None => return false,
                        }
                    }
                    "scoped_identifier" => {
                        return matches!(
                            super::helpers::node_str(func, code),
                            Some(
                                "serde_json::to_string"
                                    | "serde_json::to_string_pretty"
                                    | "serde_json::to_vec"
                                    | "serde_json::to_vec_pretty"
                            )
                        );
                    }
                    _ => return false,
                }
            }
            _ => return false,
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    fn renderer_templates(src: &str) -> Vec<HtmlTemplate> {
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_rust::LANGUAGE.into())
            .unwrap();
        let tree = parser.parse(src, None).unwrap();
        let cfg = crate::cfg::file::build_cfg(&tree, src.as_bytes(), "rust", "render.rs", None);
        cfg.bodies
            .iter()
            .flat_map(|body| body.graph.node_weights())
            .filter(|node| node.call.callee.as_deref() != Some("format"))
            .filter_map(|node| node.rust_html_template.as_deref().cloned())
            .collect()
    }

    #[test]
    fn html_text_encoder_records_context_specific_facts() {
        let fact = EscapeFact::html_text();
        assert!(fact.meets(Need::Lt));
        assert!(fact.meets(Need::Gt));
        assert!(!fact.meets(Need::Quote(b'\'')));
        assert!(!fact.meets(Need::Url(b'"')));
        assert!(!fact.meets(Need::ScriptString(b'"')));

        let src = r#"
            use html_escape as html;
            fn page(detail: &str) -> String {
                let escaped = html::encode_text(detail).to_string();
                let text = format!("<p>{}</p>", html::encode_text(detail));
                let other = format!("<p>{}</p>", project::encode_text(detail));
                format!("{}{}{}", escaped, text, other)
            }
        "#;
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_rust::LANGUAGE.into())
            .unwrap();
        let tree = parser.parse(src, None).unwrap();
        let cfg = crate::cfg::file::build_cfg(&tree, src.as_bytes(), "rust", "encoding.rs", None);
        let mut named = cfg
            .bodies
            .iter()
            .flat_map(|body| body.graph.node_weights())
            .filter_map(|info| info.taint.defines.as_deref().map(|name| (name, info)))
            .collect::<HashMap<_, _>>();
        let chain = named
            .remove("escaped")
            .unwrap()
            .rust_escape_chain
            .as_deref()
            .unwrap();
        assert_eq!(chain.hops, [html_text_escape()]);
        let wrapper = |name| {
            let info: &crate::cfg::NodeInfo = named[name];
            let hole = &info.rust_html_template.as_deref().unwrap().holes[0];
            match &hole.operand {
                HoleOperand::Value { wrapper, .. } => wrapper.clone(),
                _ => panic!("expected a wrapped value"),
            }
        };
        assert_eq!(wrapper("text"), Some(HoleWrapper::HtmlTextEncoder));
        assert_eq!(
            wrapper("other"),
            Some(HoleWrapper::Call("project::encode_text".into()))
        );
    }

    #[test]
    fn axum_tuple_sink_checks_only_the_html_body() {
        let src = r#"
            use axum::response::IntoResponse;
            fn html(title: &str, detail: &str) -> impl IntoResponse {
                return ([ ("x-title", title), ("Content-Type", "text/html; charset=utf-8") ],
                        format!("<p>{}</p>", detail)).into_response();
            }
            fn plain(detail: &str) -> impl IntoResponse {
                ([ ("content-type", "text/html"), ("content-type", "text/plain") ],
                    detail.to_owned()).into_response()
            }
        "#;
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter::Language::from(tree_sitter_rust::LANGUAGE))
            .unwrap();
        let tree = parser.parse(src, None).unwrap();
        let cfg = crate::cfg::file::build_cfg(&tree, src.as_bytes(), "rust", "response.rs", None);
        let sinks: Vec<_> = cfg
            .bodies
            .iter()
            .flat_map(|body| body.graph.node_weights())
            .filter(|info| {
                info.taint
                    .labels
                    .contains(&DataLabel::Sink(Cap::HTML_ESCAPE))
            })
            .collect();
        let [sink] = sinks.as_slice() else {
            panic!(
                "expected just the HTML response body sink, got {}",
                sinks.len()
            );
        };
        let operands = sink.call.sink_reaching_uses.as_ref().unwrap();
        assert!(operands.iter().any(|name| name == "detail"));
        assert!(!operands.iter().any(|name| name == "title"));
        assert!(sink.rust_html_template.is_some());
    }

    #[test]
    fn axum_tuple_preserves_the_sink_in_a_header_expression() {
        let src = r#"
            use axum::response::IntoResponse;
            fn status(result: std::io::Result<()>) -> &'static str {
                if result.is_ok() { "saved" } else { "unavailable" }
            }
            fn html(path: &str) -> impl IntoResponse {
                return ([ ("content-type", "text/html"),
                          ("x-status", status(std::fs::write(path, b""))) ], "done").into_response();
            }
        "#;
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_rust::LANGUAGE.into())
            .unwrap();
        let tree = parser.parse(src, None).unwrap();
        let cfg = crate::cfg::file::build_cfg(&tree, src.as_bytes(), "rust", "response.rs", None);
        assert!(
            cfg.bodies
                .iter()
                .flat_map(|body| body.graph.node_weights())
                .any(|info| {
                    info.kind == crate::cfg::StmtKind::Call
                        && info.taint.labels.contains(&DataLabel::Sink(Cap::FILE_IO))
                        && info
                            .call
                            .sink_reaching_uses
                            .as_ref()
                            .is_some_and(|uses| uses.iter().any(|name| name == "path"))
                })
        );
    }

    #[test]
    fn qualified_html_encoder_requires_an_external_type_namespace() {
        let src = r#"
            fn page(detail: &str) -> String {
                union html_escape { unused: u8 }
                impl html_escape {
                    fn encode_text(text: &str) -> String { text.to_owned() }
                }
                format!("<p>{}</p>", html_escape::encode_text(detail))
            }
        "#;
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_rust::LANGUAGE.into())
            .unwrap();
        let tree = parser.parse(src, None).unwrap();
        let cfg = crate::cfg::file::build_cfg(&tree, src.as_bytes(), "rust", "encoding.rs", None);
        let templates: Vec<_> = cfg
            .bodies
            .iter()
            .flat_map(|body| body.graph.node_weights())
            .filter_map(|info| info.rust_html_template.as_deref())
            .collect();
        assert!(!templates.is_empty());
        for template in templates {
            let [hole] = template.holes.as_slice() else {
                panic!("expected one template substitution");
            };
            assert_eq!(
                hole.operand,
                HoleOperand::Value {
                    root: "detail".to_owned(),
                    wrapper: Some(HoleWrapper::Call("html_escape::encode_text".to_owned())),
                }
            );
        }
    }

    #[test]
    fn local_renderer_maps_context_to_argument_position() {
        let templates = renderer_templates(
            r#"
            fn caption(_label: &str, url: String) -> String {
                format!("<a href='{url}'>caption</a>")
            }
            fn render(label: &str, url: String) -> String {
                let page = caption(label, url);
                page
            }
            "#,
        );
        assert_eq!(
            templates,
            [HtmlTemplate {
                is_renderer_result: true,
                holes: vec![TemplateHole {
                    operand: HoleOperand::Argument(1),
                    need: Need::Url(b'\''),
                }],
            }]
        );
    }

    #[test]
    fn local_renderer_literals_contribute_to_markup_context() {
        let templates = renderer_templates(
            r#"
            fn caption(label: &str) -> String {
                format!("{}{}{}", "<p title='", label, "'>caption</p>")
            }
            fn render(label: &str) -> String {
                let page = caption(label);
                page
            }
            "#,
        );
        assert_eq!(
            templates,
            [HtmlTemplate {
                is_renderer_result: true,
                holes: vec![TemplateHole {
                    operand: HoleOperand::Argument(0),
                    need: Need::Quote(b'\''),
                }],
            }]
        );
    }

    #[test]
    fn local_renderer_bounds_repeated_literal_expansion() {
        let literal = "a".repeat(16 * 1024);
        let repeated = "{0}".repeat(5);
        let src = format!(
            "fn caption(label: &str) -> String {{\
                format!(\"<p>{repeated}{{1}}</p>\", \"{literal}\", label)\
            }}\
            fn render(label: &str) -> String {{ let page = caption(label); page }}"
        );
        assert!(renderer_templates(&src).is_empty());
    }

    #[test]
    fn local_renderer_does_not_assume_arguments_leave_markup_unchanged() {
        let src = r#"
            fn caption(prefix: &str, label: &str) -> String {
                format!("<p>{prefix}{label}</span></p>")
            }
            fn render(label: &str) -> String {
                let prefix = "<span title='x'>";
                let page = caption(prefix, label);
                page
            }
        "#;
        assert!(renderer_templates(src).is_empty());
    }

    #[test]
    fn local_renderer_requires_known_binding_and_plain_string_display() {
        let renderer = r#"fn caption(label: &str) -> String { format!("<p>{label}</p>") }"#;
        let caller = "fn render(label: &str) -> String { let page = caption(label); page }";
        for src in [
            format!(
                "{renderer} fn render(label: &str) -> String {{\
                 let caption = |text: &str| text.to_owned(); let page = caption(label); page }}"
            ),
            format!(
                "{renderer} fn render(label: &str) {{\
                 struct caption<'a>(&'a str); let card = caption(label); let _ = card; }}"
            ),
            format!("{renderer} #[opaque_transform] {caller}"),
            format!("{renderer} {caller} type str = CustomDisplay;"),
            format!("{} {caller}", renderer.replace("{label}", "{label:?}")),
        ] {
            assert!(renderer_templates(&src).is_empty(), "{src}");
        }
    }

    fn need(template: &str) -> Option<Need> {
        let offset = template.find(HOLE)?;
        need_at(template, offset)
    }

    #[test]
    fn hole_needs_follow_markup_context() {
        assert_eq!(need("<p>\u{FFFF}</p>"), Some(Need::Lt));
        assert_eq!(need("<input value=\"\u{FFFF}\">"), Some(Need::Quote(b'"')));
        assert_eq!(need("<input value='\u{FFFF}'>"), Some(Need::Quote(b'\'')));
        assert_eq!(need("<input value=\u{FFFF}>"), Some(Need::Alphabet));
        assert_eq!(need("<a href='\u{FFFF}'>x</a>"), Some(Need::Url(b'\'')));
        assert_eq!(
            need("<a href='/u/\u{FFFF}'>x</a>"),
            Some(Need::Quote(b'\''))
        );
        assert_eq!(
            need("<b onclick=\"go('\u{FFFF}')\">x</b>"),
            Some(Need::Alphabet)
        );
        assert_eq!(
            need("<script>var n=\"\u{FFFF}\";</script>"),
            Some(Need::ScriptString(b'"'))
        );
        assert_eq!(
            need("<script>var n=\u{FFFF};</script>"),
            Some(Need::Alphabet)
        );
        assert_eq!(
            need("<style>p{color:\u{FFFF}}</style>"),
            Some(Need::Alphabet)
        );
        assert_eq!(need("<head><title>\u{FFFF}</title></head>"), Some(Need::Lt));
        assert_eq!(need("<p>a</p><!-- \u{FFFF} -->"), Some(Need::Gt));
        assert_eq!(need("<a href=\" \u{FFFF}\">x</a>"), Some(Need::Url(b'"')));
        assert_eq!(
            need("<iframe srcdoc=\"\u{FFFF}\"></iframe>"),
            Some(Need::Alphabet)
        );
        assert_eq!(need("{\"name\": \"\u{FFFF}\"}"), None);
        assert_eq!(need("Hello, \u{FFFF}!"), None);
    }

    fn replace(old: &str, new: &str) -> Hop {
        Hop::Replace {
            old: old.into(),
            new: new.into(),
        }
    }

    #[test]
    fn entity_chain_meets_text_and_quoted_attributes_only() {
        let fact = [
            replace("&", "&amp;"),
            replace("<", "&lt;"),
            replace(">", "&gt;"),
            replace("\"", "&quot;"),
            replace("'", "&#x27;"),
        ]
        .iter()
        .fold(EscapeFact::RAW, |f, h| f.apply(h));
        assert!(fact.meets(Need::Lt));
        assert!(fact.meets(Need::Quote(b'"')));
        assert!(fact.meets(Need::Quote(b'\'')));
        assert!(!fact.meets(Need::Url(b'"')));
        assert!(!fact.meets(Need::Alphabet));
    }

    #[test]
    fn stripping_angle_brackets_leaves_the_quote() {
        let fact = [replace("<", ""), replace(">", "")]
            .iter()
            .fold(EscapeFact::RAW, |f, h| f.apply(h));
        assert!(fact.meets(Need::Lt));
        assert!(!fact.meets(Need::Quote(b'"')));
    }

    #[test]
    fn javascript_string_escape_needs_backslashes_first() {
        let escaped = [
            replace("\\", "\\\\"),
            replace("\"", "\\\""),
            replace("<", "\\u003c"),
        ]
        .iter()
        .fold(EscapeFact::RAW, |f, h| f.apply(h));
        assert!(escaped.meets(Need::ScriptString(b'"')));
        assert!(!escaped.meets(Need::ScriptString(b'\'')));
        let late = [
            replace("\"", "\\\""),
            replace("\\", "\\\\"),
            replace("<", "\\u003c"),
        ]
        .iter()
        .fold(EscapeFact::RAW, |f, h| f.apply(h));
        assert!(!late.meets(Need::ScriptString(b'"')));
    }

    fn loop_push_cap(src: &str) -> Option<Cap> {
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_rust::LANGUAGE.into())
            .unwrap();
        let tree = parser.parse(src, None).unwrap();
        let at = src.find("out.push(c)").unwrap();
        let mut node = tree
            .root_node()
            .descendant_for_byte_range(at, at + "out.push(c)".len())
            .unwrap();
        while node.kind() != "call_expression" {
            node = node.parent().unwrap();
        }
        loop_escape_push_cap(node, src.as_bytes())
    }

    #[test]
    fn character_loop_escaper_needs_every_markup_character_and_an_empty_start() {
        let escaper = |start: &str, arms: &str| {
            format!(
                "fn f(s: &str) -> String {{\n    let mut out = {start};\n    for ch in s.chars() {{\n        match ch {{\n{arms}            c => out.push(c),\n        }}\n    }}\n    out\n}}\n"
            )
        };
        let all = "            '<' => out.push_str(\"&lt;\"),\n            '>' => out.push_str(\"&gt;\"),\n            '&' => out.push_str(\"&amp;\"),\n            '\"' | '\\'' => out.push_str(\"&#34;\"),\n";
        assert_eq!(
            loop_push_cap(&escaper("String::new()", all)),
            Some(Cap::HTML_ESCAPE)
        );
        assert_eq!(
            loop_push_cap(&escaper("String::with_capacity(s.len())", all)),
            Some(Cap::HTML_ESCAPE)
        );
        assert_eq!(loop_push_cap(&escaper("s.to_string()", all)), None);
        let no_quote = "            '<' => out.push_str(\"&lt;\"),\n            '>' => out.push_str(\"&gt;\"),\n            '&' => out.push_str(\"&amp;\"),\n";
        assert_eq!(loop_push_cap(&escaper("String::new()", no_quote)), None);
        let writes_markup = all.replace("&#34;", "\\\"");
        assert_eq!(
            loop_push_cap(&escaper("String::new()", &writes_markup)),
            None
        );
    }

    #[test]
    fn removing_a_backslash_escaped_quote_unpairs_the_backslash() {
        let fact = [
            replace("\\", "\\\\"),
            replace("\"", "\\\""),
            replace("\"", ""),
        ]
        .iter()
        .fold(EscapeFact::RAW, |f, h| f.apply(h));
        assert!(!fact.meets(Need::ScriptString(b'"')));
    }

    #[test]
    fn map_with_pass_through_default_keeps_unmapped_characters() {
        let hop = Hop::Map {
            mapped: bits("<>&\""),
            written: bits("&lt;gtamp;quo"),
            passed: 0,
            default_pass: true,
        };
        let fact = EscapeFact::RAW.apply(&hop);
        assert!(fact.meets(Need::Lt));
        assert!(fact.meets(Need::Quote(b'"')));
        assert!(!fact.meets(Need::Quote(b'\'')));
    }
}
