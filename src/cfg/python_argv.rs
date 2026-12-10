//! Argument vectors a Python function builds in place before it starts a
//! process: `argv = []`, then `argv.append(..)`, `argv.extend(..)`,
//! `argv.insert(..)` or `argv += [..]`, then `subprocess.run(argv)`.
//!
//! The shell-array gate in `literals::shell_args` reads the program and its
//! command flag from a list literal at the call. A list held in a local and
//! filled statement by statement has the same elements; this module replays
//! those statements so the same gate can read them. The replay gives up
//! (no match) when the list can change in a way it does not follow: another
//! binding of the name, any other use of it, a capture by a nested scope, or
//! a mutation inside a loop, `try` or `with` before the call.

use super::python_bindings::{BINDINGS, unparen};
use tree_sitter::Node;

/// Reconstructed values of a list are capped. More branches or elements than
/// this give no proof.
const MAX_STATES: usize = 8;
const MAX_ELEMENTS: usize = 32;
pub(super) const MAX_REFERENCES: usize = 64;
/// Nested conditionals deeper than this give no proof.
const MAX_DEPTH: usize = 16;

/// One element of a reconstructed list. `opaque` marks an unpacked iterable
/// of unknown length (`argv.extend(extra)`, `[*opts]`), which can stand for
/// any number of words.
#[derive(Clone, Copy)]
pub(in crate::cfg) struct ArgvElement<'t> {
    pub node: Node<'t>,
    pub opaque: bool,
}

/// A local list passed as the argument vector of a process API, with every
/// value it can hold at the call.
pub(in crate::cfg) struct BuiltArgv<'t> {
    pub position: usize,
    pub name: String,
    pub values: Vec<Vec<ArgvElement<'t>>>,
}

/// The positional index at which a process API reads its argument vector.
fn argv_position(callee: &str) -> Option<usize> {
    match callee {
        "subprocess.run"
        | "subprocess.call"
        | "subprocess.check_call"
        | "subprocess.check_output"
        | "subprocess.Popen" => Some(0),
        "os.execv" | "os.execve" | "os.execvp" | "os.execvpe" | "os.posix_spawn"
        | "os.posix_spawnp" => Some(1),
        "os.spawnv" | "os.spawnve" | "os.spawnvp" | "os.spawnvpe" => Some(2),
        _ => None,
    }
}

/// The argv position of `call` when its callee is a process API. A name
/// imported from `subprocess` or `os` resolves through the file's imports
/// when they are indexed; otherwise only the module-qualified spelling and
/// the bare `Popen` the other `Popen` gates accept are recognised.
fn call_argv_position(call: Node, code: &[u8]) -> Option<usize> {
    if call.kind() != "call" {
        return None;
    }
    let function = unparen(call.child_by_field_name("function")?);
    if !matches!(function.kind(), "identifier" | "attribute") {
        return None;
    }
    let text = function.utf8_text(code).ok()?;
    // Cheap rejection before any lookup: every API above ends in one of
    // these names.
    let leaf = text.rsplit('.').next()?;
    if !matches!(
        leaf,
        "run"
            | "call"
            | "check_call"
            | "check_output"
            | "Popen"
            | "execv"
            | "execve"
            | "execvp"
            | "execvpe"
            | "posix_spawn"
            | "posix_spawnp"
            | "spawnv"
            | "spawnve"
            | "spawnvp"
            | "spawnvpe"
    ) {
        return None;
    }
    let qualified = BINDINGS.with_borrow(|bindings| {
        bindings
            .as_ref()
            .and_then(|bindings| bindings.qualify_imported_alias(function, code))
    });
    match qualified {
        Some(path) => argv_position(&path),
        None if text == "Popen" => Some(0),
        None => argv_position(text),
    }
}

/// The argument node at the argv position (`args=` for `subprocess`).
fn argv_argument<'t>(call: Node<'t>, position: usize, code: &[u8]) -> Option<Node<'t>> {
    let args = call.child_by_field_name("arguments")?;
    if args.kind() != "argument_list" {
        return None;
    }
    let mut index = 0;
    let mut cursor = args.walk();
    for arg in args.named_children(&mut cursor).filter(|n| !n.is_extra()) {
        match arg.kind() {
            // A splat shifts every later position.
            "list_splat" => return None,
            "dictionary_splat" => {}
            "keyword_argument" => {
                if position == 0
                    && arg
                        .child_by_field_name("name")
                        .and_then(|n| n.utf8_text(code).ok())
                        == Some("args")
                {
                    return arg.child_by_field_name("value");
                }
            }
            _ => {
                if index == position {
                    return Some(arg);
                }
                index += 1;
            }
        }
    }
    None
}

/// How the function uses the list name at one occurrence.
enum Reference<'t> {
    /// `name = [..]`, the statement.
    Init(Node<'t>),
    /// `name.append(..)`, `name.extend(..)`, `name.insert(..)` or
    /// `name += ..`, the statement.
    Mutation(Node<'t>),
    /// The argument vector of a process API call, which reads the list.
    Argv,
}

fn classify_reference<'t>(ident: Node<'t>, code: &[u8]) -> Option<Reference<'t>> {
    let parent = ident.parent()?;
    match parent.kind() {
        "assignment"
            if parent.child_by_field_name("left") == Some(ident)
                && parent.child_by_field_name("type").is_none()
                && parent
                    .child_by_field_name("right")
                    .is_some_and(|right| right.kind() == "list") =>
        {
            let statement = parent.parent()?;
            (statement.kind() == "expression_statement").then_some(Reference::Init(statement))
        }
        "augmented_assignment"
            if parent.child_by_field_name("left") == Some(ident)
                && parent
                    .child_by_field_name("operator")
                    .and_then(|op| op.utf8_text(code).ok())
                    == Some("+=") =>
        {
            let statement = parent.parent()?;
            (statement.kind() == "expression_statement").then_some(Reference::Mutation(statement))
        }
        "attribute" if parent.child_by_field_name("object") == Some(ident) => {
            let method = parent
                .child_by_field_name("attribute")?
                .utf8_text(code)
                .ok()?;
            let call = parent.parent()?;
            if !matches!(method, "append" | "extend" | "insert")
                || call.kind() != "call"
                || call.child_by_field_name("function") != Some(parent)
            {
                return None;
            }
            let statement = call.parent()?;
            (statement.kind() == "expression_statement").then_some(Reference::Mutation(statement))
        }
        "argument_list" | "keyword_argument" => {
            let call = if parent.kind() == "keyword_argument" {
                parent.parent()?.parent()?
            } else {
                parent.parent()?
            };
            let position = call_argv_position(call, code)?;
            (argv_argument(call, position, code) == Some(ident)).then_some(Reference::Argv)
        }
        _ => None,
    }
}

/// Every variable occurrence of `name` under `node`, stopping past
/// [`MAX_REFERENCES`]. Attribute names (`self.argv`) and keyword names
/// (`f(argv=..)`) are not variables.
pub(super) fn collect_references<'t>(
    node: Node<'t>,
    name: &[u8],
    code: &[u8],
    out: &mut Vec<Node<'t>>,
) {
    let mut stack = vec![node];
    while let Some(node) = stack.pop() {
        if out.len() > MAX_REFERENCES {
            return;
        }
        if node.kind() == "identifier" {
            let field_name = node.parent().is_some_and(|parent| {
                (parent.kind() == "attribute"
                    && parent.child_by_field_name("attribute") == Some(node))
                    || (parent.kind() == "keyword_argument"
                        && parent.child_by_field_name("name") == Some(node))
            });
            if !field_name && code.get(node.byte_range()) == Some(name) {
                out.push(node);
            }
            continue;
        }
        let mut cursor = node.walk();
        let children: Vec<Node<'t>> = node.named_children(&mut cursor).collect();
        stack.extend(children.into_iter().rev());
    }
}

pub(super) fn is_nested_scope(node: Node) -> bool {
    matches!(
        node.kind(),
        "function_definition"
            | "lambda"
            | "class_definition"
            | "list_comprehension"
            | "set_comprehension"
            | "dictionary_comprehension"
            | "generator_expression"
            | "global_statement"
            | "nonlocal_statement"
    )
}

pub(super) fn contains(outer: Node, inner: Node) -> bool {
    outer.start_byte() <= inner.start_byte() && inner.end_byte() <= outer.end_byte()
}

fn flatten_literal<'t>(node: Node<'t>, out: &mut Vec<ArgvElement<'t>>) -> Option<()> {
    let node = unparen(node);
    if matches!(node.kind(), "list" | "tuple") {
        let mut cursor = node.walk();
        for item in node.named_children(&mut cursor).filter(|n| !n.is_extra()) {
            out.push(ArgvElement {
                node: item,
                opaque: item.kind() == "list_splat",
            });
        }
    } else {
        out.push(ArgvElement { node, opaque: true });
    }
    (out.len() <= MAX_ELEMENTS).then_some(())
}

/// The function whose own body holds `node`, with no nested scope (lambda,
/// comprehension, class body) in between.
pub(super) fn enclosing_function(node: Node) -> Option<Node> {
    for ancestor in std::iter::successors(node.parent(), |n| n.parent()) {
        if ancestor.kind() == "function_definition" {
            return Some(ancestor);
        }
        if is_nested_scope(ancestor) {
            return None;
        }
    }
    None
}

/// Apply one mutation statement to every reconstructed value.
fn apply<'t>(statement: Node<'t>, values: &mut [Vec<ArgvElement<'t>>], code: &[u8]) -> Option<()> {
    let expression = statement.named_child(0)?;
    if expression.kind() == "augmented_assignment" {
        let right = expression.child_by_field_name("right")?;
        for value in values.iter_mut() {
            flatten_literal(right, value)?;
        }
        return Some(());
    }
    let method = expression
        .child_by_field_name("function")?
        .child_by_field_name("attribute")?
        .utf8_text(code)
        .ok()?;
    let args = expression.child_by_field_name("arguments")?;
    let mut cursor = args.walk();
    let args: Vec<Node> = args
        .named_children(&mut cursor)
        .filter(|n| !n.is_extra())
        .collect();
    if args.iter().any(|arg| {
        matches!(
            arg.kind(),
            "list_splat" | "dictionary_splat" | "keyword_argument"
        )
    }) {
        return None;
    }
    match (method, args.as_slice()) {
        ("append", [item]) => {
            for value in values.iter_mut() {
                value.push(ArgvElement {
                    node: *item,
                    opaque: false,
                });
                if value.len() > MAX_ELEMENTS {
                    return None;
                }
            }
        }
        ("extend", [items]) => {
            for value in values.iter_mut() {
                flatten_literal(*items, value)?;
            }
        }
        ("insert", [index, item]) => {
            let index = unparen(*index);
            if !matches!(index.kind(), "integer" | "unary_operator") {
                return None;
            }
            let index: isize = index.utf8_text(code).ok()?.parse().ok()?;
            for value in values.iter_mut() {
                // An unpacked iterable hides where an index lands.
                if value.iter().any(|e| e.opaque) {
                    return None;
                }
                let len = value.len() as isize;
                let at = if index < 0 {
                    (len + index).max(0)
                } else {
                    index.min(len)
                };
                value.insert(
                    at as usize,
                    ArgvElement {
                        node: *item,
                        opaque: false,
                    },
                );
                if value.len() > MAX_ELEMENTS {
                    return None;
                }
            }
        }
        _ => return None,
    }
    Some(())
}

struct Replay<'a, 't> {
    mutations: &'a [Node<'t>],
    call: Node<'t>,
    code: &'a [u8],
}

impl<'t> Replay<'_, 't> {
    fn mutates(&self, node: Node) -> bool {
        self.mutations.iter().any(|m| contains(node, *m))
    }

    /// Run the statements of a suite from `first` on. `Some(true)` when the
    /// call was reached (the values are then those at the call), `Some(false)`
    /// when the suite ended first, `None` when no proof is possible.
    fn suite(
        &self,
        first: Option<Node<'t>>,
        values: &mut Vec<Vec<ArgvElement<'t>>>,
        depth: usize,
    ) -> Option<bool> {
        if depth > MAX_DEPTH {
            return None;
        }
        let mut next = first;
        while let Some(statement) = next {
            next = statement.next_named_sibling();
            if statement.is_extra() {
                continue;
            }
            if contains(statement, self.call) {
                if !self.mutates(statement) {
                    return Some(true);
                }
                // The call sits in one branch of a conditional whose
                // branches also fill the list.
                if statement.kind() != "if_statement" {
                    return None;
                }
                let condition = statement.child_by_field_name("condition")?;
                if self.mutates(condition) {
                    return None;
                }
                let branch = branches(statement)
                    .into_iter()
                    .find(|branch| contains(*branch, self.call))?;
                return self.suite(branch.named_child(0), values, depth + 1);
            }
            if !self.mutates(statement) {
                continue;
            }
            match statement.kind() {
                "expression_statement" if self.mutations.contains(&statement) => {
                    apply(statement, values, self.code)?;
                }
                "if_statement" => {
                    let has_else = statement
                        .children_by_field_name("alternative", &mut statement.walk())
                        .any(|alt| alt.kind() == "else_clause");
                    let mut merged = if has_else { Vec::new() } else { values.clone() };
                    for branch in branches(statement) {
                        let mut branch_values = values.clone();
                        if self.suite(branch.named_child(0), &mut branch_values, depth + 1)? {
                            return None;
                        }
                        // A branch that leaves the suite never reaches the call.
                        if leaves_suite(branch, depth + 1) {
                            continue;
                        }
                        merged.extend(branch_values);
                        if merged.len() > MAX_STATES {
                            return None;
                        }
                    }
                    *values = merged;
                }
                _ => return None,
            }
        }
        Some(false)
    }
}

/// The suites of an `if` statement: its body, each `elif` body and the
/// `else` body.
fn branches(statement: Node) -> Vec<Node> {
    let mut out = Vec::new();
    if let Some(body) = statement.child_by_field_name("consequence") {
        out.push(body);
    }
    let mut cursor = statement.walk();
    for alternative in statement.children_by_field_name("alternative", &mut cursor) {
        let body = match alternative.kind() {
            "elif_clause" => alternative.child_by_field_name("consequence"),
            _ => alternative.child_by_field_name("body"),
        };
        out.extend(body);
    }
    out
}

/// Whether a suite ends by leaving it: its last statement returns, raises,
/// breaks or continues, or is an `if` with an `else` whose every branch
/// leaves.
fn leaves_suite(suite: Node, depth: usize) -> bool {
    let mut cursor = suite.walk();
    suite
        .named_children(&mut cursor)
        .filter(|n| !n.is_extra())
        .last()
        .is_some_and(|last| match last.kind() {
            "return_statement" | "raise_statement" | "break_statement" | "continue_statement" => {
                true
            }
            "if_statement" if depth < MAX_DEPTH => {
                last.children_by_field_name("alternative", &mut last.walk())
                    .any(|alt| alt.kind() == "else_clause")
                    && branches(last)
                        .into_iter()
                        .all(|branch| leaves_suite(branch, depth + 1))
            }
            _ => false,
        })
}

/// The local list a process API call takes as its argument vector, with the
/// values it can hold there. `None` unless the list is created by one
/// `name = [..]` statement in the enclosing function that precedes the call
/// in an enclosing suite, and every other use of the name is a mutation
/// statement this replay follows or the argv of a process call.
pub(in crate::cfg) fn built_argv<'t>(call: Node<'t>, code: &[u8]) -> Option<BuiltArgv<'t>> {
    let position = call_argv_position(call, code)?;
    let argument = unparen(argv_argument(call, position, code)?);
    if argument.kind() != "identifier" {
        return None;
    }
    let name = argument.utf8_text(code).ok()?;
    let function = enclosing_function(call)?;
    // Python normalizes identifiers; another spelling could name this list.
    if !function.utf8_text(code).ok()?.is_ascii() {
        return None;
    }
    let body = function.child_by_field_name("body")?;
    let mut references = Vec::new();
    collect_references(body, name.as_bytes(), code, &mut references);
    if references.len() > MAX_REFERENCES {
        return None;
    }
    let mut init = None;
    let mut mutations = Vec::new();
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
            Reference::Mutation(statement) => mutations.push(statement),
            Reference::Argv => {}
        }
    }
    let init = init?;
    let suite = init.parent()?;
    if suite.kind() != "block" || !contains(suite, call) || init.end_byte() > call.start_byte() {
        return None;
    }
    // Every mutation must come after the list is created.
    if mutations.iter().any(|m| m.start_byte() < init.end_byte()) {
        return None;
    }
    let assignment = init.named_child(0)?;
    let mut first = Vec::new();
    flatten_literal(assignment.child_by_field_name("right")?, &mut first)?;
    let mut values = vec![first];
    let replay = Replay {
        mutations: &mutations,
        call,
        code,
    };
    if !replay.suite(init.next_named_sibling(), &mut values, 0)? {
        return None;
    }
    Some(BuiltArgv {
        position,
        name: name.to_owned(),
        values,
    })
}
