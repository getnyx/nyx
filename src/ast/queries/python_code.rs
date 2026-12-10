//! Constant-payload proof for the Python code execution, command execution
//! and deserialization pattern rules.
//!
//! A match is dropped only when every argument that decides what runs or
//! what is deserialized is proven to be a value spelled in the program:
//! literals, f-strings and operators over such values, reads of fresh local
//! containers and config parsers that were only given such values, pure
//! transforms of them, and same-file helpers that return them on every path.
//! Names are followed through the bindings index and, when the caller has
//! the function's SSA form, through every definition that reaches the call
//! once constant branches are folded.  A parameter, a global, an attribute,
//! an unknown call or anything read at run time is no proof.

use super::literals::is_literal_or_named_scalar;
use crate::cfg::Cfg;
use crate::cfg::python_bindings::{PythonBindings, unparen};
use crate::labels::DataLabel;
use crate::ssa::{SsaBody, SsaOp, SsaValue};
use smallvec::SmallVec;
use std::cell::{Cell, RefCell};
use std::collections::{BTreeSet, HashSet};
use tree_sitter::Node;

/// Pattern rules whose match this proof can drop.
pub(crate) fn is_payload_rule(rule: &str) -> bool {
    matches!(
        rule,
        "py.code_exec.eval"
            | "py.code_exec.exec"
            | "py.cmdi.os_system"
            | "py.cmdi.os_popen"
            | "py.cmdi.subprocess_shell"
            | "py.deser.pickle_loads"
            | "py.deser.yaml_load"
    )
}

/// The SSA form of the function that contains the matched call.
pub(crate) struct SsaSite<'a, 't> {
    pub cfg: &'a Cfg,
    /// Lowered without copy propagation, so a value read by a name still
    /// carries that name, with constant branches folded on proven values.
    pub ssa: &'a SsaBody,
    pub root: Node<'t>,
    /// Values read by the CFG node of the call.
    pub reads: Vec<SsaValue>,
}

/// Whether the arguments of `call` that decide what the rule's sink runs or
/// decodes are all constant.
pub(crate) fn payload_is_constant(
    rule: &str,
    call: Node,
    code: &[u8],
    bindings: &PythonBindings,
    site: Option<&SsaSite>,
) -> bool {
    let Some(payload) = payload_arguments(rule, call, code) else {
        return false;
    };
    // Bound total work, including repeated reads of a shared assignment.
    let proof = ConstantProof {
        code,
        bindings,
        no_names: HashSet::new(),
        remaining: Cell::new(128),
        site,
        visited: RefCell::new(BTreeSet::new()),
    };
    let reads = site.map_or(&[][..], |site| site.reads.as_slice());
    !payload.is_empty()
        && payload
            .into_iter()
            .all(|value| proof.value_is_constant(value, reads))
}

/// Keyword arguments of `subprocess` calls that do not change which program
/// runs, what it reads or where.
const SUBPROCESS_OUTPUT_KEYWORDS: &[&str] = &[
    "shell",
    "capture_output",
    "check",
    "text",
    "universal_newlines",
    "encoding",
    "errors",
    "timeout",
    "stdout",
    "stderr",
    "bufsize",
    "close_fds",
];

/// The argument values the rule's sink acts on.  `None` for a splat or a
/// call shape the rule does not describe.
fn payload_arguments<'t>(rule: &str, call: Node<'t>, code: &[u8]) -> Option<Vec<Node<'t>>> {
    let args = call
        .child_by_field_name("arguments")
        .filter(|args| args.kind() == "argument_list" && !args.has_error())?;
    let mut positional = Vec::new();
    let mut keywords = Vec::new();
    let mut cursor = args.walk();
    for arg in args
        .named_children(&mut cursor)
        .filter(|arg| !arg.is_extra())
    {
        match arg.kind() {
            "keyword_argument" => keywords.push((
                arg.child_by_field_name("name")?.utf8_text(code).ok()?,
                arg.child_by_field_name("value")?,
            )),
            "list_splat" | "dictionary_splat" | "parenthesized_list_splat" => return None,
            _ => positional.push(arg),
        }
    }
    let named = |name: &str| {
        positional.first().copied().or_else(|| {
            keywords
                .iter()
                .find(|(keyword, _)| *keyword == name)
                .map(|(_, value)| *value)
        })
    };
    match rule {
        // `pickle.load` reads a file, whose bytes no argument fixes.
        "py.deser.pickle_loads" => {
            let leaf = call
                .child_by_field_name("function")?
                .child_by_field_name("attribute")?;
            (leaf.utf8_text(code).ok()? == "loads")
                .then(|| named("data"))
                .flatten()
                .map(|data| vec![data])
        }
        "py.deser.yaml_load" => named("stream").map(|stream| vec![stream]),
        "py.cmdi.subprocess_shell" => Some(
            positional
                .iter()
                .copied()
                .chain(
                    keywords
                        .iter()
                        .filter(|(name, _)| !SUBPROCESS_OUTPUT_KEYWORDS.contains(name))
                        .map(|(_, value)| *value),
                )
                .collect(),
        ),
        _ => Some(
            positional
                .iter()
                .copied()
                .chain(keywords.iter().map(|(_, value)| *value))
                .collect(),
        ),
    }
}

/// Standard library transforms whose result depends only on their
/// arguments.
const PURE_FUNCTIONS: &[&str] = &[
    "base64.b64encode",
    "base64.b64decode",
    "base64.urlsafe_b64encode",
    "base64.urlsafe_b64decode",
    "base64.standard_b64encode",
    "base64.standard_b64decode",
    "base64.b32encode",
    "base64.b32decode",
    "base64.b16encode",
    "base64.b16decode",
];

/// Methods of the built-in `str` and `bytes` types that return a value
/// computed from the receiver and their arguments.
const PURE_TEXT_METHODS: &[&str] = &[
    "encode", "decode", "strip", "lstrip", "rstrip", "lower", "upper", "replace",
];

struct ConstantProof<'code, 'site, 't> {
    code: &'code [u8],
    bindings: &'code PythonBindings,
    no_names: HashSet<String>,
    remaining: Cell<u8>,
    site: Option<&'site SsaSite<'site, 't>>,
    /// SSA values whose definitions are being or have been proven.  A loop
    /// reaching its own phi again adds no new definition.
    visited: RefCell<BTreeSet<SsaValue>>,
}

impl ConstantProof<'_, '_, '_> {
    fn take_step(&self) -> Option<()> {
        self.remaining.set(self.remaining.get().checked_sub(1)?);
        Some(())
    }

    /// `reads` are the SSA values the statement around `expr` reads; empty
    /// when names can only be followed through the bindings index.
    fn value_is_constant(&self, expr: Node, reads: &[SsaValue]) -> bool {
        if self.take_step().is_none() {
            return false;
        }
        let expr = unparen(expr);
        let recurse = |node| self.value_is_constant(node, reads);
        match expr.kind() {
            "identifier" => {
                self.bindings
                    .constant_candidate(expr, self.code)
                    .is_some_and(|value| self.value_is_constant(value, &[]))
                    || self
                        .bindings
                        .updating_statement(expr, self.code)
                        .is_some_and(|statement| self.update_is_constant(statement, &[]))
                    || self.reaching_values_are_constant(expr, reads)
            }
            "subscript" => {
                crate::cfg::python_constant_collection_read(expr, self.code, self.bindings)
                    || self.index_is_constant(expr, reads)
            }
            "call" => self.call_is_constant(expr, reads),
            "conditional_expression" => {
                let mut cursor = expr.walk();
                let mut children = expr
                    .named_children(&mut cursor)
                    .filter(|node| !node.is_extra());
                let (Some(yes), Some(condition), Some(no)) =
                    (children.next(), children.next(), children.next())
                else {
                    return false;
                };
                // A condition that cannot be decided still only picks one of
                // the two arms.
                match self.condition(condition) {
                    Some(test) => recurse(if test { yes } else { no }),
                    None => recurse(yes) && recurse(no),
                }
            }
            "binary_operator" | "concatenated_string" => {
                let mut cursor = expr.walk();
                expr.named_children(&mut cursor)
                    .filter(|child| !child.is_extra())
                    .all(recurse)
            }
            "unary_operator" => expr.child_by_field_name("argument").is_some_and(recurse),
            "string" => {
                let mut cursor = expr.walk();
                expr.named_children(&mut cursor)
                    .filter(|child| child.kind() == "interpolation")
                    .all(|interpolation| {
                        interpolation
                            .child_by_field_name("expression")
                            .is_some_and(recurse)
                            && !interpolation
                                .child_by_field_name("format_specifier")
                                .is_some_and(|specifier| specifier.named_child_count() > 0)
                    })
            }
            _ => is_literal_or_named_scalar(expr, self.code, &self.no_names),
        }
    }

    /// `name op= value` over a constant earlier value of the name.
    fn update_is_constant(&self, statement: Node, reads: &[SsaValue]) -> bool {
        let (Some(target), Some(value)) = (
            statement.child_by_field_name("left"),
            statement.child_by_field_name("right"),
        ) else {
            return false;
        };
        target.kind() == "identifier"
            && self.value_is_constant(target, reads)
            && self.value_is_constant(value, reads)
    }

    /// Indexing or slicing a constant string, bytes or number with constant
    /// positions.
    fn index_is_constant(&self, expr: Node, reads: &[SsaValue]) -> bool {
        let Some(value) = expr.child_by_field_name("value") else {
            return false;
        };
        let mut cursor = expr.walk();
        let positions: SmallVec<[Node; 2]> = expr
            .children_by_field_name("subscript", &mut cursor)
            .collect();
        !positions.is_empty()
            && positions.into_iter().all(|position| {
                if position.kind() == "slice" {
                    let mut cursor = position.walk();
                    position
                        .named_children(&mut cursor)
                        .filter(|part| !part.is_extra())
                        .all(|part| self.value_is_constant(part, reads))
                } else {
                    self.value_is_constant(position, reads)
                }
            })
            && self.value_is_constant(value, reads)
    }

    fn call_is_constant(&self, call: Node, reads: &[SsaValue]) -> bool {
        let Some(function) = call.child_by_field_name("function").map(unparen) else {
            return false;
        };
        if let Some(stored) = crate::cfg::python_config_stored_value(call, self.code, self.bindings)
        {
            return self.value_is_constant(stored, &[]);
        }
        if function.kind() == "identifier"
            && let Some(helper) = self.bindings.module_function(function, self.code)
        {
            return self.helper_returns_constant(helper);
        }
        let Some(args) = call
            .child_by_field_name("arguments")
            .filter(|args| args.kind() == "argument_list" && !args.has_error())
        else {
            return false;
        };
        let args_are_constant = || {
            let mut cursor = args.walk();
            args.named_children(&mut cursor)
                .filter(|arg| !arg.is_extra())
                .all(|arg| match arg.kind() {
                    "keyword_argument" => arg
                        .child_by_field_name("value")
                        .is_some_and(|value| self.value_is_constant(value, reads)),
                    _ => self.value_is_constant(arg, reads),
                })
        };
        if let Some(path) = self.bindings.qualify_imported_alias(function, self.code) {
            let leaf = path.rsplit('.').next().unwrap_or(&path);
            return PURE_FUNCTIONS.contains(&path.as_str())
                && !self.bindings.attributes_may_be_written(&[leaf, "base64"])
                && args_are_constant();
        }
        if function.kind() != "attribute" {
            return false;
        }
        // Every constant is a built-in str, bytes, number, bool or None,
        // whose methods a program cannot replace.
        let (Some(receiver), Some(method)) = (
            function.child_by_field_name("object"),
            function.child_by_field_name("attribute"),
        ) else {
            return false;
        };
        method
            .utf8_text(self.code)
            .is_ok_and(|name| PURE_TEXT_METHODS.contains(&name))
            && self.value_is_constant(receiver, reads)
            && args_are_constant()
    }

    /// A plain module-level `def` that returns a constant on every path.
    /// Falling off the end returns `None`.  Coroutines and generators
    /// return other objects.
    fn helper_returns_constant(&self, helper: Node) -> bool {
        let Some(body) = helper.child_by_field_name("body") else {
            return false;
        };
        if helper.child(0).is_some_and(|token| token.kind() == "async") {
            return false;
        }
        let mut returns = Vec::new();
        let mut stack = vec![body];
        while let Some(node) = stack.pop() {
            match node.kind() {
                "function_definition" | "lambda" | "class_definition" => continue,
                "yield" | "await" => return false,
                "return_statement" => returns.push(node),
                _ => {}
            }
            let mut cursor = node.walk();
            stack.extend(node.named_children(&mut cursor));
        }
        returns.into_iter().all(|statement| {
            let mut cursor = statement.walk();
            let mut values = statement
                .named_children(&mut cursor)
                .filter(|node| !node.is_extra());
            match (values.next(), values.next()) {
                (None, _) => true,
                (Some(value), None) => self.value_is_constant(value, &[]),
                _ => false,
            }
        })
    }

    /// Every SSA definition of the name that reaches the reading statement
    /// assigns a constant.  Only for a function local whose writes the
    /// control flow graph sees (see `PythonBindings::local_writes_visible`).
    fn reaching_values_are_constant(&self, identifier: Node, reads: &[SsaValue]) -> bool {
        let Some(site) = self.site else {
            return false;
        };
        if reads.is_empty() || !self.bindings.local_writes_visible(identifier, self.code) {
            return false;
        }
        let Ok(name) = identifier.utf8_text(self.code) else {
            return false;
        };
        let held: SmallVec<[SsaValue; 2]> = reads
            .iter()
            .copied()
            .filter(|value| {
                site.ssa
                    .value_defs
                    .get(value.0 as usize)
                    .and_then(|def| def.var_name.as_deref())
                    == Some(name)
            })
            .collect();
        !held.is_empty()
            && held
                .into_iter()
                .all(|value| self.definition_is_constant(site, value))
    }

    fn definition_is_constant(&self, site: &SsaSite, value: SsaValue) -> bool {
        if self.take_step().is_none() {
            return false;
        }
        if !self.visited.borrow_mut().insert(value) {
            return true;
        }
        let Some(inst) = crate::cfg_analysis::guards::find_inst(site.ssa, value) else {
            return false;
        };
        match &inst.op {
            SsaOp::Phi(operands) => {
                !operands.is_empty()
                    && operands
                        .iter()
                        .all(|(_, operand)| self.definition_is_constant(site, *operand))
            }
            SsaOp::Assign(_) | SsaOp::Const(_) | SsaOp::Call { .. } => {
                let (Some(name), Some(info)) = (
                    inst.var_name.as_deref(),
                    site.cfg.node_weight(inst.cfg_node),
                ) else {
                    return false;
                };
                if info
                    .taint
                    .labels
                    .iter()
                    .any(|label| matches!(label, DataLabel::Source(_)))
                {
                    return false;
                }
                let Some(statement) = defining_statement(site.root, info.ast.span, name, self.code)
                else {
                    return false;
                };
                let reads = crate::cfg_analysis::go_values::operands(inst);
                if statement.kind() == "augmented_assignment" {
                    self.update_is_constant(statement, &reads)
                } else {
                    statement
                        .child_by_field_name("right")
                        .is_some_and(|value| self.value_is_constant(value, &reads))
                }
            }
            _ => false,
        }
    }

    fn condition(&self, expr: Node) -> Option<bool> {
        self.take_step()?;
        let expr = unparen(expr);
        match expr.kind() {
            "true" => Some(true),
            "false" | "none" => Some(false),
            "identifier" => self.condition(self.bindings.constant_candidate(expr, self.code)?),
            "comparison_operator" => {
                let mut cursor = expr.walk();
                let mut operands = expr
                    .named_children(&mut cursor)
                    .filter(|child| !child.is_extra());
                let left = self.integer(operands.next()?)?;
                let right = self.integer(operands.next()?)?;
                if operands.next().is_some() {
                    return None;
                }
                match expr.child_by_field_name("operators")?.kind() {
                    "==" => Some(left == right),
                    "!=" => Some(left != right),
                    "<" => Some(left < right),
                    "<=" => Some(left <= right),
                    ">" => Some(left > right),
                    ">=" => Some(left >= right),
                    _ => None,
                }
            }
            _ => self.integer(expr).map(|value| value != 0),
        }
    }

    fn integer(&self, expr: Node) -> Option<i64> {
        self.take_step()?;
        let expr = unparen(expr);
        match expr.kind() {
            "integer" => expr.utf8_text(self.code).ok()?.parse().ok(),
            "identifier" => self.integer(self.bindings.constant_candidate(expr, self.code)?),
            "unary_operator" if expr.child_by_field_name("operator")?.kind() == "-" => self
                .integer(expr.child_by_field_name("argument")?)?
                .checked_neg(),
            "binary_operator" => {
                let lhs = self.integer(expr.child_by_field_name("left")?)?;
                let rhs = self.integer(expr.child_by_field_name("right")?)?;
                match expr.child_by_field_name("operator")?.kind() {
                    "+" => lhs.checked_add(rhs),
                    "-" => lhs.checked_sub(rhs),
                    "*" => lhs.checked_mul(rhs),
                    // Python division and modulo differ from Rust's integer operations.
                    _ => None,
                }
            }
            _ => None,
        }
    }
}

/// The statement that binds `name` at a definition node spanning `span`:
/// the one `name = value` or `name op= value` inside it, not looking into
/// nested suites or scopes, or else the assignment whose value the span
/// lies in.  `None` when there is none or more than one.
fn defining_statement<'t>(
    root: Node<'t>,
    (start, end): (usize, usize),
    name: &str,
    code: &[u8],
) -> Option<Node<'t>> {
    if start >= end || end > code.len() {
        return None;
    }
    let binds = |node: Node| {
        matches!(node.kind(), "assignment" | "augmented_assignment")
            && node
                .child_by_field_name("left")
                .is_some_and(|left| left.kind() == "identifier" && left.utf8_text(code) == Ok(name))
    };
    let boundary = |node: Node| {
        matches!(
            node.kind(),
            "block"
                | "module"
                | "function_definition"
                | "lambda"
                | "class_definition"
                | "list_comprehension"
                | "dictionary_comprehension"
                | "set_comprehension"
                | "generator_expression"
        )
    };
    let node = root.descendant_for_byte_range(start, end)?;
    let mut found = None;
    let mut stack = vec![node];
    while let Some(current) = stack.pop() {
        if binds(current) && found.replace(current).is_some() {
            return None;
        }
        if boundary(current) {
            continue;
        }
        let mut cursor = current.walk();
        stack.extend(current.named_children(&mut cursor));
    }
    found.or_else(|| {
        std::iter::successors(node.parent(), |node| node.parent())
            .take_while(|node| !boundary(*node) && node.kind() != "expression_statement")
            .find(|node| binds(*node))
    })
}
