//! What a Go variable holds, read from its SSA definitions and the syntax of
//! each defining statement.  SSA picks the definitions that reach a read
//! (after constant branches are folded); the syntax tree says what each one
//! assigns.  A variable followed must have no write the SSA form misses
//! (`crate::labels::go_local_writes_visible`).

use super::guards::{find_inst, node_introduces_untrusted_data};
use crate::cfg::{BodyCfg, Cfg, CondArith, StmtKind};
use crate::ssa::ir::Terminator;
use crate::ssa::{SsaBody, SsaInst, SsaOp, SsaValue};
use petgraph::graph::NodeIndex;
use std::collections::HashSet;
use tree_sitter::Node;

/// Reads what a Go statement binds a name to, resolving the identifiers it
/// reads through `resolve`, as `crate::labels::go_binding_is_own_executable`
/// does.
pub(crate) type BindingCheck = fn(Node, &str, &[u8], &mut dyn FnMut(Node) -> bool) -> bool;

/// SSA values an instruction reads: call arguments and receiver, or the
/// operands of an assignment.
pub(crate) fn operands(inst: &SsaInst) -> Vec<SsaValue> {
    match &inst.op {
        SsaOp::Call { args, receiver, .. } => args
            .iter()
            .flatten()
            .copied()
            .chain(receiver.iter().copied())
            .collect(),
        SsaOp::Assign(vals) => vals.to_vec(),
        _ => Vec::new(),
    }
}

/// Decides whether a Go identifier holds a value `binding` accepts on every
/// SSA definition that reaches it.
pub(crate) struct Bindings<'a, 't> {
    pub cfg: &'a Cfg,
    pub ssa: &'a SsaBody,
    pub root: Node<'t>,
    pub code: &'a [u8],
    pub binding: BindingCheck,
}

impl<'t> Bindings<'_, 't> {
    /// Whether every value among `operands` that holds the name `ident`
    /// reads is accepted.  `false` when none holds that name, or when the
    /// variable can change where its SSA definitions do not show.
    pub(crate) fn ident_holds(
        &self,
        operands: &[SsaValue],
        ident: Node,
        visited: &mut HashSet<SsaValue>,
        depth: usize,
    ) -> bool {
        // Only `go_expr_is_literal_string` hands over a field read.
        if ident.kind() == "selector_expression" {
            return field_holds_literal(ident, self.code);
        }
        let Ok(name) = ident.utf8_text(self.code) else {
            return false;
        };
        if !crate::labels::go_local_writes_visible(ident, self.code) {
            return false;
        }
        let held: Vec<SsaValue> = operands
            .iter()
            .copied()
            .filter(|v| {
                self.ssa
                    .value_defs
                    .get(v.0 as usize)
                    .and_then(|d| d.var_name.as_deref())
                    == Some(name)
            })
            .collect();
        !held.is_empty()
            && held
                .into_iter()
                .all(|v| self.value_holds(v, visited, depth))
    }

    fn value_holds(&self, v: SsaValue, visited: &mut HashSet<SsaValue>, depth: usize) -> bool {
        if depth > 8 {
            return false;
        }
        if !visited.insert(v) {
            return true;
        }
        let Some(inst) = find_inst(self.ssa, v) else {
            return false;
        };
        match &inst.op {
            SsaOp::Phi(ops) => ops
                .iter()
                .all(|(_, o)| self.value_holds(*o, visited, depth + 1)),
            SsaOp::Call { .. } | SsaOp::Assign(_) | SsaOp::Const(_) => {
                let Some(name) = inst.var_name.as_deref() else {
                    return false;
                };
                let Some(info) = self.cfg.node_weight(inst.cfg_node) else {
                    return false;
                };
                if node_introduces_untrusted_data(info) {
                    return false;
                }
                let Some(stmt) = self.binding_statement(info.ast.span) else {
                    return false;
                };
                let operands = operands(inst);
                (self.binding)(stmt, name, self.code, &mut |ident| {
                    self.ident_holds(&operands, ident, visited, depth + 1)
                })
            }
            _ => false,
        }
    }

    /// The `:=`, `=` or `var` statement a definition node spans, not looking
    /// into nested blocks or function literals.  `None` unless there is
    /// exactly one, so a node spanning two assignments is not read as either.
    fn binding_statement(&self, (start, end): (usize, usize)) -> Option<Node<'t>> {
        if start >= end || end > self.code.len() {
            return None;
        }
        let mut found = None;
        let mut stack = vec![self.root.descendant_for_byte_range(start, end)?];
        while let Some(node) = stack.pop() {
            match node.kind() {
                "short_var_declaration" | "assignment_statement" | "var_declaration" => {
                    if found.replace(node).is_some() {
                        return None;
                    }
                }
                "func_literal" | "block" => {}
                _ => {
                    let mut cursor = node.walk();
                    stack.extend(node.named_children(&mut cursor));
                }
            }
        }
        found
    }
}

/// SSA of `body` with constant branches folded and no copy propagation or
/// dead code removal, so the value an identifier reads still carries that
/// identifier's name.  After copy propagation `alias := cmd` would hand
/// `cmd`'s value to every read of `alias`, and a name lookup could pick the
/// value of another variable.
pub(crate) fn lower_unpropagated(body: &BodyCfg) -> Option<SsaBody> {
    let mut ssa = crate::ssa::lower_to_ssa_with_params(
        &body.graph,
        body.entry,
        body.meta.name.as_deref(),
        body.meta.parent_body_id.is_none(),
        &body.meta.params,
    )
    .ok()?;
    let cp = crate::ssa::const_prop::const_propagate(&ssa);
    crate::ssa::const_prop::apply_const_prop(&mut ssa, &cp);
    crate::ssa::const_prop::fold_constant_branches(&mut ssa, &body.graph, &cp.values);
    Some(ssa)
}

/// Whether each of the Go expressions `exprs`, read at the CFG node `node`,
/// can only be a string spelled by literals in the code
/// (`crate::labels::go_expr_is_literal_string`): every identifier it reads
/// holds such a string on each SSA definition reaching the node.  `ssa` must
/// come from [`lower_unpropagated`]: the identifiers are matched by name to
/// the values the node's instructions read, so one SSA lowering dropped
/// fails.  A body where a branch was folded on a variable's value fails as
/// well: the fold trusts that value, and nothing here proves it.
pub(crate) fn literal_strings_at(
    cfg: &Cfg,
    ssa: &SsaBody,
    node: NodeIndex,
    root: Node,
    code: &[u8],
    exprs: &[Node],
) -> bool {
    if exprs.is_empty() || !branches_folded_on_literals_only(cfg, ssa) {
        return false;
    }
    let operands: Vec<SsaValue> = ssa
        .blocks
        .iter()
        .flat_map(|b| b.body.iter())
        .filter(|inst| inst.cfg_node == node)
        .flat_map(|inst| inst.uses_iter())
        .collect();
    let walk = Bindings {
        cfg,
        ssa,
        root,
        code,
        binding: crate::labels::go_binding_is_literal_string,
    };
    exprs.iter().all(|e| {
        crate::labels::go_expr_is_literal_string(*e, code, &mut |ident| {
            walk.ident_holds(&operands, ident, &mut HashSet::new(), 0)
        })
    })
}

/// True unless some branch of the body lost an edge to constant folding on
/// anything but literal arithmetic (`if 7*42 > 200`).  A condition on a
/// variable (`if n > 50`) folds on the value SSA gives it, which a write
/// the SSA form misses can change.
pub(crate) fn branches_folded_on_literals_only(cfg: &Cfg, ssa: &SsaBody) -> bool {
    fn reads_variable(a: &CondArith) -> bool {
        match a {
            CondArith::Lit(_) | CondArith::Bool(_) => false,
            CondArith::Var(_) => true,
            CondArith::Neg(inner) => reads_variable(inner),
            CondArith::Bin(_, l, r) => reads_variable(l) || reads_variable(r),
        }
    }
    branches_folded_on(cfg, ssa, |_, arith| !reads_variable(arith))
}

/// True unless some branch of the body lost an edge to constant folding on
/// a condition `accept` rejects, or on one without integer arithmetic.
/// `accept` gets the `If` or `Loop` node and its arithmetic.
pub(crate) fn branches_folded_on(
    cfg: &Cfg,
    ssa: &SsaBody,
    accept: impl Fn(NodeIndex, &CondArith) -> bool,
) -> bool {
    cfg.node_indices().all(|n| {
        let info = &cfg[n];
        if !matches!(info.kind, StmtKind::If | StmtKind::Loop) {
            return true;
        }
        let Some(block) = ssa
            .cfg_node_map
            .get(&n)
            .and_then(|v| ssa.value_defs.get(v.0 as usize))
            .and_then(|d| ssa.blocks.get(d.block.0 as usize))
        else {
            return true;
        };
        matches!(
            block.terminator,
            Terminator::Branch { .. } | Terminator::Switch { .. }
        ) || info.cond_arith.as_ref().is_some_and(|a| accept(n, a))
    })
}

/// Whether the Go field read `read` (`req.ID`) can only hold a string literal
/// stored by a statement every path to the read passes.  `req` must be a
/// struct value of this function that SSA sees every write of
/// (`crate::labels::go_local_writes_visible`): declared once, never
/// addressed, and not reached by `goto`.  Every mention of it must be the
/// declaration or a read or write of a field its struct type declares by
/// name, outside any function literal and not addressed (`&req.ID`), so no
/// method, alias, closure or pointer can change the field unseen.  The
/// closest earlier statement accessing this field, in the statement list
/// holding the read or one around it, must assign it a string literal, and
/// the statement holding the read in that list accesses the field nowhere
/// else, so a loop around the read cannot store anything after it.
fn field_holds_literal(read: Node, code: &[u8]) -> bool {
    let (Some(operand), Some(field)) = (
        read.child_by_field_name("operand"),
        read.child_by_field_name("field")
            .and_then(|f| f.utf8_text(code).ok()),
    ) else {
        return false;
    };
    let Ok(name) = operand.utf8_text(code) else {
        return false;
    };
    if operand.kind() != "identifier" || !crate::labels::go_local_writes_visible(operand, code) {
        return false;
    }
    let Some(declared) = crate::labels::go_local_binding(operand, name, code) else {
        return false;
    };
    let Some(fields) = struct_fields(declared, code) else {
        return false;
    };
    if !fields.contains(&field) {
        return false;
    }
    let Some(function) = std::iter::successors(Some(read), |n| n.parent())
        .find(|n| matches!(n.kind(), "function_declaration" | "method_declaration"))
    else {
        return false;
    };
    let field_access = |ident: Node| -> bool {
        if ident.id() == declared.id() {
            return true;
        }
        let Some(sel) = ident.parent().filter(|p| {
            p.kind() == "selector_expression"
                && p.child_by_field_name("operand").map(|o| o.id()) == Some(ident.id())
                && p.child_by_field_name("field")
                    .and_then(|f| f.utf8_text(code).ok())
                    .is_some_and(|f| fields.contains(&f))
        }) else {
            return false;
        };
        let mut outer = sel;
        while let Some(p) = outer.parent()
            && p.kind() == "parenthesized_expression"
        {
            outer = p;
        }
        let addressed = outer.parent().is_some_and(|p| {
            p.kind() == "unary_expression"
                && p.child_by_field_name("operator")
                    .is_some_and(|o| o.kind() == "&")
        });
        let called = outer.parent().is_some_and(|p| {
            p.kind() == "call_expression"
                && p.child_by_field_name("function").map(|f| f.id()) == Some(outer.id())
        });
        let in_literal = std::iter::successors(ident.parent(), |n| n.parent())
            .take_while(|n| n.id() != function.id())
            .any(|n| n.kind() == "func_literal");
        !addressed && !called && !in_literal
    };
    if !identifiers_named(function, name, code)
        .into_iter()
        .all(field_access)
    {
        return false;
    }
    // Mentions of this field. The others cannot change it: every mention is
    // a plain field access.
    let accesses = |node| {
        identifiers_named(node, name, code)
            .into_iter()
            .filter(|ident| {
                ident
                    .parent()
                    .and_then(|sel| sel.child_by_field_name("field"))
                    .and_then(|f| f.utf8_text(code).ok())
                    == Some(field)
            })
            .collect::<Vec<_>>()
    };
    let mut held = read;
    while let Some(parent) = held.parent() {
        if parent.id() == function.id() {
            return false;
        }
        if parent.kind() == "statement_list" {
            let earlier: Vec<Node> = parent
                .named_children(&mut parent.walk())
                .take_while(|s| s.end_byte() <= held.start_byte())
                .collect();
            if let Some(last) = earlier.into_iter().rev().find(|s| !accesses(*s).is_empty()) {
                return stores_literal(last, name, field, code)
                    && accesses(held).iter().all(|m| m.id() == operand.id());
            }
        }
        held = parent;
    }
    false
}

/// Every identifier `name` in `node`.
fn identifiers_named<'t>(node: Node<'t>, name: &str, code: &[u8]) -> Vec<Node<'t>> {
    let mut found = Vec::new();
    let mut stack = vec![node];
    while let Some(n) = stack.pop() {
        if n.kind() == "identifier" && n.utf8_text(code).ok() == Some(name) {
            found.push(n);
        }
        stack.extend(n.named_children(&mut n.walk()));
    }
    found
}

/// The fields a struct value bound at `declared` has by name: from its
/// composite literal (`T{...}`, `struct{...}{...}`) or its `var name T`
/// declaration, with `T` a non-generic struct type declared in this function
/// or at the top of this file.
fn struct_fields<'c>(declared: Node, code: &'c [u8]) -> Option<Vec<&'c str>> {
    let mut stmt = declared.parent()?;
    if stmt.kind() == "expression_list" {
        stmt = stmt.parent()?;
    }
    let ty = match stmt.kind() {
        "short_var_declaration" => {
            let (left, right) = (
                stmt.child_by_field_name("left")?,
                stmt.child_by_field_name("right")?,
            );
            let values: Vec<Node> = right.named_children(&mut right.walk()).collect();
            let names: Vec<Node> = left.named_children(&mut left.walk()).collect();
            if names.len() != values.len() {
                return None;
            }
            let i = names.iter().position(|n| n.id() == declared.id())?;
            let value = values[i];
            if value.kind() != "composite_literal" {
                return None;
            }
            value.child_by_field_name("type")?
        }
        "var_spec" if stmt.child_by_field_name("value").is_none() => {
            stmt.child_by_field_name("type")?
        }
        _ => return None,
    };
    let body = match ty.kind() {
        "struct_type" => ty,
        "type_identifier" => {
            let type_name = ty.utf8_text(code).ok()?;
            let spec = match crate::labels::go_local_binding(ty, type_name, code) {
                Some(local) => local.parent()?,
                None => {
                    let mut root = ty;
                    while let Some(p) = root.parent() {
                        root = p;
                    }
                    let mut specs = Vec::new();
                    for decl in root.named_children(&mut root.walk()) {
                        if decl.kind() == "type_declaration" {
                            specs.extend(decl.named_children(&mut decl.walk()).filter(|s| {
                                s.child_by_field_name("name")
                                    .and_then(|n| n.utf8_text(code).ok())
                                    == Some(type_name)
                            }));
                        }
                    }
                    let [spec] = specs[..] else {
                        return None;
                    };
                    spec
                }
            };
            if spec.kind() != "type_spec" || spec.child_by_field_name("type_parameters").is_some() {
                return None;
            }
            spec.child_by_field_name("type")
                .filter(|t| t.kind() == "struct_type")?
        }
        _ => return None,
    };
    let list = body
        .named_children(&mut body.walk())
        .find(|c| c.kind() == "field_declaration_list")?;
    let mut fields = Vec::new();
    for decl in list.named_children(&mut list.walk()) {
        if decl.kind() == "field_declaration" {
            for n in decl.children_by_field_name("name", &mut decl.walk()) {
                fields.push(n.utf8_text(code).ok()?);
            }
        }
    }
    Some(fields)
}

/// Whether `stmt` is `name.field = <string literals>` and nothing else.
fn stores_literal(stmt: Node, name: &str, field: &str, code: &[u8]) -> bool {
    if stmt.kind() != "assignment_statement"
        || stmt
            .child_by_field_name("operator")
            .is_none_or(|o| o.kind() != "=")
    {
        return false;
    }
    let (Some(left), Some(right)) = (
        stmt.child_by_field_name("left"),
        stmt.child_by_field_name("right"),
    ) else {
        return false;
    };
    fn single(list: Node<'_>) -> Option<Node<'_>> {
        if list.kind() != "expression_list" {
            return Some(list);
        }
        let items: Vec<Node> = list.named_children(&mut list.walk()).collect();
        (items.len() == 1).then(|| items[0])
    }
    let (Some(target), Some(value)) = (single(left), single(right)) else {
        return false;
    };
    target.kind() == "selector_expression"
        && target
            .child_by_field_name("operand")
            .is_some_and(|o| o.kind() == "identifier" && o.utf8_text(code).ok() == Some(name))
        && target
            .child_by_field_name("field")
            .and_then(|f| f.utf8_text(code).ok())
            == Some(field)
        && crate::labels::go_expr_is_literal_string(value, code, &mut |_| false)
}
