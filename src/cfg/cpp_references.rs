//! C++ lvalue references.
//!
//! A local `T &r = x;` (or `T *&r = p;`) makes `r` a second name of the object
//! `x` for the rest of its block: a write through either name is a write to
//! that one object, and a read through either sees its current value.  CFG
//! nodes name variables by spelling, so without this pass the declaration
//! acts as a copy taken when it runs.  [`resolve_local_aliases`] rewrites every
//! later occurrence of `r` in the function's nodes to the name of `x`, which
//! lets every analysis that keys on names (taint, constants, guards, resource
//! state) see one object.
//!
//! A reference parameter (`void fill(char *&out)`, `void read(std::string
//! &out)`) names the caller's object.  [`out_reference_params`] lists the ones
//! the callee may write, which the taint summary reports to callers.

use super::{Cfg, CondArith, FastKind, NodeInfo, ReferenceParam, node_str};
use std::collections::{BTreeMap, BTreeSet};
use tree_sitter::Node;

/// How a declarator declares its name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Declared {
    /// Not an lvalue reference.
    Object,
    /// An lvalue reference (`&`, not `&&`) to a `const` object: no write
    /// goes through it, and it may be bound to a temporary.
    ConstReference,
    /// An lvalue reference to a modifiable object.  It can only be bound to
    /// an existing object.
    Reference,
}

fn is_const_qualifier(n: Node<'_>) -> bool {
    n.fkind() == "type_qualifier" && n.child(0).is_some_and(|t| t.kind() == "const")
}

/// The identifier a C / C++ declarator declares and how.  `decl` is the
/// declaration or parameter holding the declarator.  Its own `const` applies
/// to the referenced object unless a pointer declarator lies between it and
/// the reference (`const char *&p` refers to a modifiable pointer).
/// Parentheses and attributes around the name are looked through.
fn declared_name<'a>(decl: Node<'a>, mut d: Node<'a>) -> Option<(Node<'a>, Declared)> {
    let mut outer_pointer: Option<Node<'a>> = None;
    let mut declared = Declared::Object;
    for _ in 0..16 {
        match d.fkind() {
            "identifier" => return Some((d, declared)),
            "init_declarator"
            | "array_declarator"
            | "function_declarator"
            | "attributed_declarator" => {
                declared = Declared::Object;
                d = d.child_by_field_name("declarator")?;
            }
            "pointer_declarator" => {
                declared = Declared::Object;
                outer_pointer = Some(d);
                d = d.child_by_field_name("declarator")?;
            }
            "parenthesized_declarator" => {
                d = d.named_children(&mut d.walk()).find(|c| !c.is_extra())?;
            }
            "reference_declarator" => {
                declared = if d.child(0).is_none_or(|t| t.kind() != "&") {
                    Declared::Object
                } else {
                    let qualified = outer_pointer.unwrap_or(decl);
                    if qualified
                        .children(&mut qualified.walk())
                        .any(is_const_qualifier)
                    {
                        Declared::ConstReference
                    } else {
                        Declared::Reference
                    }
                };
                d = d.named_children(&mut d.walk()).find(|c| !c.is_extra())?;
            }
            _ => return None,
        }
    }
    None
}

/// One declaration of a name: where the declaring statement starts, the
/// point after which the name refers to it, and the end of its scope.
#[derive(Clone, Copy, Debug)]
struct Decl {
    start: usize,
    point: usize,
    scope_end: usize,
}

/// `T &r = x;` with a plain name on the right and no storage class.
#[derive(Debug)]
struct Binding {
    alias: String,
    referent: String,
    start: usize,
    scope_end: usize,
}

/// End of the scope of a block-scope declaration: its block, or the
/// statement whose header declares it (`for (int i = 0; ..)`,
/// `if (T x = ..; ..)`).
fn scope_end(decl: Node<'_>, func: Node<'_>) -> usize {
    match decl.parent() {
        Some(p) if p.fkind() == "condition_clause" => p.parent().unwrap_or(p).end_byte(),
        Some(p) => p.end_byte(),
        None => func.end_byte(),
    }
}

/// Every name declared in `func` outside nested lambdas and local classes,
/// the reference bindings among them, and the names those nested bodies use.
#[derive(Default)]
struct Scan {
    decls: BTreeMap<String, Vec<Decl>>,
    bindings: Vec<Binding>,
    nested_names: BTreeSet<String>,
}

impl Scan {
    fn add(&mut self, ident: Node<'_>, code: &[u8], start: usize, scope_end: usize) {
        if let Some(name) = node_str(ident, code) {
            self.decls.entry(name.to_owned()).or_default().push(Decl {
                start,
                point: ident.end_byte(),
                scope_end,
            });
        }
    }
}

fn scan(func: Node<'_>, code: &[u8]) -> Scan {
    let mut out = Scan::default();
    let mut stack = vec![(func, false)];
    while let Some((n, nested)) = stack.pop() {
        let kind = n.fkind();
        if nested {
            if kind == "identifier"
                && let Some(name) = node_str(n, code)
            {
                out.nested_names.insert(name.to_owned());
            }
            stack.extend(n.named_children(&mut n.walk()).map(|c| (c, true)));
            continue;
        }
        match kind {
            "lambda_expression" | "field_declaration_list" => {
                stack.extend(n.named_children(&mut n.walk()).map(|c| (c, true)));
                continue;
            }
            "parameter_declaration" | "optional_parameter_declaration" => {
                // A formal of `func` is in scope in the whole body, a
                // `catch` parameter in its handler.
                let owner = n
                    .parent()
                    .and_then(|p| p.parent())
                    .filter(|p| p.fkind() == "catch_clause")
                    .unwrap_or(func);
                if let Some((ident, _)) = n
                    .child_by_field_name("declarator")
                    .and_then(|d| declared_name(n, d))
                {
                    out.add(ident, code, n.start_byte(), owner.end_byte());
                }
            }
            "for_range_loop" => {
                if let Some((ident, _)) = n
                    .child_by_field_name("declarator")
                    .and_then(|d| declared_name(n, d))
                {
                    out.add(ident, code, n.start_byte(), n.end_byte());
                }
            }
            "structured_binding_declarator" => {
                let owner = n.parent().unwrap_or(n);
                let end = scope_end(owner, func);
                for ident in n.named_children(&mut n.walk()) {
                    if ident.fkind() == "identifier" {
                        out.add(ident, code, owner.start_byte(), end);
                    }
                }
            }
            "declaration" => {
                let end = scope_end(n, func);
                let declarators: Vec<Node<'_>> = n
                    .children_by_field_name("declarator", &mut n.walk())
                    .collect();
                for &d in &declarators {
                    if let Some((ident, _)) = declared_name(n, d) {
                        out.add(ident, code, n.start_byte(), end);
                    }
                }
                let storage = n
                    .children(&mut n.walk())
                    .any(|c| c.fkind() == "storage_class_specifier");
                if let [d] = declarators[..]
                    && !storage
                    && d.fkind() == "init_declarator"
                    && let Some((ident, Declared::Reference)) = declared_name(n, d)
                    && let Some(value) = d
                        .child_by_field_name("value")
                        .map(super::conditions::unwrap_parens)
                    && value.fkind() == "identifier"
                    && let (Some(alias), Some(referent)) =
                        (node_str(ident, code), node_str(value, code))
                    && alias != referent
                {
                    out.bindings.push(Binding {
                        alias: alias.to_owned(),
                        referent: referent.to_owned(),
                        start: n.start_byte(),
                        scope_end: end,
                    });
                }
            }
            _ => {}
        }
        stack.extend(n.named_children(&mut n.walk()).map(|c| (c, false)));
    }
    out.bindings.sort_by_key(|b| b.start);
    out
}

/// The declaration of a name visible at `pos`: the innermost one whose scope
/// holds `pos` and whose point of declaration precedes it.
fn visible(decls: &[Decl], pos: usize) -> Option<&Decl> {
    decls
        .iter()
        .filter(|d| d.point <= pos && pos < d.scope_end)
        .max_by_key(|d| d.point)
}

/// One name rewrite: inside `[start, end)` the variable `name` is `key`.
#[derive(Debug, PartialEq, Eq)]
struct Rename {
    name: String,
    start: usize,
    end: usize,
    key: String,
}

/// The rewrites that make each proven alias name its referent.  A binding is
/// proven when the reference has no other declaration in the function, the
/// referent is a local or formal of the function, every proven alias of that
/// referent name refers to the same declaration of it, and no nested lambda
/// or local class mentions either name (a capture sees them separately).
/// A same-named declaration of the referent that opens inside the
/// reference's scope would capture the rewritten name, so its own
/// occurrences get a scoped key.
fn renames(scan: &Scan) -> Vec<Rename> {
    // Alias name -> (referent name, referent declaration start).
    let mut targets: BTreeMap<&str, (&str, usize)> = BTreeMap::new();
    // Referent name -> the one declaration every alias of it names.
    let mut referents: BTreeMap<&str, Option<usize>> = BTreeMap::new();
    let mut proven: Vec<(&Binding, &str, usize)> = Vec::new();
    for b in &scan.bindings {
        if scan.decls.get(&b.alias).map_or(0, Vec::len) != 1
            || scan.nested_names.contains(&b.alias)
            || scan.nested_names.contains(&b.referent)
        {
            continue;
        }
        let Some(declared) = scan
            .decls
            .get(&b.referent)
            .and_then(|d| visible(d, b.start))
        else {
            continue;
        };
        // An alias of an alias names the first referent.
        let (name, decl_start) = targets
            .get(b.referent.as_str())
            .copied()
            .unwrap_or((b.referent.as_str(), declared.start));
        let slot = referents.entry(name).or_insert(Some(decl_start));
        if *slot != Some(decl_start) {
            *slot = None;
        }
        targets.insert(b.alias.as_str(), (name, decl_start));
        proven.push((b, name, decl_start));
    }
    let mut out: Vec<Rename> = Vec::new();
    for (b, name, decl_start) in proven {
        if referents.get(name) != Some(&Some(decl_start)) {
            continue;
        }
        for d in scan.decls.get(name).into_iter().flatten() {
            if d.start == decl_start || d.start <= b.start || d.start >= b.scope_end {
                continue;
            }
            let r = Rename {
                name: name.to_owned(),
                start: d.start,
                end: d.scope_end,
                key: format!("{name}@{}", d.start),
            };
            if !out.contains(&r) {
                out.push(r);
            }
        }
        out.push(Rename {
            name: b.alias.clone(),
            start: b.start,
            end: b.scope_end,
            key: name.to_owned(),
        });
    }
    out
}

/// The leading identifier of a CFG name (`r`, `r.c_str`, `r->next`,
/// `r[0]`), or `""` when the name has another shape.
fn root_of(value: &str) -> &str {
    let end = value
        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .unwrap_or(value.len());
    let (root, rest) = value.split_at(end);
    if rest.is_empty() || rest.starts_with('.') || rest.starts_with("->") || rest.starts_with('[') {
        root
    } else {
        ""
    }
}

fn rename_in(value: &mut String, renames: &[Rename], pos: usize) {
    let root = root_of(value);
    if root.is_empty() {
        return;
    }
    if let Some(r) = renames
        .iter()
        .filter(|r| r.name == root && r.start <= pos && pos < r.end)
        .max_by_key(|r| r.start)
    {
        let renamed = format!("{}{}", r.key, &value[root.len()..]);
        *value = renamed;
    }
}

/// Apply [`rename_in`] to each variable named in the C++ expression `text`
/// (a branch condition), so the text and the node's name lists agree.
/// Member names (`.x`, `->x`), qualified names (`a::b`) and literals are
/// left as they are.
fn rename_text(text: &mut String, renames: &[Rename], pos: usize) {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut changed = false;
    let mut i = 0;
    while i < bytes.len() {
        let c = bytes[i];
        if c == b'"' || c == b'\'' {
            let start = i;
            i += 1;
            while i < bytes.len() && bytes[i] != c {
                i += if bytes[i] == b'\\' { 2 } else { 1 };
            }
            i = (i + 1).min(bytes.len());
            out.push_str(&text[start..i]);
            continue;
        }
        let ident_start = c.is_ascii_alphabetic() || c == b'_';
        if !(ident_start || c.is_ascii_digit()) {
            let end = i + text[i..].chars().next().map_or(1, char::len_utf8);
            out.push_str(&text[i..end]);
            i = end;
            continue;
        }
        let start = i;
        while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
            i += 1;
        }
        let token = &text[start..i];
        let before = text[..start].trim_end();
        let member = before.ends_with('.') || before.ends_with("->") || before.ends_with("::");
        let qualifier = text[i..].trim_start().starts_with("::");
        if ident_start && !member && !qualifier {
            let mut name = token.to_owned();
            rename_in(&mut name, renames, pos);
            changed |= name != token;
            out.push_str(&name);
        } else {
            out.push_str(token);
        }
    }
    if changed {
        *text = out;
    }
}

fn rename_arith(a: &mut CondArith, f: &mut impl FnMut(&mut String)) {
    match a {
        CondArith::Lit(_) | CondArith::Bool(_) => {}
        CondArith::Var(v) => f(v),
        CondArith::Neg(inner) => rename_arith(inner, f),
        CondArith::Bin(_, l, r) => {
            rename_arith(l, f);
            rename_arith(r, f);
        }
    }
}

/// Apply `f` to every variable name `info` records.
fn for_each_name(info: &mut NodeInfo, mut f: impl FnMut(&mut String)) {
    let t = &mut info.taint;
    t.defines.iter_mut().for_each(&mut f);
    t.extra_defines.iter_mut().for_each(&mut f);
    t.uses.iter_mut().for_each(&mut f);
    let c = &mut info.call;
    c.arg_uses.iter_mut().flatten().for_each(&mut f);
    c.receiver.iter_mut().for_each(&mut f);
    c.out_param_names.iter_mut().for_each(&mut f);
    c.unevaluated_names.iter_mut().for_each(&mut f);
    c.sink_reaching_uses.iter_mut().flatten().for_each(&mut f);
    c.destination_uses.iter_mut().flatten().for_each(&mut f);
    c.ctor_owned_args.iter_mut().for_each(&mut f);
    c.whole_command_names.iter_mut().for_each(&mut f);
    c.constant_call_uses.iter_mut().for_each(&mut f);
    c.kwargs
        .iter_mut()
        .flat_map(|(_, names)| names.iter_mut())
        .for_each(&mut f);
    // A method called on the reference (`r.append`) is called on the object.
    c.callee.iter_mut().for_each(&mut f);
    if let Some(tree) = &mut c.nested_calls {
        tree.uses.iter_mut().for_each(|u| f(&mut u.text));
    }
    info.condition_vars.iter_mut().for_each(&mut f);
    #[cfg(not(feature = "dynamic"))]
    info.condition_tested_vars
        .iter_mut()
        .flatten()
        .for_each(&mut f);
    info.returned_idents.iter_mut().for_each(&mut f);
    info.numeric_confined_uses.iter_mut().for_each(&mut f);
    if let Some(n) = &mut info.null_check {
        f(&mut n.var);
    }
    #[cfg(not(feature = "dynamic"))]
    if let Some(p) = &mut info.ptr_equality {
        f(&mut p.left);
        f(&mut p.right);
    }
    if let Some(c) = &mut info.cond_call {
        c.arg_uses.iter_mut().flatten().for_each(&mut f);
    }
    if let Some(a) = &mut info.cond_arith {
        rename_arith(a, &mut f);
    }
    if let Some(p) = &mut info.pointer_reads {
        p.deref.iter_mut().for_each(&mut f);
        p.copied.iter_mut().for_each(&mut f);
        p.addressed.iter_mut().for_each(&mut f);
        p.returned.iter_mut().for_each(&mut f);
        for slot in p
            .loaded
            .iter_mut()
            .chain(p.stored.iter_mut())
            .chain(p.projected_args.iter_mut().map(|(_, _, s)| s))
        {
            f(&mut slot.owner);
        }
        for passed in &mut p.passed {
            f(&mut passed.name);
        }
    }
}

/// Drop the scoped key of a same-named declaration inside an alias's scope
/// when no later statement in that declaration's scope names the alias.
/// The two declarations then share their spelling, as every shadowing
/// declaration does in the CFG, so analyses that key on the name keep
/// treating `{ char *data = dataRef; free(data); }` as the outer object.
fn keep_needed_shadow_keys(g: &mut Cfg, renames: &mut Vec<Rename>) {
    let shadows: Vec<usize> = (0..renames.len())
        .filter(|&i| renames[i].key.contains('@'))
        .collect();
    if shadows.is_empty() {
        return;
    }
    let mut needed = vec![false; renames.len()];
    for &i in &shadows {
        let s = &renames[i];
        let aliases: Vec<&str> = renames
            .iter()
            .filter(|a| a.key == s.name && a.start <= s.start && s.start < a.end)
            .map(|a| a.name.as_str())
            .collect();
        let (start, end) = (s.start, s.end);
        for idx in g.node_indices() {
            let info = &mut g[idx];
            let pos = info.ast.span.0;
            if pos > start && pos < end {
                for_each_name(info, |v| {
                    if aliases.contains(&root_of(v)) {
                        needed[i] = true;
                    }
                });
            }
            if needed[i] {
                break;
            }
        }
    }
    let mut i = 0;
    renames.retain(|r| {
        let keep = !r.key.contains('@') || needed[i];
        i += 1;
        keep
    });
}

/// Make each proven local reference of the C++ function `func` name its
/// referent in the nodes of `g`, the function's own graph.  The declaration
/// of the reference itself defines nothing: binding a reference neither
/// reads nor writes the object.
pub(super) fn resolve_local_aliases(g: &mut Cfg, func: Node<'_>, code: &[u8]) {
    let body = code
        .get(func.start_byte()..func.end_byte())
        .unwrap_or_default();
    // A binding spells `&` before its name and `=` after it.
    if !body.contains(&b'&') || !body.contains(&b'=') {
        return;
    }
    let scan = scan(func, code);
    if scan.bindings.is_empty() {
        return;
    }
    let mut renames = renames(&scan);
    keep_needed_shadow_keys(g, &mut renames);
    let bound: Vec<(usize, &str)> = scan
        .bindings
        .iter()
        .filter(|b| renames.iter().any(|r| r.name == b.alias))
        .map(|b| (b.start, b.alias.as_str()))
        .collect();
    if bound.is_empty() {
        return;
    }
    for idx in g.node_indices() {
        let info = &mut g[idx];
        let pos = info.ast.span.0;
        if bound
            .iter()
            .any(|&(start, alias)| start == pos && info.taint.defines.as_deref() == Some(alias))
        {
            info.taint.defines = None;
        }
        for_each_name(info, |v| rename_in(v, &renames, pos));
        if let Some(text) = &mut info.condition_text {
            rename_text(text, &renames, pos);
        }
    }
}

/// Whether the C++ parameter `p` (a `parameter_declaration` or
/// `optional_parameter_declaration`, named or not) is an lvalue reference to
/// a modifiable object: `Some(indirect)`, where `indirect` says the object is
/// a pointer or an array (`char *&p`, `char (&b)[8]`).  The declaration's
/// own `const` applies to the object unless a pointer declarator lies
/// between it and the reference, as in [`declared_name`].
fn modifiable_reference_param(p: Node<'_>) -> Option<bool> {
    let mut d = p.child_by_field_name("declarator")?;
    let mut outer_pointer: Option<Node<'_>> = None;
    let mut indirect = false;
    for _ in 0..16 {
        match d.fkind() {
            "pointer_declarator" | "abstract_pointer_declarator" => {
                outer_pointer = Some(d);
                indirect = true;
                d = d.child_by_field_name("declarator")?;
            }
            "array_declarator" | "abstract_array_declarator" => {
                indirect = true;
                d = d.child_by_field_name("declarator")?;
            }
            "parenthesized_declarator"
            | "abstract_parenthesized_declarator"
            | "attributed_declarator" => {
                d = d
                    .child_by_field_name("declarator")
                    .or_else(|| d.named_children(&mut d.walk()).find(|c| !c.is_extra()))?;
            }
            "reference_declarator" | "abstract_reference_declarator" => {
                if d.child(0).is_none_or(|t| t.kind() != "&") {
                    return None;
                }
                let qualified = outer_pointer.unwrap_or(p);
                if qualified
                    .children(&mut qualified.walk())
                    .any(is_const_qualifier)
                {
                    return None;
                }
                return Some(indirect);
            }
            _ => return None,
        }
    }
    None
}

/// The formals of the C++ function `func` (named `params`) declared as
/// references to a modifiable object.  The callee may write the caller's
/// object through them.
pub(super) fn out_reference_params(
    func: Node<'_>,
    code: &[u8],
    params: &[String],
) -> Vec<ReferenceParam> {
    let Some(list) = super::params::c_function_declarator(func)
        .and_then(|d| d.child_by_field_name("parameters"))
    else {
        return Vec::new();
    };
    let mut out: Vec<ReferenceParam> = Vec::new();
    for p in list.named_children(&mut list.walk()) {
        if !matches!(
            p.fkind(),
            "parameter_declaration" | "optional_parameter_declaration"
        ) {
            continue;
        }
        if let Some((ident, Declared::Reference)) = p
            .child_by_field_name("declarator")
            .and_then(|d| declared_name(p, d))
            && let Some(indirect) = modifiable_reference_param(p)
            && let Some(name) = node_str(ident, code)
            && let Some(index) = params.iter().position(|q| q == name)
            && !out.iter().any(|r| r.index == index)
        {
            out.push(ReferenceParam { index, indirect });
        }
    }
    out.sort_unstable_by_key(|r| r.index);
    out
}

/// A function the file declares with at least one reference parameter to a
/// modifiable object.
struct Signature {
    /// Arguments a call must pass (parameters without a default).
    required: usize,
    /// Declared parameters, `...` not counted.
    total: usize,
    variadic: bool,
    references: Vec<usize>,
}

impl Signature {
    fn accepts(&self, args: usize) -> bool {
        args >= self.required && (self.variadic || args <= self.total)
    }
}

/// The simple name a function declarator declares (`fill`, `Reader::next`
/// gives `next`), or `None` for operators, destructors and declarators that
/// declare a pointer to a function.
fn declared_function_name<'a>(declarator: Node<'_>, code: &'a [u8]) -> Option<&'a str> {
    let mut d = declarator;
    for _ in 0..8 {
        match d.fkind() {
            "identifier" | "field_identifier" => return node_str(d, code),
            "qualified_identifier" | "template_function" | "template_method" => {
                d = d.child_by_field_name("name")?;
            }
            _ => return None,
        }
    }
    None
}

/// Every function declarator of the file (definitions, prototypes and member
/// declarations) that takes a reference to a modifiable object, by name.
fn reference_signatures(root: Node<'_>, code: &[u8]) -> BTreeMap<String, Vec<Signature>> {
    let mut out: BTreeMap<String, Vec<Signature>> = BTreeMap::new();
    let mut stack = vec![root];
    while let Some(n) = stack.pop() {
        stack.extend(n.named_children(&mut n.walk()));
        if n.fkind() != "function_declarator" {
            continue;
        }
        let (Some(name), Some(list)) = (
            n.child_by_field_name("declarator")
                .and_then(|d| declared_function_name(d, code)),
            n.child_by_field_name("parameters"),
        ) else {
            continue;
        };
        let mut sig = Signature {
            required: 0,
            total: 0,
            variadic: false,
            references: Vec::new(),
        };
        for p in list.named_children(&mut list.walk()) {
            match p.fkind() {
                "parameter_declaration" | "optional_parameter_declaration" => {
                    // `f(void)` declares no parameter.
                    if p.child_by_field_name("declarator").is_none()
                        && p.child_by_field_name("type")
                            .and_then(|t| node_str(t, code))
                            == Some("void")
                    {
                        continue;
                    }
                    if modifiable_reference_param(p).is_some() {
                        sig.references.push(sig.total);
                    }
                    if p.fkind() == "parameter_declaration" {
                        sig.required = sig.total + 1;
                    }
                    sig.total += 1;
                }
                "variadic_parameter_declaration" => sig.variadic = true,
                _ => {}
            }
        }
        if list.children(&mut list.walk()).any(|c| c.kind() == "...") {
            sig.variadic = true;
        }
        if !sig.references.is_empty() {
            out.entry(name.to_owned()).or_default().push(sig);
        }
    }
    out
}

/// The variable a call argument names when it is a plain name, the only
/// argument shape whose object the callee's reference can be.
fn plain_argument(info: &NodeInfo, pos: usize) -> Option<&str> {
    if pos >= 64 || info.call.arg_bare_names & (1 << pos) == 0 {
        return None;
    }
    let [name] = info.call.arg_uses.get(pos)?.as_slice() else {
        return None;
    };
    // The bare-name bit comes from the argument AST. The alias pass can
    // scope that name to the declaration's byte offset.
    let ident = match name.split_once('@') {
        Some((ident, offset))
            if !offset.is_empty() && offset.bytes().all(|b| b.is_ascii_digit()) =>
        {
            ident
        }
        Some(_) => return None,
        None => name,
    };
    (!ident.is_empty()
        && ident
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_'))
    .then_some(name.as_str())
}

/// Arguments of standard library calls that bind a reference to a class
/// object the call replaces: the string of `std::getline(stream, str)`.  A
/// bare `getline` with two arguments is that function too (the POSIX one
/// takes three pointers).
fn library_reference_args(callee: &str, args: usize) -> &'static [usize] {
    match (callee, args) {
        ("std::getline", 2 | 3) | ("getline", 2) => &[1],
        _ => &[],
    }
}

/// Record on each call node of a C++ file the plain-name arguments that may
/// bind a reference parameter to a modifiable object of the called function,
/// matching the file's own declarations by name and arity
/// ([`crate::cfg::CallMeta::reference_out_args`]).  A call with a name the
/// file declares more than once takes the union.
pub(super) fn mark_reference_arguments(bodies: &mut [super::BodyCfg], root: Node<'_>, code: &[u8]) {
    let signatures = if code.contains(&b'&') {
        reference_signatures(root, code)
    } else {
        BTreeMap::new()
    };
    for body in bodies.iter_mut() {
        for idx in body.graph.node_indices() {
            let info = &mut body.graph[idx];
            if info.call.outer_callee.is_some() {
                continue;
            }
            let Some(callee) = info.call.callee.as_deref() else {
                continue;
            };
            let args = info.call.arg_uses.len();
            let leaf = callee.rsplit(['.', ':', '>']).next().unwrap_or(callee);
            let mut positions: Vec<usize> = signatures
                .get(leaf)
                .into_iter()
                .flatten()
                .filter(|s| s.accepts(args))
                .flat_map(|s| s.references.iter().copied())
                .chain(library_reference_args(callee, args).iter().copied())
                .filter(|&pos| plain_argument(info, pos).is_some())
                .collect();
            if positions.is_empty() {
                continue;
            }
            positions.sort_unstable();
            positions.dedup();
            info.call.reference_out_args = positions;
        }
    }
}

/// The variables a call writes through reference parameters
/// ([`crate::cfg::CallMeta::reference_out_args`]) that SSA lowering gives a
/// new definition after the call: plain names the node does not itself
/// assign, each once, with the argument position that names it first.
pub(crate) fn reference_writeback_names(info: &NodeInfo) -> impl Iterator<Item = (usize, &str)> {
    let assigned = |name: &str| {
        info.taint
            .defines
            .iter()
            .chain(info.taint.extra_defines.iter())
            .any(|d| {
                d == name
                    || d.strip_prefix(name)
                        .is_some_and(|rest| rest.starts_with('.'))
            })
    };
    info.call
        .reference_out_args
        .iter()
        .enumerate()
        .filter_map(move |(i, &pos)| {
            let name = plain_argument(info, pos)?;
            let first = !info.call.reference_out_args[..i]
                .iter()
                .any(|&earlier| plain_argument(info, earlier) == Some(name));
            (first && !assigned(name)).then_some((pos, name))
        })
}

#[cfg(test)]
mod tests {
    use super::{Rename, rename_text};

    #[test]
    fn condition_text_renames_variables_only() {
        let renames = [Rename {
            name: "view".into(),
            start: 0,
            end: 100,
            key: "cmd".into(),
        }];
        let mut text =
            r#"view != "view" && s.view == view->n && ns::view(view) && 'v' < view[0]"#.to_owned();
        rename_text(&mut text, &renames, 10);
        assert_eq!(
            text,
            r#"cmd != "view" && s.view == cmd->n && ns::view(cmd) && 'v' < cmd[0]"#
        );
        // Outside the reference's scope nothing changes.
        let mut outside = "view != 0".to_owned();
        rename_text(&mut outside, &renames, 200);
        assert_eq!(outside, "view != 0");
    }
}
