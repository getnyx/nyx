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
use std::path::{Path, PathBuf};
use tree_sitter::{Node, Parser};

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
    pointer_type: Option<(usize, usize)>,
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
    fn add(
        &mut self,
        ident: Node<'_>,
        code: &[u8],
        decl: Node<'_>,
        declarator: Option<Node<'_>>,
        scope_end: usize,
    ) {
        if let Some(name) = node_str(ident, code) {
            self.decls.entry(name.to_owned()).or_default().push(Decl {
                start: decl.start_byte(),
                point: ident.end_byte(),
                scope_end,
                pointer_type: declarator
                    .and_then(|d| builtin_pointer_type(decl, d))
                    .map(|ty| (ty.start_byte(), ty.end_byte())),
            });
        }
    }

    fn builtin_pointer<'a>(&self, name: &str, point: usize, code: &'a [u8]) -> Option<&'a str> {
        let decls = self.decls.get(name).filter(|decls| decls.len() <= 16)?;
        let (start, end) = visible(decls, point)?.pointer_type?;
        std::str::from_utf8(code.get(start..end)?).ok()
    }
}

/// The pointee type of a simple, unqualified pointer or pointer reference.
/// Restrict to built-in types so lookup cannot select an ADL-only overload
/// or use a class conversion when binding the reference.
fn builtin_pointer_type<'a>(decl: Node<'a>, mut d: Node<'a>) -> Option<Node<'a>> {
    if d.fkind() == "init_declarator" {
        d = d.child_by_field_name("declarator")?;
    }
    if !matches!(
        d.fkind(),
        "pointer_declarator" | "abstract_pointer_declarator"
    ) || d
        .named_children(&mut d.walk())
        .any(|n| n.fkind() == "type_qualifier")
    {
        return None;
    }
    let ty = decl.child_by_field_name("type")?;
    if ty.fkind() != "primitive_type"
        || decl
            .named_children(&mut decl.walk())
            .any(|n| n.fkind() == "type_qualifier")
    {
        return None;
    }
    match d.child_by_field_name("declarator") {
        None if d.fkind() == "abstract_pointer_declarator" => Some(ty),
        Some(name) if name.fkind() == "identifier" => Some(ty),
        Some(name)
            if matches!(
                name.fkind(),
                "reference_declarator" | "abstract_reference_declarator"
            ) =>
        {
            Some(ty)
        }
        _ => None,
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
                if let Some(d) = n.child_by_field_name("declarator")
                    && let Some((ident, _)) = declared_name(n, d)
                {
                    out.add(ident, code, n, Some(d), owner.end_byte());
                }
            }
            "for_range_loop" => {
                if let Some(d) = n.child_by_field_name("declarator")
                    && let Some((ident, _)) = declared_name(n, d)
                {
                    out.add(ident, code, n, Some(d), n.end_byte());
                }
            }
            "structured_binding_declarator" => {
                let owner = n.parent().unwrap_or(n);
                let end = scope_end(owner, func);
                for ident in n.named_children(&mut n.walk()) {
                    if ident.fkind() == "identifier" {
                        out.add(ident, code, owner, None, end);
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
                        out.add(ident, code, n, Some(d), end);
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

/// A formal we can rank against a plain built-in pointer lvalue in a
/// one-argument call. Other includes conversions to scalars and known
/// class types, which rank below an exact pointer binding.
#[derive(Debug, serde::Serialize)]
enum PointerFormal {
    BuiltinPointer(String),
    Other,
}

fn is_nominal_type(ty: Node<'_>) -> bool {
    matches!(
        ty.fkind(),
        "class_specifier" | "struct_specifier" | "union_specifier" | "enum_specifier"
    )
}

fn file_nominal_types<'a>(root: Node<'_>, code: &'a [u8]) -> BTreeMap<&'a str, usize> {
    let mut names = BTreeMap::new();
    for item in super::cpp_variadic_defaults::file_items(root, code) {
        let ty = item.child_by_field_name("type").unwrap_or(item);
        if is_nominal_type(ty)
            && let Some(name) = ty
                .child_by_field_name("name")
                .filter(|name| name.fkind() == "type_identifier")
            && let Some(text) = node_str(name, code)
        {
            names.entry(text).or_insert(name.end_byte());
        }
    }
    names
}

fn pointer_formal(
    param: Node<'_>,
    code: &[u8],
    nominal_types: &BTreeMap<&str, usize>,
) -> Option<PointerFormal> {
    let declarator = param.child_by_field_name("declarator");
    if let Some(declarator) = declarator
        && let Some(pointee) = builtin_pointer_type(param, declarator)
    {
        if declarator
            .child_by_field_name("declarator")
            .and_then(|d| d.child(0))
            .is_some_and(|token| token.kind() == "&&")
        {
            return Some(PointerFormal::Other);
        }
        return Some(PointerFormal::BuiltinPointer(
            node_str(pointee, code)?.to_owned(),
        ));
    }
    if declarator.is_some_and(|d| {
        !matches!(
            d.fkind(),
            "identifier" | "reference_declarator" | "abstract_reference_declarator"
        )
    }) {
        return None;
    }
    let ty = param.child_by_field_name("type")?;
    (is_nominal_type(ty)
        || ty.fkind() == "primitive_type"
        || (ty.fkind() == "type_identifier"
            && node_str(ty, code)
                .and_then(|name| nominal_types.get(name))
                .is_some_and(|&after| after <= ty.start_byte())))
    .then_some(PointerFormal::Other)
}

/// A function declaration's arity and the effects of its reference parameters.
#[derive(Debug, serde::Serialize)]
struct Signature {
    /// Arguments a call must pass (parameters without a default).
    required: usize,
    /// Declared parameters, `...` not counted.
    total: usize,
    variadic: bool,
    references: Vec<usize>,
    indirect_references: Vec<usize>,
    single_pointer_formal: Option<PointerFormal>,
    after: usize,
}

impl Signature {
    fn from_parameters(
        list: Node<'_>,
        code: &[u8],
        nominal_types: Option<&BTreeMap<&str, usize>>,
    ) -> Self {
        let mut sig = Self {
            required: 0,
            total: 0,
            variadic: false,
            references: Vec::new(),
            indirect_references: Vec::new(),
            single_pointer_formal: None,
            after: list.end_byte(),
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
                    if let Some(indirect) = modifiable_reference_param(p) {
                        sig.references.push(sig.total);
                        if indirect {
                            sig.indirect_references.push(sig.total);
                        }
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
        if let Some(nominal_types) = nominal_types
            && sig.required == 1
            && sig.total == 1
            && !sig.variadic
            && let Some(param) = list
                .named_children(&mut list.walk())
                .find(|n| !n.is_extra())
        {
            sig.single_pointer_formal = pointer_formal(param, code, nominal_types);
        }
        sig
    }

    fn accepts(&self, args: usize) -> bool {
        args >= self.required && (self.variadic || args <= self.total)
    }

    fn value_reference(&self, pos: usize) -> bool {
        self.references.contains(&pos) && !self.indirect_references.contains(&pos)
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

/// Local reference signatures, or all signatures of selected header names
/// when checking for competing overloads in the caller's file.
fn reference_signatures(
    root: Node<'_>,
    code: &[u8],
    header_names: Option<&BTreeSet<&str>>,
) -> BTreeMap<String, Vec<Signature>> {
    let mut out: BTreeMap<String, Vec<Signature>> = BTreeMap::new();
    let nominal_types = header_names.map(|_| file_nominal_types(root, code));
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
        if header_names.is_some_and(|names| !names.contains(name)) {
            continue;
        }
        let direct = n.parent().is_some_and(|item| {
            matches!(item.fkind(), "declaration" | "function_definition")
                && item.parent() == Some(root)
        });
        let sig = Signature::from_parameters(list, code, nominal_types.as_ref().filter(|_| direct));
        if header_names.is_some() || !sig.references.is_empty() {
            out.entry(name.to_owned()).or_default().push(sig);
        }
    }
    out
}

enum ReadOnlyFormalType<'a> {
    Pointer(&'a [u8]),
    Bool,
}

struct ReadOnlyFormal<'a> {
    ty: ReadOnlyFormalType<'a>,
    name: Option<&'a str>,
}

fn read_only_formal<'a>(param: Node<'_>, code: &'a [u8]) -> Option<ReadOnlyFormal<'a>> {
    if param.fkind() != "parameter_declaration" {
        return None;
    }
    let decl = param.child_by_field_name("declarator")?;
    let ty = if modifiable_reference_param(param) == Some(true) {
        ReadOnlyFormalType::Pointer(code.get(builtin_pointer_type(param, decl)?.byte_range())?)
    } else if decl.fkind() == "identifier"
        && param
            .child_by_field_name("type")
            .and_then(|ty| node_str(ty, code))
            == Some("bool")
        && param
            .named_children(&mut param.walk())
            .all(|child| child.fkind() != "type_qualifier")
    {
        ReadOnlyFormalType::Bool
    } else {
        return None;
    };
    let name = declared_name(param, decl).and_then(|(name, _)| node_str(name, code));
    Some(ReadOnlyFormal { ty, name })
}

fn returns_read_only_pointer(
    function: Node<'_>,
    decl: Node<'_>,
    formals: &[ReadOnlyFormal<'_>],
    code: &[u8],
) -> bool {
    let Some(outer) = function.child_by_field_name("declarator") else {
        return false;
    };
    let Some(ty) = function
        .child_by_field_name("type")
        .filter(|ty| ty.fkind() == "primitive_type")
        .and_then(|ty| code.get(ty.byte_range()))
    else {
        return false;
    };
    if outer.fkind() != "pointer_declarator"
        || outer.child_by_field_name("declarator") != Some(decl)
        || outer
            .named_children(&mut outer.walk())
            .any(|node| node != decl && !node.is_extra())
        || function
            .named_children(&mut function.walk())
            .any(|node| node.fkind() == "type_qualifier")
        || formals.iter().any(
            |formal| matches!(formal.ty, ReadOnlyFormalType::Pointer(pointee) if pointee != ty),
        )
    {
        return false;
    }
    let Some(names) = formals
        .iter()
        .map(|formal| formal.name.map(str::to_owned))
        .collect::<Option<Vec<_>>>()
    else {
        return false;
    };
    let pointer_params: Vec<_> = formals
        .iter()
        .map(|formal| matches!(formal.ty, ReadOnlyFormalType::Pointer(_)))
        .collect();
    crate::summary::selector::reads_cpp_pointer_parameters(function, code, &names, &pointer_params)
}

/// A stand-alone call to a visible read-only helper needs no new definition of a
/// pointer it receives by reference. Keeping the reaching definition also
/// keeps copies of that pointer tied to the buffer they share.
fn no_op_pointer_calls(root: Node<'_>, code: &[u8]) -> BTreeSet<usize> {
    use super::cpp_variadic_defaults::named_function;

    // The proof searches the unexpanded source for competing declarations.
    // Do not rely on it where preprocessing can hide one.
    if code
        .windows(2)
        .any(|w| matches!(w, b"\\\n" | b"\\\r" | b"\\u" | b"\\U" | b"%:" | b"??"))
        || root.named_children(&mut root.walk()).any(|item| {
            item.kind().starts_with("preproc_")
                && (item.kind() != "preproc_include"
                    || item
                        .child_by_field_name("path")
                        .is_none_or(|p| p.kind() != "system_lib_string"))
        })
    {
        return BTreeSet::new();
    }
    let after_includes = root
        .named_children(&mut root.walk())
        .filter(|item| item.kind() == "preproc_include")
        .map(|item| item.end_byte())
        .max()
        .unwrap_or(0);
    let mut candidates = BTreeMap::new();
    for item in root.named_children(&mut root.walk()) {
        if item.fkind() != "function_definition"
            || item.has_error()
            || item.start_byte() < after_includes
        {
            continue;
        }
        let Some((name, decl)) = named_function(item, code) else {
            continue;
        };
        let Some(body) = item.child_by_field_name("body") else {
            continue;
        };
        let Some(params) = decl.child_by_field_name("parameters") else {
            continue;
        };
        let formals: Option<Vec<_>> = params
            .named_children(&mut params.walk())
            .filter(|p| !p.is_extra())
            .map(|p| read_only_formal(p, code))
            .collect();
        let Some(formals) = formals.filter(|params| {
            params
                .iter()
                .any(|formal| matches!(formal.ty, ReadOnlyFormalType::Pointer(_)))
        }) else {
            continue;
        };
        if params
            .children(&mut params.walk())
            .any(|n| n.kind() == "...")
        {
            continue;
        }
        let no_op = formals
            .iter()
            .all(|formal| matches!(formal.ty, ReadOnlyFormalType::Pointer(_)))
            && body
                .named_children(&mut body.walk())
                .filter(|n| !n.is_extra())
                .all(|stmt| {
                    if stmt.fkind() == "return_statement" {
                        return stmt.named_children(&mut stmt.walk()).all(|n| n.is_extra());
                    }
                    if stmt.fkind() != "expression_statement" {
                        return false;
                    }
                    let Some(expr) = stmt
                        .named_children(&mut stmt.walk())
                        .find(|n| !n.is_extra())
                    else {
                        return true;
                    };
                    // An explicit `(void) arg` on a built-in pointer only discards its value.
                    expr.fkind() == "cast_expression"
                        && expr
                            .child_by_field_name("type")
                            .and_then(|t| node_str(t, code))
                            == Some("void")
                        && expr
                            .child_by_field_name("value")
                            .filter(|v| v.fkind() == "identifier")
                            .and_then(|v| node_str(v, code))
                            .is_some_and(|name| {
                                formals.iter().any(|formal| formal.name == Some(name))
                            })
                });
        if (no_op || returns_read_only_pointer(item, decl, &formals, code))
            && let Some(ident) = decl.child_by_field_name("declarator")
        {
            candidates.insert(name, (ident.start_byte(), item.end_byte(), formals, !no_op));
        }
    }
    if candidates.is_empty() {
        return BTreeSet::new();
    }

    let mut shadowed = BTreeSet::new();
    let mut caller_names = BTreeMap::new();
    let mut result = Vec::new();
    let mut stack = vec![(root, None)];
    while let Some((n, caller)) = stack.pop() {
        let caller = match n.fkind() {
            "function_definition" if n.parent() == Some(root) && !n.has_error() => Some(n),
            "function_definition" | "lambda_expression" | "field_declaration_list" => None,
            "using_declaration" => return BTreeSet::new(),
            other if n.parent() != Some(root) && other.starts_with("preproc_") => {
                return BTreeSet::new();
            }
            _ => caller,
        };
        stack.extend(n.named_children(&mut n.walk()).map(|child| (child, caller)));
        if !matches!(
            n.fkind(),
            "identifier" | "field_identifier" | "type_identifier"
        ) {
            continue;
        }
        let Some((name, (declaration, after, formals, selector))) =
            node_str(n, code).and_then(|name| candidates.get_key_value(name))
        else {
            continue;
        };
        // Only the new returning selector shape needs the constructor veto.
        // Preserve the established no-op proof for void helpers.
        if n.fkind() == "type_identifier" && !selector {
            continue;
        }
        if n.start_byte() == *declaration {
            continue;
        }
        let Some(call) = n.parent().filter(|call| {
            call.fkind() == "call_expression" && call.child_by_field_name("function") == Some(n)
        }) else {
            shadowed.insert(*name);
            continue;
        };
        let Some(statement) = call
            .parent()
            .filter(|p| p.fkind() == "expression_statement")
        else {
            continue;
        };
        let Some(caller) = caller.filter(|caller| named_function(*caller, code).is_some()) else {
            continue;
        };
        let Some(arguments) = call.child_by_field_name("arguments") else {
            continue;
        };
        if call.start_byte() < *after
            || arguments
                .named_children(&mut arguments.walk())
                .filter(|argument| !argument.is_extra())
                .count()
                != formals.len()
        {
            continue;
        }
        let scan = caller_names
            .entry(caller.start_byte())
            .or_insert_with(|| scan(caller, code));
        if arguments
            .named_children(&mut arguments.walk())
            .filter(|argument| !argument.is_extra())
            .zip(formals)
            .all(|(arg, formal)| match formal.ty {
                ReadOnlyFormalType::Pointer(pointee) => {
                    arg.fkind() == "identifier"
                        && node_str(arg, code)
                            .and_then(|name| scan.builtin_pointer(name, arg.start_byte(), code))
                            .map(str::as_bytes)
                            == Some(pointee)
                }
                ReadOnlyFormalType::Bool => matches!(arg.fkind(), "true" | "false"),
            })
        {
            result.push((*name, statement.start_byte()));
        }
    }
    result
        .into_iter()
        .filter_map(|(name, offset)| (!shadowed.contains(name)).then_some(offset))
        .collect()
}

/// The actual type of a plain pointer in a direct, one-argument call.
/// Use the original argument AST, since CFG naming can rewrite a local
/// reference to its referent or give a shadowed name a scoped key.
fn direct_pointer_argument<'a>(
    func: Node<'_>,
    info: &NodeInfo,
    bindings: &mut Option<Scan>,
    code: &'a [u8],
) -> Option<&'a str> {
    let (start, end) = info.ast.span;
    let statement = func.descendant_for_byte_range(start, end)?;
    let call = match statement.fkind() {
        "call_expression" => statement,
        "expression_statement" => statement
            .named_children(&mut statement.walk())
            .find(|n| !n.is_extra())?,
        _ => return None,
    };
    if call.fkind() != "call_expression" {
        return None;
    }
    let callee = call
        .child_by_field_name("function")
        .filter(|n| n.fkind() == "identifier")?;
    let callee_name = node_str(callee, code)?;
    if info.call.callee.as_deref() != Some(callee_name) {
        return None;
    }
    let args = call.child_by_field_name("arguments")?;
    let mut cursor = args.walk();
    let mut args = args.named_children(&mut cursor).filter(|n| !n.is_extra());
    let arg = args.next().filter(|n| n.fkind() == "identifier")?;
    if args.next().is_some() {
        return None;
    }
    let bindings = bindings.get_or_insert_with(|| scan(func, code));
    if bindings
        .decls
        .get(callee_name)
        .is_some_and(|decls| visible(decls, callee.start_byte()).is_some())
    {
        return None;
    }
    bindings.builtin_pointer(node_str(arg, code)?, arg.start_byte(), code)
}

/// Exact pointer bindings outrank known other types. Typedefs and other
/// unmodeled formals may conceal another exact match, so leave those calls
/// undecided. Equal-rank matches must agree on whether they bind a reference.
fn exact_pointer_writeback(pointee: &str, candidates: &[&Signature]) -> Option<bool> {
    let mut reference = None;
    for signature in candidates {
        match signature.single_pointer_formal.as_ref()? {
            PointerFormal::BuiltinPointer(ty) if ty == pointee => {
                let writes = signature.references.contains(&0);
                if reference.is_some_and(|was| was != writes) {
                    return None;
                }
                reference = Some(writes);
            }
            _ => {}
        }
    }
    reference
}

/// Reference signatures declared in the scanned headers. Only a preceding,
/// direct quoted include makes a header's free functions visible to a caller.
/// A header declaration alone leaves pointer rebinding unknown. Only
/// references to value objects receive a fresh definition from this pass.
#[derive(Debug)]
pub struct CppReferenceHeaders(BTreeMap<PathBuf, BTreeMap<String, Vec<Signature>>>);

impl CppReferenceHeaders {
    pub(crate) fn collect(files: &[PathBuf]) -> Option<Self> {
        use super::cpp_variadic_defaults::file_items;

        if !files
            .iter()
            .any(|p| crate::utils::ext::lowercase_ext(p) == Some("cpp"))
        {
            return None;
        }
        let mut parser = Parser::new();
        parser
            .set_language(&tree_sitter_cpp::LANGUAGE.into())
            .ok()?;
        let mut headers = BTreeMap::new();
        for path in files {
            let is_header = path.extension().and_then(|e| e.to_str()).is_some_and(|e| {
                ["h", "hh", "hpp", "hxx", "h++"]
                    .iter()
                    .any(|ext| e.eq_ignore_ascii_case(ext))
            });
            if !is_header {
                continue;
            }
            let Ok(code) = std::fs::read(path) else {
                continue;
            };
            let Some(tree) = parser.parse(&code, None) else {
                continue;
            };
            let nominal_types = file_nominal_types(tree.root_node(), &code);
            let mut by_name: BTreeMap<String, Vec<Signature>> = BTreeMap::new();
            for item in file_items(tree.root_node(), &code) {
                if !matches!(item.kind(), "declaration" | "function_definition") || item.has_error()
                {
                    continue;
                }
                for declarator in item.children_by_field_name("declarator", &mut item.walk()) {
                    let Some(decl) = super::params::c_function_declarator_from(declarator) else {
                        continue;
                    };
                    let Some(name) = decl
                        .child_by_field_name("declarator")
                        .filter(|name| name.kind() == "identifier")
                        .and_then(|name| node_str(name, &code))
                    else {
                        continue;
                    };
                    let Some(params) = decl.child_by_field_name("parameters") else {
                        continue;
                    };
                    by_name
                        .entry(name.to_owned())
                        .or_default()
                        .push(Signature::from_parameters(
                            params,
                            &code,
                            Some(&nominal_types),
                        ));
                }
            }
            if !by_name.is_empty() {
                headers.insert(path.clone(), by_name);
            }
        }
        // A by-value header declaration can compete with a reference
        // overload declared only in the caller's source file.
        (!headers.is_empty()).then_some(Self(headers))
    }

    pub(crate) fn fingerprint(&self) -> u64 {
        crate::summary::deps::fp_value(&self.0)
    }

    pub(crate) fn apply(&self, file: &Path, root: Node<'_>, code: &[u8], cfg: &mut super::FileCfg) {
        let Some(parent) = file.parent() else { return };
        let mut visible: BTreeMap<&str, Vec<(usize, &Signature)>> = BTreeMap::new();
        for item in super::cpp_variadic_defaults::file_items(root, code) {
            if item.kind() != "preproc_include" {
                continue;
            }
            let Some(header) = item
                .child_by_field_name("path")
                .filter(|p| p.kind() == "string_literal")
                .and_then(|p| node_str(p, code))
                .and_then(|s| s.strip_prefix('"')?.strip_suffix('"'))
                .and_then(|s| self.0.get(&parent.join(s)))
            else {
                continue;
            };
            for (name, signatures) in header {
                visible
                    .entry(name)
                    .or_default()
                    .extend(signatures.iter().map(|sig| (item.end_byte(), sig)));
            }
        }
        if visible.is_empty() {
            return;
        }
        let header_names = visible.keys().copied().collect();
        let local_signatures = reference_signatures(root, code, Some(&header_names));
        for body in &mut cfg.bodies {
            if !body.meta.func_key.as_ref().is_some_and(|key| {
                key.kind == crate::symbol::FuncKind::Function && key.container.is_empty()
            }) {
                continue;
            }
            let func = root
                .descendant_for_byte_range(body.meta.span.0, body.meta.span.1)
                .filter(|node| node.fkind() == "function_definition" && !node.has_error());
            let mut bindings = None;
            for info in body.graph.node_weights_mut() {
                if info.call.cpp_indirect_call
                    || info.call.outer_callee.is_some()
                    || info.call.receiver.is_some()
                {
                    continue;
                }
                let Some(name) = info.call.callee.as_deref() else {
                    continue;
                };
                let Some(signatures) = visible.get(name) else {
                    continue;
                };
                let arity = info.call.arg_uses.len();
                let mut accepted = signatures
                    .iter()
                    .filter(|(after, s)| *after <= info.ast.span.0 && s.accepts(arity))
                    .map(|&(_, s)| s);
                let Some(first) = accepted.next() else {
                    continue;
                };
                let candidates: Vec<_> = std::iter::once(first)
                    .chain(accepted)
                    .chain(
                        local_signatures
                            .get(name)
                            .into_iter()
                            .flatten()
                            .filter(|sig| sig.accepts(arity) && sig.after <= info.ast.span.0),
                    )
                    .collect();
                if info.call.reference_out_args.is_empty()
                    && candidates.iter().all(|sig| sig.references.is_empty())
                {
                    continue;
                }
                if arity == 1
                    && plain_argument(info, 0).is_some()
                    && let Some(func) = func
                    && let Some(pointee) = direct_pointer_argument(func, info, &mut bindings, code)
                {
                    if exact_pointer_writeback(pointee, &candidates) == Some(false)
                        && !library_reference_args(name, arity).contains(&0)
                    {
                        info.call.reference_out_args.retain(|&pos| pos != 0);
                    }
                    continue;
                }

                // A header can add a value-object writeback where all
                // declarations agree. Leave existing local marks alone
                // where argument types and overload selection are unknown.
                let mut added: Vec<usize> = first
                    .references
                    .iter()
                    .copied()
                    .filter(|&pos| {
                        plain_argument(info, pos).is_some()
                            && candidates.iter().all(|sig| sig.value_reference(pos))
                    })
                    .collect();
                if !added.is_empty() {
                    info.call.reference_out_args.append(&mut added);
                    info.call.reference_out_args.sort_unstable();
                    info.call.reference_out_args.dedup();
                }
            }
        }
    }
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
        reference_signatures(root, code, None)
    } else {
        BTreeMap::new()
    };
    let no_op_calls = if signatures.is_empty() {
        BTreeSet::new()
    } else {
        no_op_pointer_calls(root, code)
    };
    for body in bodies.iter_mut() {
        for idx in body.graph.node_indices() {
            let info = &mut body.graph[idx];
            // Reference writebacks require a direct caller binding. A callback
            // must keep aliases to the argument's existing storage connected.
            if info.call.cpp_indirect_call
                || info.call.outer_callee.is_some()
                || (info.taint.labels.is_empty() && no_op_calls.contains(&info.ast.span.0))
            {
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
