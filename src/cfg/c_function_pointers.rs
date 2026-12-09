//! Calls through a C / C++ local function pointer whose target is proven.
//!
//! `fp(x)` where `fp` is a local variable is lowered as a call to `(*fp)`,
//! which resolves to nothing.  When every value the variable can hold is the
//! same function designator (`f` or `&f`) of a function this file defines or
//! declares with the call's arity, the call is a call to that function and is
//! named after it, so summaries, taint and the resource state engine treat it
//! like the direct call `f(x)`.
//!
//! The proof is flow insensitive.  It reads every occurrence of the name in
//! the enclosing function and refuses when any occurrence could change the
//! variable other than a plain `fp = <designator>` assignment: the address is
//! taken, it is passed or copied anywhere (a C++ reference parameter or
//! binding could write it), it is updated, assigned a cast, a call result, a
//! conditional or another variable, or a macro body names it.  It also
//! refuses parameters, `extern` locals, uninitialised `static` locals, arrays,
//! names declared more than once in the function, uses outside the declaring
//! block, functions with inline assembly, and two or more distinct targets.
use super::fast_kind::FastKind;
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use tree_sitter::Node;

/// Arguments a function declarator accepts.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Params {
    Exactly(usize),
    /// `n` named parameters and `...`.
    AtLeast(usize),
    /// Default arguments or a list the analysis does not read.
    Unknown,
}

impl Params {
    fn accepts(self, arity: usize) -> bool {
        match self {
            Params::Exactly(n) => arity == n,
            Params::AtLeast(n) => arity >= n,
            Params::Unknown => false,
        }
    }
}

/// Proven target and the byte span of the block declaring the pointer.
type Target = Option<(String, usize, usize)>;

/// File-level facts: the parameter lists of the functions the file defines
/// or declares, names the file declares as anything else, and identifiers
/// used in macro bodies.
#[derive(Default)]
struct FileFacts {
    functions: BTreeMap<String, Vec<Params>>,
    variables: BTreeSet<String>,
    macro_words: BTreeSet<String>,
}

#[derive(Default)]
struct Cache {
    file: Option<FileFacts>,
    /// Proven target and the byte span of the block declaring the pointer,
    /// per (function span, pointer name).
    targets: BTreeMap<(usize, usize, String), Target>,
}

thread_local! {
    static CURRENT: RefCell<Option<Cache>> = const { RefCell::new(None) };
}

/// Per-file cache, cleared when the scope drops.
pub(super) struct FileScope(Option<Cache>);

impl FileScope {
    pub(super) fn enter() -> Self {
        Self(CURRENT.with_borrow_mut(|cell| cell.replace(Cache::default())))
    }
}

impl Drop for FileScope {
    fn drop(&mut self) {
        CURRENT.with_borrow_mut(|cell| *cell = self.0.take());
    }
}

/// The callee of the C / C++ call `call`, spelled `callee` from its syntax,
/// as `CallMeta::callee` names it: a call through a local function pointer
/// is named after the proven target function, or `(*name)` when the target
/// is not proven.  Other calls keep `callee`.
pub(in crate::cfg) fn spelled_callee(
    call: Node<'_>,
    callee: String,
    lang: &str,
    code: &[u8],
) -> String {
    if !matches!(lang, "c" | "cpp") {
        return callee;
    }
    match super::helpers::c_callee_local_pointer(call, &callee, code) {
        Some(name) => proven_target(call, name, lang, code).unwrap_or_else(|| format!("(*{name})")),
        None => callee,
    }
}

fn proven_target(call: Node<'_>, name: &str, lang: &str, code: &[u8]) -> Option<String> {
    let arity = call_arity(call)?;
    let mut func = call;
    while func.fkind() != "function_definition" {
        func = func.parent()?;
    }
    let mut root = func;
    while let Some(p) = root.parent() {
        root = p;
    }
    CURRENT.with_borrow_mut(|cell| {
        let mut local = Cache::default();
        let cache = cell.as_mut().unwrap_or(&mut local);
        let file = cache.file.get_or_insert_with(|| file_facts(root, code));
        if file.macro_words.contains(name) {
            return None;
        }
        let key = (func.start_byte(), func.end_byte(), name.to_string());
        let target = match cache.targets.get(&key) {
            Some(t) => t.clone(),
            None => {
                let t = pointer_target(func, name, lang, code, file);
                cache.targets.insert(key, t.clone());
                t
            }
        };
        let (target, start, end) = target?;
        let arities = cache.file.as_ref()?.functions.get(&target)?;
        (call.start_byte() >= start
            && call.end_byte() <= end
            && arities.iter().all(|p| p.accepts(arity)))
        .then_some(target)
    })
}

fn named(n: Node<'_>) -> impl Iterator<Item = Node<'_>> {
    let mut cursor = n.walk();
    n.named_children(&mut cursor)
        .filter(|c| !c.is_extra())
        .collect::<Vec<_>>()
        .into_iter()
}

fn call_arity(call: Node<'_>) -> Option<usize> {
    let args = call.child_by_field_name("arguments")?;
    (args.fkind() == "argument_list").then(|| named(args).count())
}

fn text<'a>(n: Node<'_>, code: &'a [u8]) -> &'a str {
    n.utf8_text(code).unwrap_or_default()
}

/// The declarator chain below `decl` down to its name, without the wrappers
/// that keep it a single object: `*`, `&`, parentheses and a function
/// declarator whose own declarator is one of those.
fn declared_name(mut decl: Node<'_>) -> Option<Node<'_>> {
    loop {
        match decl.fkind() {
            "identifier" => return Some(decl),
            "init_declarator"
            | "pointer_declarator"
            | "reference_declarator"
            | "function_declarator"
            | "array_declarator"
            | "attributed_declarator" => {
                decl = decl
                    .child_by_field_name("declarator")
                    .or_else(|| named(decl).next())?;
            }
            "parenthesized_declarator" => decl = named(decl).next()?,
            _ => return None,
        }
    }
}

/// The arguments a function declarator's parameter list accepts.
fn parameter_count(params: Node<'_>, code: &[u8]) -> Params {
    let mut cursor = params.walk();
    let variadic = params
        .children(&mut cursor)
        .any(|c| matches!(c.kind(), "..." | "variadic_parameter"));
    let mut count = 0;
    for p in named(params) {
        match p.fkind() {
            "parameter_declaration" => {
                let is_void = p.child_by_field_name("declarator").is_none()
                    && p.child_by_field_name("type")
                        .is_some_and(|t| text(t, code) == "void");
                if !is_void {
                    count += 1;
                }
            }
            "variadic_parameter" => {}
            _ => return Params::Unknown,
        }
    }
    if variadic {
        Params::AtLeast(count)
    } else {
        Params::Exactly(count)
    }
}

/// `(name, parameter count)` when `decl` declares a function (not a pointer
/// to one): the declarator is a function declarator named by a plain
/// identifier, under any number of return-type `*` / `&` wrappers.
fn function_declarator(mut decl: Node<'_>, code: &[u8]) -> Option<(String, Params)> {
    loop {
        match decl.fkind() {
            "pointer_declarator" | "reference_declarator" | "attributed_declarator" => {
                decl = decl
                    .child_by_field_name("declarator")
                    .or_else(|| named(decl).next())?;
            }
            "function_declarator" => {
                let inner = decl.child_by_field_name("declarator")?;
                if inner.fkind() != "identifier" {
                    return None;
                }
                let params = decl.child_by_field_name("parameters")?;
                return Some((text(inner, code).to_string(), parameter_count(params, code)));
            }
            _ => return None,
        }
    }
}

fn file_facts(root: Node<'_>, code: &[u8]) -> FileFacts {
    let mut facts = FileFacts::default();
    let mut stack = vec![root];
    while let Some(n) = stack.pop() {
        match n.fkind() {
            "function_definition" => {
                if let Some(d) = n.child_by_field_name("declarator")
                    && let Some((name, count)) = function_declarator(d, code)
                {
                    facts.functions.entry(name).or_default().push(count);
                }
            }
            "declaration" => {
                let mut cursor = n.walk();
                for d in n.children_by_field_name("declarator", &mut cursor) {
                    if let Some((name, count)) = function_declarator(d, code) {
                        facts.functions.entry(name).or_default().push(count);
                    } else if let Some(id) = declared_name(d) {
                        facts.variables.insert(text(id, code).to_string());
                    }
                }
            }
            "preproc_def" | "preproc_function_def" => {
                if let Some(v) = n.child_by_field_name("value") {
                    for w in text(v, code)
                        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                        .filter(|w| !w.is_empty())
                    {
                        facts.macro_words.insert(w.to_string());
                    }
                }
            }
            "translation_unit"
            | "declaration_list"
            | "linkage_specification"
            | "namespace_definition"
            | "preproc_if"
            | "preproc_ifdef"
            | "preproc_else"
            | "preproc_elif"
            | "preproc_elifdef" => {
                let mut cursor = n.walk();
                for c in n.named_children(&mut cursor) {
                    stack.push(c);
                }
            }
            _ => {}
        }
    }
    // A name declared both ways is not a plain function designator.
    let variables = &facts.variables;
    facts.functions.retain(|name, _| !variables.contains(name));
    facts
}

/// The function named by the designator `value` (`f`, `&f`, `(f)`).
fn designator<'a>(value: Node<'_>, code: &'a [u8]) -> Option<&'a str> {
    let mut v = value;
    loop {
        match v.fkind() {
            "parenthesized_expression" => v = named(v).next()?,
            "pointer_expression"
                if v.child_by_field_name("operator")
                    .is_some_and(|o| text(o, code) == "&") =>
            {
                v = v.child_by_field_name("argument")?;
            }
            "identifier" => return Some(text(v, code)),
            _ => return None,
        }
    }
}

/// Whether `id` (an occurrence of the pointer name) only reads the value to
/// test it: `if (fp)`, `fp != NULL`, `!fp`, `fp && ..`, `fp ? .. : ..`.
fn is_test_read(id: Node<'_>, code: &[u8]) -> bool {
    let Some(p) = id.parent() else {
        return false;
    };
    let operator = |n: Node<'_>| n.child_by_field_name("operator").map(|o| text(o, code));
    match p.fkind() {
        "binary_expression" => matches!(operator(p), Some("==" | "!=" | "&&" | "||")),
        "unary_expression" => operator(p) == Some("!"),
        "conditional_expression" => p
            .child_by_field_name("condition")
            .is_some_and(|c| c.id() == id.id()),
        // C++ `if (fp)` / `while (fp)`.
        "condition_clause" => true,
        // C `if (fp)` / `while (fp)` / `do .. while (fp)`.
        "parenthesized_expression" => p.parent().is_some_and(|g| {
            matches!(
                g.fkind(),
                "if_statement" | "while_statement" | "do_statement"
            ) && g
                .child_by_field_name("condition")
                .is_some_and(|c| c.id() == p.id())
        }),
        _ => false,
    }
}

/// Whether `id` is the function position of a call, directly (`fp(x)`) or
/// through a dereference (`(*fp)(x)`).
fn is_call_position(id: Node<'_>, code: &[u8]) -> bool {
    let mut n = id;
    loop {
        let Some(p) = n.parent() else {
            return false;
        };
        match p.fkind() {
            "call_expression" => {
                return p
                    .child_by_field_name("function")
                    .is_some_and(|f| f.id() == n.id());
            }
            "parenthesized_expression" => n = p,
            "pointer_expression"
                if p.child_by_field_name("operator")
                    .is_some_and(|o| text(o, code) == "*") =>
            {
                n = p;
            }
            _ => return false,
        }
    }
}

/// The declaration that `id` names, when `id` is the name in a declarator.
fn declaration_of(id: Node<'_>) -> Option<Node<'_>> {
    let mut n = id;
    loop {
        let p = n.parent()?;
        match p.fkind() {
            "declaration" | "parameter_declaration" | "optional_parameter_declaration" => {
                let mut cursor = p.walk();
                let named_here = p
                    .children_by_field_name("declarator", &mut cursor)
                    .any(|d| d.id() == n.id());
                return named_here.then_some(p);
            }
            "init_declarator"
            | "pointer_declarator"
            | "reference_declarator"
            | "function_declarator"
            | "array_declarator"
            | "parenthesized_declarator"
            | "attributed_declarator" => {
                if p.child_by_field_name("declarator")
                    .is_some_and(|d| d.id() != n.id())
                {
                    return None;
                }
                if p.fkind() == "init_declarator"
                    && p.child_by_field_name("value")
                        .is_some_and(|v| v.id() == n.id())
                {
                    return None;
                }
                n = p;
            }
            _ => return None,
        }
    }
}

/// Whether the declaration declares an object that holds a function pointer
/// and nothing else.  In C anything that is called is one, so only arrays
/// and pointers to pointers are refused.  In C++ a called object can also be
/// a class with `operator()`, so the declarator must spell a pointer to
/// function or the type must be `auto`.
fn declares_function_pointer(decl: Node<'_>, id: Node<'_>, lang: &str) -> bool {
    let mut pointers = 0;
    let mut n = id;
    while let Some(p) = n.parent() {
        if p.id() == decl.id() {
            break;
        }
        match p.fkind() {
            "array_declarator" | "reference_declarator" => return false,
            "pointer_declarator" => pointers += 1,
            "function_declarator" => return pointers == 1,
            _ => {}
        }
        n = p;
    }
    pointers <= 1
        && (lang == "c"
            || decl
                .child_by_field_name("type")
                .is_some_and(|t| matches!(t.fkind(), "placeholder_type_specifier" | "auto")))
}

fn storage(decl: Node<'_>, code: &[u8], class: &str) -> bool {
    named(decl).any(|c| c.fkind() == "storage_class_specifier" && text(c, code) == class)
}

/// The one function every definition of `name` in `func` assigns, when the
/// proof in the module comment holds, with the byte span of the block that
/// declares the pointer (only calls inside it read this pointer).
fn pointer_target(
    func: Node<'_>,
    name: &str,
    lang: &str,
    code: &[u8],
    file: &FileFacts,
) -> Option<(String, usize, usize)> {
    let mut uses = Vec::new();
    let mut stack = vec![func];
    while let Some(n) = stack.pop() {
        match n.fkind() {
            "gnu_asm_expression" | "asm_statement" => return None,
            "identifier" if text(n, code) == name => uses.push(n),
            _ => {}
        }
        let mut cursor = n.walk();
        for c in n.children(&mut cursor) {
            stack.push(c);
        }
    }
    let mut declaration = None;
    let mut targets = BTreeSet::new();
    for id in &uses {
        if let Some(decl) = declaration_of(*id) {
            if declaration.is_some()
                || decl.fkind() != "declaration"
                || storage(decl, code, "extern")
                || !declares_function_pointer(decl, *id, lang)
            {
                return None;
            }
            let init = std::iter::successors(id.parent(), |p| p.parent())
                .take_while(|p| p.id() != decl.id())
                .find(|p| p.fkind() == "init_declarator")
                .and_then(|i| i.child_by_field_name("value"));
            match init {
                Some(v) => {
                    targets.insert(designator(v, code)?);
                }
                None if storage(decl, code, "static") => return None,
                None => {}
            }
            declaration = Some(decl);
        } else if !is_call_position(*id, code) && !is_test_read(*id, code) {
            let p = id.parent()?;
            let plain_write = p.fkind() == "assignment_expression"
                && p.child_by_field_name("left")
                    .is_some_and(|l| l.id() == id.id())
                && p.child_by_field_name("operator")
                    .is_some_and(|o| text(o, code) == "=");
            if !plain_write {
                return None;
            }
            targets.insert(designator(p.child_by_field_name("right")?, code)?);
        }
    }
    // Every use must sit inside the block that declares the pointer, so no
    // occurrence names a different entity and the call reads this one.
    let block = declaration?.parent()?;
    let inside =
        |n: Node<'_>| n.start_byte() >= block.start_byte() && n.end_byte() <= block.end_byte();
    if !uses.iter().all(|u| inside(*u)) {
        return None;
    }
    let mut targets = targets.into_iter();
    let target = targets.next()?;
    if targets.next().is_some()
        || target == name
        || !file.functions.contains_key(target)
        || uses_declared_as_local(func, target, code)
    {
        return None;
    }
    Some((target.to_string(), block.start_byte(), block.end_byte()))
}

/// Whether `func` declares `name` as a parameter or local, which would make a
/// designator spelled `name` a variable rather than the file's function.
fn uses_declared_as_local(func: Node<'_>, name: &str, code: &[u8]) -> bool {
    let mut stack = vec![func];
    while let Some(n) = stack.pop() {
        if n.fkind() == "identifier" && text(n, code) == name && declaration_of(n).is_some() {
            return true;
        }
        let mut cursor = n.walk();
        for c in n.children(&mut cursor) {
            stack.push(c);
        }
    }
    false
}
