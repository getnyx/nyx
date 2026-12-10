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
//! names declared more than once in the function, uses before the
//! declaration or outside its block, functions with inline assembly, a target
//! whose name the function declares again (a parameter, local or nested
//! function), and two or more distinct targets.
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

/// Parent links of one function's nodes, recorded by the walk that indexes
/// the function.  `Node::parent` searches down from the root, so its cost
/// grows with the siblings it passes; a long function body would make every
/// lookup linear.
struct Parents<'t>(BTreeMap<usize, Node<'t>>);

impl<'t> Parents<'t> {
    fn of(&self, n: Node<'t>) -> Option<Node<'t>> {
        self.0.get(&n.id()).copied().or_else(|| n.parent())
    }
}

/// Proven target of each local pointer of one function, by pointer name, with
/// the byte span from the pointer's declaration to the end of its block.
type FunctionTargets = BTreeMap<String, (String, usize, usize)>;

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
    /// Proven pointer targets per function span.
    functions: BTreeMap<(usize, usize), FunctionTargets>,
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
        Some((name, func)) => {
            proven_target(call, func, name, lang, code).unwrap_or_else(|| format!("(*{name})"))
        }
        None => callee,
    }
}

/// The proven target of the call `call` through the local pointer `name` of
/// the function `func`.
fn proven_target(
    call: Node<'_>,
    func: Node<'_>,
    name: &str,
    lang: &str,
    code: &[u8],
) -> Option<String> {
    let arity = call_arity(call)?;
    CURRENT.with_borrow_mut(|cell| {
        let mut local = Cache::default();
        let Cache { file, functions } = cell.as_mut().unwrap_or(&mut local);
        let file = file.get_or_insert_with(|| {
            let mut root = func;
            while let Some(p) = root.parent() {
                root = p;
            }
            file_facts(root, code)
        });
        if file.macro_words.contains(name) {
            return None;
        }
        let targets = functions
            .entry((func.start_byte(), func.end_byte()))
            .or_insert_with(|| function_targets(func, lang, code, file));
        let (target, start, end) = targets.get(name)?;
        let arities = file.functions.get(target)?;
        (call.start_byte() >= *start
            && call.end_byte() <= *end
            && arities.iter().all(|p| p.accepts(arity)))
        .then(|| target.clone())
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
fn is_test_read<'t>(id: Node<'t>, code: &[u8], parents: &Parents<'t>) -> bool {
    let Some(p) = parents.of(id) else {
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
        "parenthesized_expression" => parents.of(p).is_some_and(|g| {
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
fn is_call_position<'t>(id: Node<'t>, code: &[u8], parents: &Parents<'t>) -> bool {
    let mut n = id;
    loop {
        let Some(p) = parents.of(n) else {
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
fn declaration_of<'t>(id: Node<'t>, parents: &Parents<'t>) -> Option<Node<'t>> {
    let mut n = id;
    loop {
        let p = parents.of(n)?;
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
fn declares_function_pointer<'t>(
    decl: Node<'t>,
    id: Node<'t>,
    lang: &str,
    parents: &Parents<'t>,
) -> bool {
    let mut pointers = 0;
    let mut n = id;
    while let Some(p) = parents.of(n) {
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

/// The proven targets of the local pointers of `func`, from one walk over its
/// identifiers.  Empty when the function has inline assembly.
fn function_targets(func: Node<'_>, lang: &str, code: &[u8], file: &FileFacts) -> FunctionTargets {
    let mut by_name: BTreeMap<&str, Vec<Node<'_>>> = BTreeMap::new();
    let mut parents = Parents(BTreeMap::new());
    // Functions defined inside `func` (GNU C nested functions, members of a
    // local C++ class), whose names hide the file's functions there.
    let mut nested = BTreeSet::new();
    let mut stack = vec![func];
    while let Some(n) = stack.pop() {
        match n.fkind() {
            "gnu_asm_expression" | "asm_statement" => return FunctionTargets::new(),
            "identifier" => by_name.entry(text(n, code)).or_default().push(n),
            "function_definition" if n.id() != func.id() => {
                if let Some((name, _)) = n
                    .child_by_field_name("declarator")
                    .and_then(|d| function_declarator(d, code))
                {
                    nested.insert(name);
                }
            }
            _ => {}
        }
        let mut cursor = n.walk();
        for c in n.children(&mut cursor) {
            parents.0.insert(c.id(), n);
            stack.push(c);
        }
    }
    // Names `func` declares as a parameter, a local or a nested function,
    // which make a designator spelled that way something other than the
    // file's function.  Collected once, so a function whose many pointers
    // share one target stays linear.
    let mut declared: BTreeSet<&str> = nested.iter().map(String::as_str).collect();
    declared.extend(by_name.iter().filter_map(|(name, uses)| {
        uses.iter()
            .any(|u| declaration_of(*u, &parents).is_some())
            .then_some(*name)
    }));
    let declared_here = |name: &str| declared.contains(name);
    by_name
        .iter()
        .filter_map(|(name, uses)| {
            let target = pointer_target(name, uses, lang, code, file, &parents, &declared_here)?;
            Some((name.to_string(), target))
        })
        .collect()
}

/// The one function every definition of the pointer `name`, whose
/// occurrences in the function are `uses`, assigns, when the proof in the
/// module comment holds, with the byte span from the declaration to the end
/// of its block (only calls inside it read this pointer).
fn pointer_target<'t>(
    name: &str,
    uses: &[Node<'t>],
    lang: &str,
    code: &[u8],
    file: &FileFacts,
    parents: &Parents<'t>,
    declared_here: &dyn Fn(&str) -> bool,
) -> Option<(String, usize, usize)> {
    let mut declaration = None;
    let mut targets = BTreeSet::new();
    for id in uses {
        if let Some(decl) = declaration_of(*id, parents) {
            if declaration.is_some()
                || decl.fkind() != "declaration"
                || storage(decl, code, "extern")
                || !declares_function_pointer(decl, *id, lang, parents)
            {
                return None;
            }
            let init = std::iter::successors(parents.of(*id), |p| parents.of(*p))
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
        } else if !is_call_position(*id, code, parents) && !is_test_read(*id, code, parents) {
            let p = parents.of(*id)?;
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
    // Every use must sit inside the block that declares the pointer and
    // after the declaration, so no occurrence names a different entity (an
    // outer variable of the same name read before the declaration) and the
    // call reads this one.
    let declaration = declaration?;
    let block = parents.of(declaration)?;
    let inside = |n: Node<'_>| {
        n.start_byte() >= declaration.start_byte() && n.end_byte() <= block.end_byte()
    };
    if !uses.iter().all(|u| inside(*u)) {
        return None;
    }
    let mut targets = targets.into_iter();
    let target = targets.next()?;
    if targets.next().is_some()
        || target == name
        || !file.functions.contains_key(target)
        || declared_here(target)
    {
        return None;
    }
    Some((
        target.to_string(),
        declaration.start_byte(),
        block.end_byte(),
    ))
}
