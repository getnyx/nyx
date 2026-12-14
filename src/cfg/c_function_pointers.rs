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
//! conditional or another variable, or a source or project header macro can substitute or write it.  It also
//! refuses parameters, `extern` locals, uninitialised `static` locals, arrays,
//! names declared more than once in the function, uses before the
//! declaration or outside its block, functions with inline assembly, a target
//! whose name the function declares again (a parameter, local or nested
//! function), and two or more distinct targets. C++ additionally requires
//! an unambiguous free-function binding and built-in pointer tests. The
//! macro scan requires ordinary identifiers and does not join physical lines.
use super::c_identifier_macros;
use super::fast_kind::FastKind;
pub use callback_headers::CallbackMacroHeaders;
use callback_headers::Include;
use std::path::{Path, PathBuf};
use std::sync::Arc;

mod callback_headers;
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
#[derive(Default)]
struct Parents<'t> {
    links: BTreeMap<usize, (Node<'t>, bool)>,
    storage: BTreeMap<usize, Storage>,
}

impl<'t> Parents<'t> {
    fn of(&self, n: Node<'t>) -> Option<Node<'t>> {
        self.links.get(&n.id()).map(|&(parent, _)| parent)
    }

    fn is_declarator(&self, n: Node<'t>) -> bool {
        self.links
            .get(&n.id())
            .is_some_and(|&(_, declarator)| declarator)
    }
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum Storage {
    #[default]
    Automatic,
    External,
    Static,
}

/// Proven target of each local pointer of one function, by pointer name, with
/// the byte span from the pointer's declaration to the end of its block.
type FunctionTargets = BTreeMap<String, (String, usize, usize)>;

struct FileFunction {
    params: Params,
    start: usize,
    scope_end: usize,
}

/// File-level names that can be attributed to a free function, alongside
/// names whose binding a declaration or macro can change.
#[derive(Default)]
struct FileFacts {
    functions: BTreeMap<String, Vec<FileFunction>>,
    variables: BTreeSet<String>,
    macro_names: BTreeSet<String>,
    macro_words: BTreeSet<String>,
    opaque_macros: BTreeSet<String>,
    cpp_free_functions: BTreeSet<usize>,
    cpp_ambiguous: BTreeSet<String>,
    cpp_using_directive: bool,
}

#[derive(Default)]
struct Cache {
    file: Option<FileFacts>,
    header_macros: Option<Arc<CallbackMacroHeaders>>,
    path: PathBuf,
    /// Proven pointer targets per function span.
    functions: BTreeMap<(usize, usize), FunctionTargets>,
    /// Lexical bindings used to distinguish labeled C++ callbacks from direct calls.
    cpp_bindings: BTreeMap<(usize, usize), super::cpp_references::Scan>,
}

thread_local! {
    static CURRENT: RefCell<Option<Cache>> = const { RefCell::new(None) };
}

/// Per-file cache, cleared when the scope drops.
pub(super) struct FileScope(Option<Cache>);

impl FileScope {
    pub(super) fn enter(header_macros: Option<&Arc<CallbackMacroHeaders>>, path: &str) -> Self {
        let cache = Cache {
            header_macros: header_macros.cloned(),
            path: PathBuf::from(path),
            ..Cache::default()
        };
        Self(CURRENT.with_borrow_mut(|cell| cell.replace(cache)))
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
/// is not proven. Other calls keep `callee`. The second result indicates
/// whether the call uses a local pointer.
pub(in crate::cfg) fn spelled_callee(
    call: Node<'_>,
    callee: String,
    lang: &str,
    code: &[u8],
) -> (String, bool) {
    if !matches!(lang, "c" | "cpp") {
        return (callee, false);
    }
    match super::helpers::c_callee_local_pointer(call, &callee, code) {
        Some((name, func)) => {
            let target =
                proven_target(call, func, name, lang, code).unwrap_or_else(|| format!("(*{name})"));
            (target, true)
        }
        None => (callee, false),
    }
}

/// Whether a labeled C++ call uses a local callable visible at its call site.
pub(in crate::cfg) fn visible_cpp_local_callable(
    call: Node<'_>,
    spelling: &str,
    code: &[u8],
) -> bool {
    let Some((name, function)) = super::helpers::c_callee_local_pointer(call, spelling, code)
    else {
        return false;
    };
    if std::iter::successors(call.parent(), |node| node.parent())
        .take_while(|&ancestor| ancestor != function)
        .any(|ancestor| {
            matches!(
                ancestor.fkind(),
                "lambda_expression" | "class_specifier" | "struct_specifier" | "union_specifier"
            )
        })
    {
        return false;
    }
    CURRENT.with_borrow_mut(|cell| {
        let mut local = Cache::default();
        let cache = cell.as_mut().unwrap_or(&mut local);
        cache
            .cpp_bindings
            .entry((function.start_byte(), function.end_byte()))
            .or_insert_with(|| super::cpp_references::scan(function, code))
            .has_visible_declaration(name, call.start_byte())
    })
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
    if !plain_identifier(name) {
        return None;
    }
    let arity = call_arity(call)?;
    CURRENT.with_borrow_mut(|cell| {
        let mut local = Cache::default();
        let Cache {
            file,
            functions,
            header_macros,
            path,
            ..
        } = cell.as_mut().unwrap_or(&mut local);
        let file = file.get_or_insert_with(|| {
            let mut root = func;
            while let Some(p) = root.parent() {
                root = p;
            }
            file_facts(root, lang, code, header_macros.as_deref(), path)
        });
        if file.macro_names.contains(name)
            || file.macro_words.contains(name)
            || (lang == "cpp"
                && (file.cpp_using_directive
                    || file.cpp_ambiguous.contains(name)
                    || !file.cpp_free_functions.contains(&func.start_byte())))
        {
            return None;
        }
        let targets = functions
            .entry((func.start_byte(), func.end_byte()))
            .or_insert_with(|| function_targets(func, lang, code, file));
        let (target, start, end) = targets.get(name)?;
        let functions = file.functions.get(target)?;
        (call.start_byte() >= *start
            && call.end_byte() <= *end
            && functions.iter().all(|f| f.params.accepts(arity)))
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

/// The name node and parameter count of a direct function declarator,
/// under any number of return-type `*` / `&` wrappers.
fn function_declarator<'t>(mut decl: Node<'t>, code: &[u8]) -> Option<(Node<'t>, Params)> {
    loop {
        match decl.fkind() {
            "pointer_declarator" | "reference_declarator" | "attributed_declarator" => {
                decl = decl
                    .child_by_field_name("declarator")
                    .or_else(|| named(decl).next())?;
            }
            "function_declarator" => {
                let inner = decl.child_by_field_name("declarator")?;
                if !matches!(
                    inner.fkind(),
                    "identifier"
                        | "field_identifier"
                        | "qualified_identifier"
                        | "template_function"
                ) {
                    return None;
                }
                let params = decl.child_by_field_name("parameters")?;
                return Some((inner, parameter_count(params, code)));
            }
            _ => return None,
        }
    }
}

/// The last identifier in a qualified C++ name.
fn unqualified_name(mut n: Node<'_>) -> Option<Node<'_>> {
    loop {
        match n.fkind() {
            "identifier" | "field_identifier" | "type_identifier" => return Some(n),
            "qualified_identifier" | "template_function" => n = n.child_by_field_name("name")?,
            _ => return None,
        }
    }
}

fn cpp_using_name(node: Node<'_>) -> Option<Node<'_>> {
    let first = node.child(1)?;
    if matches!(first.kind(), "namespace" | "enum") {
        return None;
    }
    named(node).next().and_then(unqualified_name)
}

fn plain_identifier(name: &str) -> bool {
    name.bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
}

fn macro_tokens(text: &str) -> impl Iterator<Item = &str> {
    text.split(|c: char| !(c.is_alphanumeric() || c == '_'))
        .filter(|w| !w.is_empty())
}

fn file_facts(
    root: Node<'_>,
    lang: &str,
    code: &[u8],
    header_macros: Option<&CallbackMacroHeaders>,
    path: &Path,
) -> FileFacts {
    if super::c_identifier_macros::unsupported_translation(root, code, &[], true) {
        return FileFacts::default();
    }
    let mut facts = FileFacts::default();
    let cpp = lang == "cpp";
    let has_directives = code.windows(b"define".len()).any(|w| w == b"define")
        || code.windows(b"include".len()).any(|w| w == b"include")
        || code.windows(b"import".len()).any(|w| w == b"import");
    let mut includes = Vec::new();
    let mut paste = Vec::new();
    let mut macro_users = BTreeMap::<String, BTreeSet<String>>::new();
    // The scope end is present only where an unqualified free-function
    // declaration can be indexed. A named namespace is usable within its
    // body. Reopened, inline and anonymous namespaces need more lookup facts.
    let mut stack = vec![(root, Some(root.end_byte()))];
    while let Some((n, scope_end)) = stack.pop() {
        let kind = n.fkind();
        match kind {
            "function_definition"
            | "declaration"
            | "field_declaration"
            | "template_instantiation" => {
                let mut cursor = n.walk();
                for d in n.children_by_field_name("declarator", &mut cursor) {
                    if let Some((name, params)) = function_declarator(d, code) {
                        if let Some(scope_end) = scope_end
                            && name.fkind() == "identifier"
                        {
                            facts
                                .functions
                                .entry(text(name, code).to_string())
                                .or_default()
                                .push(FileFunction {
                                    params,
                                    start: n.start_byte(),
                                    scope_end,
                                });
                            if cpp && kind == "function_definition" {
                                facts.cpp_free_functions.insert(n.start_byte());
                            }
                        } else if cpp && let Some(leaf) = unqualified_name(name) {
                            facts.cpp_ambiguous.insert(text(leaf, code).to_string());
                        }
                    } else if scope_end.is_some()
                        && let Some(id) = declared_name(d)
                    {
                        facts.variables.insert(text(id, code).to_string());
                    }
                }
            }
            "using_declaration" if cpp => {
                if let Some(leaf) = cpp_using_name(n) {
                    facts.cpp_ambiguous.insert(text(leaf, code).to_string());
                } else {
                    facts.cpp_using_directive = true;
                }
            }
            "preproc_def" | "preproc_function_def" => {
                if let Some(name) = n.child_by_field_name("name") {
                    let name = text(name, code);
                    if !plain_identifier(name) {
                        return FileFacts::default();
                    }
                    let replacement = n
                        .child_by_field_name("value")
                        .map_or("", |value| text(value, code));
                    record_macro(&mut facts, &mut paste, &mut macro_users, name, replacement);
                }
            }
            "preproc_include" => includes.push(Include::from_node(n, code)),
            "preproc_call" if callback_headers::unmodeled_include(n, code) => {
                return FileFacts::default();
            }
            _ => {}
        }
        let child_scope = match kind {
            "translation_unit"
            | "declaration_list"
            | "linkage_specification"
            | "preproc_if"
            | "preproc_ifdef"
            | "preproc_else"
            | "preproc_elif"
            | "preproc_elifdef" => scope_end,
            "namespace_definition"
                if scope_end.is_some()
                    && n.child_by_field_name("name")
                        .is_some_and(|name| name.fkind() == "namespace_identifier")
                    && !n
                        .children(&mut n.walk())
                        .any(|child| child.fkind() == "inline") =>
            {
                Some(n.end_byte())
            }
            _ => None,
        };
        if child_scope.is_some() || cpp || has_directives {
            let mut cursor = n.walk();
            stack.extend(n.named_children(&mut cursor).map(|c| (c, child_scope)));
        }
    }
    if let Some(headers) = header_macros {
        if headers
            .visit_headers(path, &includes, |header| {
                if cpp {
                    facts
                        .cpp_ambiguous
                        .extend(header.function_names.iter().cloned());
                    facts.cpp_using_directive |= header.using_directive;
                }
                for (name, replacement) in &header.macros {
                    record_macro(&mut facts, &mut paste, &mut macro_users, name, replacement);
                }
            })
            .is_none()
        {
            return FileFacts::default();
        }
    } else if includes
        .iter()
        .any(|include| !matches!(include, Include::Angle(_)))
    {
        return FileFacts::default();
    }
    // A named wrapper can introduce the same opaque tokens as the macro
    // it references. Visit each wrapper once, even when definitions cycle.
    while let Some(name) = paste.pop() {
        if !facts.opaque_macros.contains(&name) {
            if let Some(users) = macro_users.get(&name) {
                paste.extend(users.iter().cloned());
            }
            facts.opaque_macros.insert(name);
        }
    }
    // A name declared both ways is not a plain function designator.
    let variables = &facts.variables;
    facts.functions.retain(|name, _| !variables.contains(name));
    facts
}

fn record_macro(
    facts: &mut FileFacts,
    paste: &mut Vec<String>,
    users: &mut BTreeMap<String, BTreeSet<String>>,
    name: &str,
    replacement: &str,
) {
    facts.macro_names.insert(name.to_owned());
    if replacement.contains("##") {
        paste.push(name.to_owned());
    }
    for word in macro_tokens(replacement) {
        facts.macro_words.insert(word.to_owned());
        users
            .entry(word.to_owned())
            .or_default()
            .insert(name.to_owned());
    }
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
/// test it: `if (fp)`, `fp != 0`, `!fp`, `fp && ..`, `fp ? .. : ..`.
fn is_test_read<'t>(id: Node<'t>, lang: &str, code: &[u8], parents: &Parents<'t>) -> bool {
    let Some(p) = parents.of(id) else {
        return false;
    };
    let operator = |n: Node<'_>| n.child_by_field_name("operator").map(|o| text(o, code));
    match p.fkind() {
        "binary_expression" if matches!(operator(p), Some("==" | "!=" | "&&" | "||")) => {
            if lang == "c" {
                return true;
            }
            // For C++, a class or enum on the other side can select an
            // overload that takes the function pointer by mutable reference.
            let (Some(left), Some(right)) = (
                p.child_by_field_name("left"),
                p.child_by_field_name("right"),
            ) else {
                return false;
            };
            let mut other = if left.id() == id.id() { right } else { left };
            while other.fkind() == "parenthesized_expression" {
                let Some(inner) = named(other).next() else {
                    return false;
                };
                other = inner;
            }
            matches!(other.fkind(), "true" | "false" | "number_literal")
                || (other.fkind() == "null" && text(other, code) == "nullptr")
        }
        "unary_expression" => operator(p) == Some("!"),
        "conditional_expression" => p
            .child_by_field_name("condition")
            .is_some_and(|c| c.id() == id.id()),
        // C++ `if (fp)` / `while (fp)`.
        "condition_clause" => p
            .child_by_field_name("value")
            .is_some_and(|v| v.id() == id.id()),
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
            "declaration"
            | "parameter_declaration"
            | "optional_parameter_declaration"
            | "for_range_loop" => {
                return parents.is_declarator(n).then_some(p);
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

fn storage(decl: Node<'_>, code: &[u8]) -> Storage {
    let mut cursor = decl.walk();
    decl.named_children(&mut cursor)
        .filter(|c| c.fkind() == "storage_class_specifier")
        .find_map(|c| match text(c, code) {
            "extern" => Some(Storage::External),
            "static" => Some(Storage::Static),
            _ => None,
        })
        .unwrap_or_default()
}

/// The proven targets of the local pointers of `func`, from one walk over its
/// identifiers.  Empty when the function has inline assembly.
fn function_targets(func: Node<'_>, lang: &str, code: &[u8], file: &FileFacts) -> FunctionTargets {
    if !file.opaque_macros.is_empty()
        && macro_tokens(text(func, code)).any(|name| file.opaque_macros.contains(name))
    {
        return FunctionTargets::new();
    }
    let mut by_name: BTreeMap<&str, Vec<Node<'_>>> = BTreeMap::new();
    let mut parents = Parents::default();
    // Local bindings that do not come from ordinary declaration nodes.
    let mut declared = BTreeSet::new();
    let declarator_field = func.language().field_id_for_name("declarator");
    let mut stack = vec![(func, false)];
    while let Some((n, in_macro)) = stack.pop() {
        let kind = n.fkind();
        // A macro can substitute an argument into a declaration. Account
        // for the argument's name even when the unexpanded syntax parses
        // as a call, a declarator, or a macro-supplied type.
        let macro_name_field = match kind {
            "call_expression" => Some("function"),
            "function_declarator" => Some("declarator"),
            "macro_type_specifier" => Some("name"),
            _ => None,
        };
        let in_macro = in_macro
            || macro_name_field
                .and_then(|field| n.child_by_field_name(field))
                .and_then(unqualified_name)
                .is_some_and(|name| file.macro_names.contains(text(name, code)));
        if in_macro && matches!(kind, "identifier" | "type_identifier" | "field_identifier") {
            declared.insert(text(n, code));
        }
        match kind {
            // A statement fragment included in the function can assign the pointer.
            "gnu_asm_expression" | "asm_statement" | "preproc_include" => {
                return FunctionTargets::new();
            }
            "identifier" => by_name.entry(text(n, code)).or_default().push(n),
            "function_definition" if n.id() != func.id() => {
                if let Some(leaf) = n
                    .child_by_field_name("declarator")
                    .and_then(|d| function_declarator(d, code))
                    .and_then(|(name, _)| unqualified_name(name))
                {
                    declared.insert(text(leaf, code));
                }
            }
            "declaration" => {
                parents.storage.insert(n.id(), storage(n, code));
            }
            "structured_binding_declarator" => {
                declared.extend(
                    named(n)
                        .filter(|c| c.fkind() == "identifier")
                        .map(|c| text(c, code)),
                );
            }
            "lambda_capture_initializer" => {
                if let Some(name) = n.child_by_field_name("left") {
                    declared.insert(text(name, code));
                }
            }
            _ => {}
        }
        let mut cursor = n.walk();
        if cursor.goto_first_child() {
            loop {
                let c = cursor.node();
                parents
                    .links
                    .insert(c.id(), (n, cursor.field_id() == declarator_field));
                stack.push((c, in_macro));
                if !cursor.goto_next_sibling() {
                    break;
                }
            }
        }
    }
    // Names `func` declares as a parameter, a local or a nested function,
    // which make a designator spelled that way something other than the
    // file's function.  Collected once, so a function whose many pointers
    // share one target stays linear.
    declared.extend(by_name.iter().filter_map(|(name, uses)| {
        uses.iter()
            .any(|u| declaration_of(*u, &parents).is_some())
            .then_some(*name)
    }));
    by_name
        .iter()
        .filter_map(|(name, uses)| {
            let target = pointer_target(name, uses, lang, code, &parents)?;
            let functions = file.functions.get(&target.0)?;
            if file.macro_names.contains(&target.0)
                || file.macro_words.contains(&target.0)
                || declared.contains(target.0.as_str())
                || (lang == "cpp"
                    && (file.cpp_ambiguous.contains(&target.0)
                        || !matches!(functions.as_slice(), [f]
                            if f.start <= func.start_byte() && func.end_byte() <= f.scope_end)))
            {
                return None;
            }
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
    parents: &Parents<'t>,
) -> Option<(String, usize, usize)> {
    let mut declaration = None;
    let mut targets = BTreeSet::new();
    for id in uses {
        if let Some(decl) = declaration_of(*id, parents) {
            let storage = parents.storage.get(&decl.id()).copied()?;
            if declaration.is_some()
                || storage == Storage::External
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
                None if storage == Storage::Static => return None,
                None => {}
            }
            declaration = Some(decl);
        } else if !is_call_position(*id, code, parents) && !is_test_read(*id, lang, code, parents) {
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
    if targets.next().is_some() || target == name || !plain_identifier(target) {
        return None;
    }
    Some((
        target.to_string(),
        declaration.start_byte(),
        block.end_byte(),
    ))
}
