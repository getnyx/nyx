//! Calls through a C or C++ local function pointer whose target is proven.
//!
//! When a call through `fp` has one proven function target of the right
//! arity, summaries, taint and resource analysis receive the target's name.
//! Unresolved calls keep the indirect spelling `(*fp)`.
//!
//! A pointer must be local and never escape. Its writes must use function
//! designators or copy another tracked local pointer by value. A whole-function
//! proof handles one target regardless of control flow. A second proof follows
//! single assignments through compound statements and if/else joins, retaining
//! a target only where the incoming paths agree.
//!
//! Calls through parameters, aliased writes, casts, call results, and macros
//! that may change the binding remain unresolved. C++ additionally requires an
//! unambiguous free-function binding and built-in pointer tests.
use super::c_identifier_macros;
use super::fast_kind::FastKind;
pub use callback_headers::CallbackMacroHeaders;
use callback_headers::Include;
use std::path::{Path, PathBuf};
use std::sync::Arc;

mod callback_headers;
mod flow;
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

/// Proven target of each indirect call, keyed by its source span.
type FunctionTargets = BTreeMap<(usize, usize), FunctionTarget>;

struct FunctionTarget {
    name: String,
    compound_scope: bool,
}

struct FileFunction {
    params: Params,
    start: usize,
    scope_end: usize,
}

/// File-level names that can be attributed to a free function, alongside
/// names whose binding a declaration or macro can change.
#[derive(Default)]
struct FileFacts {
    /// Local control flow can only be trusted after a complete directive scan.
    complete: bool,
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

/// The source CFG can support strong local-memory updates only when macro
/// expansion cannot supply additional statements or control-flow edges.
pub(super) fn has_structured_local_flow(func: Node<'_>, lang: &str, code: &[u8]) -> bool {
    if func.has_error()
        || macro_tokens(text(func, code)).any(|word| {
            matches!(
                word,
                "asm"
                    | "__asm"
                    | "__asm__"
                    | "setjmp"
                    | "_setjmp"
                    | "sigsetjmp"
                    | "__builtin_setjmp"
                    | "longjmp"
                    | "_longjmp"
                    | "siglongjmp"
                    | "__builtin_longjmp"
            )
        })
        || contains_body_include(func, code)
    {
        return false;
    }
    CURRENT.with_borrow_mut(|cell| {
        let mut local = Cache::default();
        let cache = cell.as_mut().unwrap_or(&mut local);
        let file = cache.file.get_or_insert_with(|| {
            function_file_facts(
                func,
                lang,
                code,
                cache.header_macros.as_deref(),
                &cache.path,
            )
        });
        file.complete && !uses_macro(func, code, file)
    })
}

fn contains_body_include(func: Node<'_>, code: &[u8]) -> bool {
    if !macro_tokens(text(func, code))
        .any(|word| matches!(word, "include" | "include_next" | "import"))
    {
        return false;
    }
    let mut pending = vec![func];
    while let Some(node) = pending.pop() {
        if node.fkind() == "preproc_include"
            || (node.fkind() == "preproc_call" && callback_headers::unmodeled_include(node, code))
        {
            return true;
        }
        pending.extend(named(node));
    }
    false
}

fn function_file_facts(
    mut root: Node<'_>,
    lang: &str,
    code: &[u8],
    headers: Option<&CallbackMacroHeaders>,
    path: &Path,
) -> FileFacts {
    while let Some(parent) = root.parent() {
        root = parent;
    }
    file_facts(root, lang, code, headers, path)
}

fn uses_macro(func: Node<'_>, code: &[u8], file: &FileFacts) -> bool {
    !file.macro_names.is_empty()
        && macro_tokens(text(func, code)).any(|name| file.macro_names.contains(name))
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
            let target = proven_target(call, func, name, lang, code, false)
                .unwrap_or_else(|| format!("(*{name})"));
            (target, true)
        }
        None => (callee, false),
    }
}

/// A labeled C++ call keeps its label and requires a proven callback binding
/// in a braced block before reference-writeback analysis treats it as indirect.
pub(in crate::cfg) fn proven_labeled_cpp_callback(
    call: Node<'_>,
    spelling: &str,
    code: &[u8],
) -> bool {
    super::helpers::c_callee_local_pointer(call, spelling, code)
        .is_some_and(|(name, func)| proven_target(call, func, name, "cpp", code, true).is_some())
}

/// The proven target of the call `call` through the local pointer `name` of
/// the function `func`.
fn proven_target(
    call: Node<'_>,
    func: Node<'_>,
    name: &str,
    lang: &str,
    code: &[u8],
    require_compound_scope: bool,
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
        } = cell.as_mut().unwrap_or(&mut local);
        let file = file.get_or_insert_with(|| {
            function_file_facts(func, lang, code, header_macros.as_deref(), path)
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
        let target = targets.get(&(call.start_byte(), call.end_byte()))?;
        let functions = file.functions.get(&target.name)?;
        ((!require_compound_scope || target.compound_scope)
            && functions.iter().all(|f| f.params.accepts(arity)))
        .then(|| target.name.clone())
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
    facts.complete = true;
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

/// The identifier named by a function designator or local pointer value.
fn designator<'t>(mut v: Node<'t>, code: &[u8]) -> Option<(Node<'t>, bool)> {
    let mut address_of = false;
    loop {
        match v.fkind() {
            "parenthesized_expression" => v = named(v).next()?,
            "pointer_expression"
                if v.child_by_field_name("operator")
                    .is_some_and(|o| text(o, code) == "&") =>
            {
                if address_of {
                    return None;
                }
                address_of = true;
                v = v.child_by_field_name("argument")?;
            }
            "identifier" => return Some((v, address_of)),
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

/// The call using `id` in function position, directly or through a dereference.
fn call_using<'t>(id: Node<'t>, code: &[u8], parents: &Parents<'t>) -> Option<Node<'t>> {
    let mut n = id;
    loop {
        let p = parents.of(n)?;
        match p.fkind() {
            "call_expression" => {
                return p
                    .child_by_field_name("function")
                    .filter(|f| f.id() == n.id())
                    .map(|_| p);
            }
            "parenthesized_expression" => n = p,
            "pointer_expression"
                if p.child_by_field_name("operator")
                    .is_some_and(|o| text(o, code) == "*") =>
            {
                n = p;
            }
            _ => return None,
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
    code: &[u8],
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
                .is_some_and(|t| text(t, code) == "auto"))
}

fn storage(decl: Node<'_>, code: &[u8]) -> Storage {
    let mut cursor = decl.walk();
    decl.named_children(&mut cursor)
        .filter(|c| c.fkind() == "storage_class_specifier")
        .find_map(|c| match text(c, code) {
            "extern" => Some(Storage::External),
            "static" | "thread_local" | "_Thread_local" | "__thread" => Some(Storage::Static),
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
    // Macros can supply control-flow tokens even when Tree-sitter parses
    // their names as types or other non-expression nodes.
    let mut structured_flow = !func.has_error() && !uses_macro(func, code, file);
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
            "identifier" => {
                let name = text(n, code);
                // A non-local jump can revisit a call after a later write.
                if matches!(
                    name,
                    "setjmp" | "_setjmp" | "sigsetjmp" | "__builtin_setjmp"
                ) {
                    structured_flow = false;
                }
                by_name.entry(name).or_default().push(n);
            }
            "function_definition" if n.id() != func.id() => {
                structured_flow = false;
                if let Some(leaf) = n
                    .child_by_field_name("declarator")
                    .and_then(|d| function_declarator(d, code))
                    .and_then(|(name, _)| unqualified_name(name))
                {
                    declared.insert(text(leaf, code));
                }
            }
            "goto_statement" | "labeled_statement" | "lambda_expression" => {
                structured_flow = false;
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
    let name_is_unambiguous = |name: &str| {
        !file.macro_names.contains(name)
            && !file.macro_words.contains(name)
            && (lang != "cpp" || !file.cpp_ambiguous.contains(name))
    };
    let function_is_visible = |name: &str| {
        !declared.contains(name)
            && plain_identifier(name)
            && name_is_unambiguous(name)
            && file.functions.get(name).is_some_and(|functions| {
                lang != "cpp"
                    || matches!(functions.as_slice(), [f]
                        if f.start <= func.start_byte() && func.end_byte() <= f.scope_end)
            })
    };
    let pointers: BTreeMap<_, _> = by_name
        .iter()
        .filter_map(|(&name, uses)| {
            if !plain_identifier(name) || !name_is_unambiguous(name) {
                return None;
            }
            Some((name, local_pointer(uses, lang, code, &parents)?))
        })
        .collect();
    let initializer_proves_pointer_type = |pointer: &LocalPointer<'_>| {
        pointer
            .initializer
            .and_then(|n| n.child_by_field_name("value"))
            .and_then(|value| designator(value, code))
            .is_some_and(|(id, _)| function_is_visible(text(id, code)))
    };
    let builtin_assignment = |pointer: &LocalPointer<'_>| {
        lang == "c"
            || pointer
                .declaration
                .child_by_field_name("type")
                .is_none_or(|t| text(t, code) != "auto")
            || initializer_proves_pointer_type(pointer)
    };

    // Pointer initializers and built-in assignments read by value. Keep
    // other reads opaque, including C++ reference bindings and operators
    // that can write back through an operand.
    let mut copy_reads = BTreeSet::new();
    for (&name, pointer) in &pointers {
        let mut record_copy = |value: Option<Node<'_>>| {
            if let Some((id, false)) = value.and_then(|n| designator(n, code)) {
                copy_reads.insert(id.id());
            }
        };
        record_copy(
            pointer
                .initializer
                .and_then(|n| n.child_by_field_name("value")),
        );
        if builtin_assignment(pointer) {
            for &id in &by_name[name] {
                if let Some(write) = plain_assignment(id, code, &parents) {
                    record_copy(write.child_by_field_name("right"));
                }
            }
        }
    }

    let mut targets = FunctionTargets::new();
    let mut flow = flow::Flow::default();
    for (&name, pointer) in &pointers {
        let input = |value| {
            let (id, address_of) = designator(value, code)?;
            let target = text(id, code);
            if function_is_visible(target) {
                Some(flow::Input::Function(target))
            } else if !address_of && target != name && pointers.contains_key(target) {
                Some(flow::Input::Pointer(target))
            } else {
                None
            }
        };
        let Some(uses) = pointer_uses(
            &by_name[name],
            pointer,
            code,
            lang,
            &parents,
            &copy_reads,
            input,
        ) else {
            continue;
        };
        if uses.calls.is_empty() && !structured_flow {
            continue;
        }
        if let Some(target) = uses.fixed_target() {
            for call in &uses.calls {
                flow::record_target(&mut targets, *call, target, pointer.compound_scope());
            }
        }
        if structured_flow
            && pointer.storage == Storage::Automatic
            && pointer.compound_scope()
            && (uses.writes.len() <= 1 || builtin_assignment(pointer))
        {
            flow.add(name, &uses);
        }
    }
    if let Some(body) = func.child_by_field_name("body") {
        flow.resolve(body, &mut targets);
    }
    targets
}

#[derive(Clone, Copy)]
struct LocalPointer<'t> {
    declaration: Node<'t>,
    identifier: Node<'t>,
    block: Node<'t>,
    storage: Storage,
    initializer: Option<Node<'t>>,
}

impl LocalPointer<'_> {
    fn compound_scope(&self) -> bool {
        self.block.fkind() == "compound_statement"
    }
}

fn local_pointer<'t>(
    uses: &[Node<'t>],
    lang: &str,
    code: &[u8],
    parents: &Parents<'t>,
) -> Option<LocalPointer<'t>> {
    let mut declarations = uses
        .iter()
        .filter_map(|&id| Some((id, declaration_of(id, parents)?)));
    let (identifier, declaration) = declarations.next()?;
    let storage = parents.storage.get(&declaration.id()).copied()?;
    if declarations.next().is_some()
        || storage == Storage::External
        || !declares_function_pointer(declaration, identifier, lang, code, parents)
    {
        return None;
    }
    let block = parents.of(declaration)?;
    if !uses
        .iter()
        .all(|u| u.start_byte() >= declaration.start_byte() && u.end_byte() <= block.end_byte())
    {
        return None;
    }
    let initializer = std::iter::successors(parents.of(identifier), |p| parents.of(*p))
        .take_while(|p| p.id() != declaration.id())
        .find(|p| p.fkind() == "init_declarator");
    if storage == Storage::Static && initializer.is_none() {
        return None;
    }
    Some(LocalPointer {
        declaration,
        identifier,
        block,
        storage,
        initializer,
    })
}

#[derive(Default)]
struct PointerUses<'a, 't> {
    writes: Vec<flow::Write<'a, 't>>,
    calls: Vec<Node<'t>>,
}

impl<'a> PointerUses<'a, '_> {
    fn fixed_target(&self) -> Option<&'a str> {
        let flow::Input::Function(first) = self.writes.first()?.input else {
            return None;
        };
        self.writes
            .iter()
            .all(|write| write.input == flow::Input::Function(first))
            .then_some(first)
    }
}

fn plain_assignment<'t>(
    identifier: Node<'t>,
    code: &[u8],
    parents: &Parents<'t>,
) -> Option<Node<'t>> {
    let node = parents.of(identifier)?;
    (node.fkind() == "assignment_expression"
        && node
            .child_by_field_name("left")
            .is_some_and(|left| left.id() == identifier.id())
        && node
            .child_by_field_name("operator")
            .is_some_and(|op| text(op, code) == "="))
    .then_some(node)
}

fn pointer_uses<'a, 't>(
    uses: &[Node<'t>],
    pointer: &LocalPointer<'t>,
    code: &[u8],
    lang: &str,
    parents: &Parents<'t>,
    copy_reads: &BTreeSet<usize>,
    input: impl Fn(Node<'t>) -> Option<flow::Input<'a>>,
) -> Option<PointerUses<'a, 't>> {
    let mut found = PointerUses::default();
    if let Some(node) = pointer.initializer {
        found.writes.push(flow::Write {
            node,
            input: input(node.child_by_field_name("value")?)?,
        });
    }
    for &id in uses {
        if let Some(call) = call_using(id, code, parents) {
            found.calls.push(call);
        } else if id.id() != pointer.identifier.id()
            && !copy_reads.contains(&id.id())
            && !is_test_read(id, lang, code, parents)
        {
            let node = plain_assignment(id, code, parents)?;
            found.writes.push(flow::Write {
                node,
                input: input(node.child_by_field_name("right")?)?,
            });
        }
    }
    Some(found)
}
