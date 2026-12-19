//! Resolve concrete free functions in a named namespace or at global scope.
//! A visible declaration must match one unambiguous definition.
mod bindings;
mod declarator;
mod headers;
pub(in crate::performance) use bindings::CppBindings;

use super::*;
use std::borrow::Cow;
use syntax::{children, text};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(in crate::performance::project) struct CppFunction {
    signature: u64,
    internal: bool,
    inline: bool,
}

pub(in crate::performance::project) fn cpp_function(
    function: Node<'_>,
    bytes: &[u8],
    imports: &Imports<'_>,
) -> Option<CppFunction> {
    CppBindings::get(imports, function, bytes).definition(function)
}

pub(in crate::performance) fn cpp_linkage(
    function: Node<'_>,
    bytes: &[u8],
    imports: &Imports<'_>,
) -> Option<String> {
    cpp_function(function, bytes, imports)?
        .internal
        .then(|| "static".into())
}

// The shared CFG preserves a namespace's source spelling. On replay even
// trivial overloads have only that text, so strip trivia around :: here too.
fn namespace(raw: &str) -> Cow<'_, str> {
    if !raw.bytes().any(|c| c.is_ascii_whitespace() || c == b'/') {
        return Cow::Borrowed(raw);
    }
    let mut clean = String::new();
    let mut rest = raw;
    while let Some((prefix, comment)) = rest.split_once('/') {
        clean.extend(prefix.split_ascii_whitespace());
        rest = match comment.as_bytes().first() {
            Some(b'*') => comment[1..].split_once("*/"),
            Some(b'/') => comment[1..].split_once('\n'),
            _ => None,
        }
        .map_or("", |(_, suffix)| suffix);
    }
    clean.extend(rest.split_ascii_whitespace());
    Cow::Owned(clean)
}

type Symbol<'a> = (Option<&'a str>, Cow<'a, str>, &'a str);

#[derive(Default)]
pub(super) struct Symbols<'a> {
    definitions: HashMap<Symbol<'a>, Option<NodeIndex>>,
}

impl<'a> Symbols<'a> {
    pub(super) fn new(scan: &ProjectScan<'a>, functions: &Functions<'_>) -> Self {
        let mut symbols = Self::default();
        if !functions.values().any(|f| f.project.cpp_function.is_some()) {
            return symbols;
        }
        // Include trivial and unsupported definitions. Even an overload
        // without any exported work makes a name ambiguous.
        for (key, summary) in scan.summaries.iter() {
            if summary.lang != "cpp" {
                continue;
            }
            let unit = (summary.module_path.as_deref() == Some("static"))
                .then_some(summary.file_path.as_str());
            symbols
                .definitions
                .entry((unit, namespace(&summary.container), &summary.name))
                .and_modify(|slot| *slot = None)
                .or_insert_with(|| scan.graph.index.get(key).copied());
        }
        symbols
    }

    pub(super) fn resolve(
        &self,
        caller: &Function<'_>,
        name: &str,
        declaration: CppFunction,
        functions: &Functions<'_>,
    ) -> Option<NodeIndex> {
        caller.project.cpp_function?;
        let (namespace, name) = name.rsplit_once("::").unwrap_or(("", name));
        let unit = declaration
            .internal
            .then_some(caller.summary.file_path.as_str());
        let id = (*self
            .definitions
            .get(&(unit, Cow::Borrowed(namespace), name))?)?;
        let target = functions.get(&id)?;
        (target.project.cpp_function == Some(declaration)
            && (!declaration.inline || target.path == caller.path))
            .then_some(id)
    }
}
