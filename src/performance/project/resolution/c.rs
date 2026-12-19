//! A direct C call needs a visible declaration in this translation unit.
//! Only external linkage permits a definition in a different source file.
mod bindings;
mod declarator;
pub(in crate::performance) use bindings::CBindings;

use super::*;
use syntax::{children, text};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(in crate::performance::project) struct CFunction {
    signature: u64,
    internal: bool,
}

pub(in crate::performance::project) fn c_function(
    function: Node<'_>,
    bytes: &[u8],
    imports: &Imports<'_>,
) -> Option<CFunction> {
    CBindings::get(imports, function, bytes).definition(function, bytes)
}

// Preserve internal linkage even for a trivial body with no project facts.
// Otherwise a static namesake would hide an unrelated external definition.
pub(in crate::performance) fn c_linkage(
    function: Node<'_>,
    bytes: &[u8],
    imports: &Imports<'_>,
) -> Option<String> {
    c_function(function, bytes, imports)?
        .internal
        .then(|| "static".into())
}

#[derive(Default)]
pub(super) struct Symbols<'a> {
    definitions: HashMap<(Option<&'a str>, &'a str), Option<NodeIndex>>,
}

impl<'a> Symbols<'a> {
    pub(super) fn new(scan: &ProjectScan<'a>, functions: &Functions<'_>) -> Self {
        let mut symbols = Self::default();
        if !functions.values().any(|f| f.project.c_function.is_some()) {
            return symbols;
        }
        // Include cheap, skipped and unsupported definitions. Even a
        // different parameter count cannot disambiguate two C definitions.
        for (key, summary) in scan.summaries.iter() {
            if summary.lang != "c" {
                continue;
            }
            let unit = (summary.module_path.as_deref() == Some("static"))
                .then_some(summary.file_path.as_str());
            symbols
                .definitions
                .entry((unit, &summary.name))
                .and_modify(|slot| *slot = None)
                .or_insert_with(|| scan.graph.index.get(key).copied());
        }
        symbols
    }

    pub(super) fn resolve(
        &self,
        caller: &Function<'_>,
        name: &str,
        declaration: CFunction,
        functions: &Functions<'_>,
    ) -> Option<NodeIndex> {
        caller.project.c_function?;
        let unit = declaration
            .internal
            .then_some(caller.summary.file_path.as_str());
        let id = (*self.definitions.get(&(unit, name))?)?;
        let target = functions.get(&id)?;
        (target.project.c_function == Some(declaration)).then_some(id)
    }
}
