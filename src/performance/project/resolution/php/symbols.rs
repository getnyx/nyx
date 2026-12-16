use super::*;
use crate::symbol::FuncKind;
use std::collections::HashSet;

struct Class<'a> {
    path: &'a str,
    methods: HashMap<String, Option<(NodeIndex, PhpTarget)>>,
}

#[derive(Default)]
pub(in crate::performance::project::resolution) struct Symbols<'a> {
    functions: HashMap<String, Option<NodeIndex>>,
    classes: HashMap<String, Option<Class<'a>>>,
    unknown: HashSet<String>,
}

// A brace-delimited namespace also appears in the CFG container.
fn class_name(summary: &FuncSummary) -> Option<&str> {
    matches!(summary.kind, FuncKind::Method | FuncKind::Constructor)
        .then(|| summary.container.rsplit("::").next())
        .flatten()
        .filter(|s| !s.is_empty())
}

impl<'a> Symbols<'a> {
    pub(in crate::performance::project::resolution) fn new(
        scan: &ProjectScan<'a>,
        functions: &Functions<'a>,
    ) -> Self {
        let mut result = Self::default();
        if !functions.values().any(|f| f.project.php_target.is_some()) {
            return result;
        }
        // A duplicate invalidates the whole name even if only one definition
        // has the right arity or exports any work. PHP has no overloads.
        for (key, summary) in scan.summaries.iter() {
            if summary.lang != "php" || summary.name.len() > 512 {
                continue;
            }
            let name = summary.name.to_ascii_lowercase();
            let class = class_name(summary).map(str::to_ascii_lowercase);
            let Some(namespace) = summary.module_path.as_deref() else {
                result.unknown.insert(class.unwrap_or(name));
                continue;
            };
            let target = scan
                .graph
                .index
                .get(key)
                .and_then(|&id| Some((id, functions.get(&id)?.project.php_target?)));
            if let Some(class) = class {
                let Some(class) = qualify(namespace, &class) else {
                    continue;
                };
                let entry = result.classes.entry(class).or_insert_with(|| {
                    Some(Class {
                        path: &summary.file_path,
                        methods: HashMap::new(),
                    })
                });
                if let Some(owner) = entry {
                    if owner.path != summary.file_path {
                        *entry = None;
                    } else {
                        owner
                            .methods
                            .entry(name)
                            .and_modify(|slot| *slot = None)
                            .or_insert(target);
                    }
                }
            } else if let Some(name) = qualify(namespace, &name) {
                result
                    .functions
                    .entry(name)
                    .and_modify(|slot| *slot = None)
                    .or_insert(
                        target.and_then(|(id, kind)| (kind == PhpTarget::Function).then_some(id)),
                    );
            }
        }
        result
    }

    pub(in crate::performance::project::resolution) fn resolve(
        &self,
        caller: &Function<'_>,
        class: Option<&str>,
        name: &str,
    ) -> Option<NodeIndex> {
        if self
            .unknown
            .contains(class.unwrap_or(name).rsplit('\\').next()?)
        {
            return None;
        }
        let Some(class) = class else {
            return *self.functions.get(name)?;
        };
        let owner = self.classes.get(class)?.as_ref()?;
        let &(id, visibility) = owner.methods.get(name)?.as_ref()?;
        match visibility {
            PhpTarget::Function => None,
            PhpTarget::PublicStatic => Some(id),
            PhpTarget::ClassStatic => {
                let (namespace, simple) = class.rsplit_once('\\').unwrap_or(("", class));
                let summary = caller.summary;
                (summary.file_path == owner.path
                    && summary.module_path.as_deref()? == namespace
                    && class_name(summary)?.eq_ignore_ascii_case(simple))
                .then_some(id)
            }
        }
    }
}
