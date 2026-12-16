use super::*;

struct Definition<'a> {
    source: &'a str,
    methods: HashMap<&'a str, Option<(NodeIndex, JavaMethod)>>,
}

#[derive(Default)]
pub(in crate::performance::project::resolution) struct Methods<'a> {
    classes: HashMap<(&'a str, &'a str), Option<Definition<'a>>>,
    unqualified: HashSet<(&'a str, &'a str)>,
}

impl<'a> Methods<'a> {
    pub(in crate::performance::project::resolution) fn new(
        scan: &ProjectScan<'a>,
        functions: &Functions<'a>,
    ) -> Self {
        let mut result = Self::default();
        for (&id, function) in functions {
            let summary = function.summary;
            let (Some(access), Some(package)) =
                (function.project.java_method, summary.module_path.as_deref())
            else {
                continue;
            };
            let entry = result
                .classes
                .entry((package, &summary.container))
                .or_insert_with(|| {
                    Some(Definition {
                        source: &summary.file_path,
                        methods: HashMap::new(),
                    })
                });
            if let Some(class) = entry {
                class
                    .methods
                    .entry(&summary.name)
                    .and_modify(|slot| *slot = None)
                    .or_insert(Some((id, access)));
            }
        }
        if result.classes.is_empty() {
            return result;
        }
        // Even a file with only trivial bodies can introduce a second
        // definition of a class. Its directory is not a package declaration.
        for (key, summary) in scan.summaries.iter() {
            if summary.lang != "java" {
                continue;
            }
            let Some(package) = summary.module_path.as_deref() else {
                result.unqualified.insert((&key.container, &key.name));
                continue;
            };
            if let Some(entry) = result.classes.get_mut(&(package, key.container.as_str()))
                && entry
                    .as_ref()
                    .is_some_and(|class| class.source != summary.file_path)
            {
                *entry = None;
            }
        }
        result
    }

    pub(in crate::performance::project::resolution) fn resolve(
        &self,
        caller: &Function<'_>,
        class: &str,
        name: &str,
    ) -> Option<NodeIndex> {
        let (package, simple) = class.rsplit_once('.').unwrap_or(("", class));
        if self.unqualified.contains(&(simple, name)) {
            return None;
        }
        let definition = self.classes.get(&(package, simple))?.as_ref()?;
        let &(id, access) = definition.methods.get(name)?.as_ref()?;
        let summary = caller.summary;
        let same_package = summary.module_path.as_deref()? == package;
        let visible = match access {
            JavaMethod::ClassOnly => {
                same_package
                    && summary.container == simple
                    && summary.file_path == definition.source
            }
            JavaMethod::SamePackage => same_package,
            JavaMethod::Public => true,
        };
        visible.then_some(id)
    }
}
