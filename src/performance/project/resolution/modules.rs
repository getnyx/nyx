//! Resolve ES modules only among scanned sources. A file without a summary
//! can still make an extensionless import ambiguous.
use super::*;
use crate::utils::ext::lowercase_ext;

#[derive(Default)]
struct Module<'a> {
    local: HashMap<u32, Option<NodeIndex>>,
    exported: HashMap<&'a str, Option<NodeIndex>>,
}

#[derive(Default)]
pub(super) struct Modules<'a>(HashMap<&'a Path, Module<'a>>);

impl<'a> Modules<'a> {
    pub(super) fn new(scan: &ProjectScan<'a>, functions: &Functions<'a>) -> Self {
        let mut modules = Self::default();
        if !functions.values().any(|f| {
            matches!(f.summary.lang.as_str(), "javascript" | "typescript")
                && !f.project.calls.is_empty()
        }) {
            return modules;
        }
        for file in scan.files {
            if matches!(lowercase_ext(file), Some("js" | "ts"))
                && let Some(path) = relative_path(file, scan.root)
            {
                modules.0.entry(path).or_default();
            }
        }
        for (&id, function) in functions {
            let Some(module) = modules.0.get_mut(Path::new(function.path)) else {
                continue;
            };
            module
                .local
                .entry(function.facts.span.start)
                .and_modify(|slot| *slot = None)
                .or_insert(Some(id));
            for export in &function.project.ecma_exports {
                module
                    .exported
                    .entry(export)
                    .and_modify(|slot| *slot = None)
                    .or_insert(Some(id));
            }
        }
        modules
    }

    pub(super) fn resolve(&self, caller: &Path, reference: &Reference) -> Option<NodeIndex> {
        match reference {
            Reference::EcmaLocal(start) => *self.0.get(caller)?.local.get(start)?,
            Reference::Ecma { module, exported } => *self
                .relative(caller, module)?
                .exported
                .get(exported.as_str())?,
            _ => None,
        }
    }

    fn relative(&self, caller: &Path, spec: &str) -> Option<&Module<'a>> {
        if !(spec.starts_with("./") || spec.starts_with("../"))
            || spec.contains(['\\', '?', '#', '%', ':', '\0'])
        {
            return None;
        }
        let mut path = caller.parent()?.to_owned();
        for part in spec.split('/') {
            match part {
                "" | "." => {}
                ".." => path = path.parent()?.to_owned(),
                _ => path.push(part),
            }
        }

        let mut target = None;
        let mut consider = |file: &Path| {
            if let Some(module) = self.0.get(file)
                && target.replace(module).is_some()
            {
                return None;
            }
            Some(())
        };
        let directory = matches!(spec.rsplit('/').next(), Some("" | "." | ".."));
        if !directory && matches!(lowercase_ext(&path), Some("js" | "ts")) {
            consider(&path)?;
            // TS projects often import the emitted filename. Require one
            // unambiguous source, even if a sibling has no exported costs.
            if lowercase_ext(caller) == Some("ts") {
                let alternatives: &[&str] = match path.extension()?.to_str()? {
                    "js" => &["ts", "tsx"],
                    "jsx" => &["tsx"],
                    "cjs" => &["cts"],
                    "mjs" => &["mts"],
                    _ => &[],
                };
                for ext in alternatives {
                    consider(&path.with_extension(ext))?;
                }
            }
        } else {
            for ext in ["ts", "tsx", "mts", "cts", "js", "jsx", "mjs", "cjs"] {
                if !directory {
                    let mut filename = path.as_os_str().to_owned();
                    filename.push(".");
                    filename.push(ext);
                    consider(Path::new(&filename))?;
                }
                consider(&path.join("index").with_extension(ext))?;
            }
        }
        target
    }
}
