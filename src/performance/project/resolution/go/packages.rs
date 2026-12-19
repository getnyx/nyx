//! Resolve imports against the root module only. Never infer a module name
//! from a directory suffix or invoke a Go toolchain to discover dependencies.
use super::*;
use std::{borrow::Cow, fs, io::Read, path::Component};

#[derive(Default)]
pub(in crate::performance::project::resolution) struct Packages<'a> {
    definitions: HashMap<(&'a Path, &'a str, bool), Option<NodeIndex>>,
    module: Option<Module<'a>>,
}

impl<'a> Packages<'a> {
    pub(in crate::performance::project::resolution) fn new(
        scan: &ProjectScan<'a>,
        functions: &Functions<'_>,
    ) -> Self {
        let mut packages = Self::default();
        let mut calls = functions
            .values()
            .flat_map(|f| &f.project.calls)
            .filter_map(|site| match &site.reference {
                Reference::Go { module, .. } => Some(module),
                _ => None,
            })
            .peekable();
        if calls.peek().is_none() {
            return packages;
        }
        if calls.any(Option::is_some) {
            packages.module = Module::load(scan.root);
        }
        // A cheap body without project facts can still invalidate a
        // uniqueness proof for a sibling with the same name.
        for (key, summary) in scan.summaries.iter() {
            if summary.lang != "go"
                || !key.container.is_empty()
                || key.kind != crate::symbol::FuncKind::Function
            {
                continue;
            }
            let Some(path) = relative_path(Path::new(&summary.file_path), scan.root) else {
                continue;
            };
            if let Some(dir) = path.parent() {
                let test = summary.file_path.ends_with("_test.go");
                packages
                    .definitions
                    .entry((dir, &key.name, test))
                    .and_modify(|slot| *slot = None)
                    .or_insert_with(|| scan.graph.index.get(key).copied());
            }
        }
        packages
    }

    pub(in crate::performance::project::resolution) fn resolve(
        &mut self,
        caller: &Path,
        reference: &Reference,
        functions: &Functions<'_>,
    ) -> Option<NodeIndex> {
        let Reference::Go {
            module,
            package,
            name,
        } = reference
        else {
            return None;
        };
        let source = caller.parent()?;
        let dir = match module {
            None => Cow::Borrowed(source),
            Some(spec) => Cow::Owned(self.module.as_ref()?.directory(source, spec)?),
        };
        // Production imports never see test files, even if an external
        // test package in the directory has a helper with the same name.
        let candidate = |test| self.definitions.get(&(dir.as_ref(), name.as_str(), test));
        let test = if module.is_none() && caller.to_str()?.ends_with("_test.go") {
            candidate(true)
        } else {
            None
        };
        let target = match (candidate(false), test) {
            (Some(&id), None) | (None, Some(&id)) => id?,
            _ => return None,
        };
        let function = functions.get(&target)?;
        if function.project.go_package.as_deref() != Some(package) {
            return None;
        }
        if module.is_some() {
            let root = self.module.as_mut()?;
            if package == "main" || dir == source || !root.contains(source) || !root.contains(&dir)
            {
                return None;
            }
        }
        Some(target)
    }
}

struct Module<'a> {
    root: &'a Path,
    // A missing manifest permits explicit relative imports only.
    name: Option<String>,
    checked: HashMap<PathBuf, bool>,
}

fn segment(part: &str) -> bool {
    !part.is_empty()
        && !part.starts_with('.')
        && !part.ends_with('.')
        && part
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"_-~.".contains(&c))
}

impl<'a> Module<'a> {
    fn load(root: &'a Path) -> Option<Self> {
        const LIMIT: u64 = 256 * 1024;
        if !root.symlink_metadata().ok()?.is_dir() {
            return None;
        }
        let path = root.join("go.mod");
        let mut name = None;
        match path.symlink_metadata() {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Ok(meta) if meta.is_file() && meta.len() <= LIMIT => {
                let mut text = String::new();
                fs::File::open(path)
                    .ok()?
                    .take(LIMIT + 1)
                    .read_to_string(&mut text)
                    .ok()?;
                if text.len() > LIMIT as usize {
                    return None;
                }
                for line in text.lines() {
                    let mut words = line.split("//").next()?.split_ascii_whitespace();
                    if words.next() != Some("module") {
                        continue;
                    }
                    let word = words.next()?;
                    let raw = word
                        .strip_prefix('"')
                        .and_then(|w| w.strip_suffix('"'))
                        .unwrap_or(word);
                    if name.is_some() || words.next().is_some() || !raw.split('/').all(segment) {
                        return None;
                    }
                    name = Some(raw.to_owned());
                }
                name.as_ref()?;
            }
            _ => return None,
        }
        Some(Self {
            root,
            name,
            checked: HashMap::new(),
        })
    }

    fn directory(&self, source: &Path, import: &str) -> Option<PathBuf> {
        if let Some(prefix) = &self.name {
            if import == prefix {
                return Some(PathBuf::new());
            }
            let tail = import.strip_prefix(prefix)?.strip_prefix('/')?;
            return tail.split('/').all(segment).then(|| PathBuf::from(tail));
        }
        let mut dir = source;
        let tail = if let Some(path) = import.strip_prefix("./") {
            path
        } else {
            let mut path = import.strip_prefix("../")?;
            dir = dir.parent()?;
            while let Some(rest) = path.strip_prefix("../") {
                dir = dir.parent()?;
                path = rest;
            }
            path
        };
        tail.split('/').all(segment).then(|| dir.join(tail))
    }

    // Check only directories with matching definitions in the scan. Walk
    // outward from the root to avoid following any parent symlink.
    fn contains(&mut self, dir: &Path) -> bool {
        if let Some(&valid) = self.checked.get(dir) {
            return valid;
        }
        let mut path = self.root.to_owned();
        let valid = dir.components().all(|component| {
            let Component::Normal(part) = component else {
                return false;
            };
            path.push(part);
            part != "vendor"
                && path.symlink_metadata().is_ok_and(|meta| meta.is_dir())
                && path
                    .join("go.mod")
                    .symlink_metadata()
                    .is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound)
        });
        self.checked.insert(dir.to_owned(), valid);
        valid
    }
}
