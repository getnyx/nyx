//! Retain a qualified call only when its source module can use Rust's
//! conventional file layout. Never follow a path supplied by the target.
use super::*;
use syntax::{children, text};

pub(super) fn reference(
    at: Node<'_>,
    raw: &str,
    bytes: &[u8],
    imports: &Imports<'_>,
    summary: &FuncSummary,
) -> Option<Reference> {
    let (head, tail) = raw.split_once("::").unwrap_or((raw, ""));
    let path = if let Some(path) = summary.rust_use_map.as_ref().and_then(|m| m.get(head)) {
        if path.len() > 512 {
            return None;
        }
        if tail.is_empty() {
            path.clone()
        } else {
            format!("{path}::{tail}")
        }
    } else if !tail.is_empty() {
        raw.into()
    } else {
        return Some(Reference::Local(raw.into()));
    };
    let (module, _) = path.rsplit_once("::")?;
    let mut root = at;
    while let Some(parent) = root.parent() {
        // An inline or block-local namespace is not rooted at the file.
        if parent.kind() == "mod_item"
            || (parent.kind() == "block"
                && children(parent).any(|item| {
                    item.kind() == "mod_item"
                        && item
                            .child_by_field_name("name")
                            .is_some_and(|name| text(name, bytes) == head)
                }))
        {
            return None;
        }
        root = parent;
    }
    let crate_root = matches!(
        Path::new(&summary.file_path).file_name()?.to_str()?,
        "lib.rs" | "main.rs"
    );
    let mut segments = module.split("::");
    let child = match segments.next()? {
        "self" => segments.next(),
        "crate" if crate_root => segments.next(),
        "crate" | "super" => None,
        child => Some(child),
    };
    if let Some(child) = child {
        let modules = imports
            .rust_modules
            .get_or_init(|| declarations(root, bytes));
        if modules.get(child) != Some(&true) {
            return None;
        }
    }
    Some(Reference::Rust(path))
}

// Outer attributes are siblings of a mod_item in tree-sitter-rust. Walk
// past comments and other attributes to find path or conditional overrides.
fn declarations(root: Node<'_>, bytes: &[u8]) -> HashMap<String, bool> {
    let mut modules = HashMap::new();
    for item in children(root).filter(|n| n.kind() == "mod_item") {
        let Some(name) = item.child_by_field_name("name") else {
            continue;
        };
        let redirected = std::iter::successors(item.prev_named_sibling(), Node::prev_named_sibling)
            .filter(|n| !n.is_extra())
            .take_while(|n| n.kind() == "attribute_item")
            .filter_map(|n| children(children(n).next()?).next())
            .any(|attr| {
                matches!(
                    text(attr, bytes).trim_start_matches("r#"),
                    "path" | "cfg_attr"
                )
            });
        let ordinary =
            item.child_by_field_name("body").is_none() && !item.has_error() && !redirected;
        modules
            .entry(text(name, bytes).to_owned())
            .and_modify(|valid| *valid = false)
            .or_insert(ordinary);
    }
    modules
}

type Site = (NodeIndex, u16);

#[derive(Default)]
pub(in crate::performance::project) struct RustModules {
    // A module-only parent can have no summary. Retain the conventional
    // declarations an indirect link depends on until its source is verified.
    parents: HashMap<PathBuf, HashMap<String, Vec<Site>>>,
}

fn module_file(defs: &Definitions<'_>, base: &Path) -> Option<PathBuf> {
    let [flat, nested] = if base.ends_with("src") || base.as_os_str().is_empty() {
        [base.join("lib.rs"), base.join("main.rs")]
    } else {
        [base.with_extension("rs"), base.join("mod.rs")]
    };
    match (
        defs.contains_key(flat.as_path()),
        defs.contains_key(nested.as_path()),
    ) {
        (true, false) => Some(flat),
        (false, true) => Some(nested),
        _ => None,
    }
}

impl RustModules {
    pub(super) fn resolve(
        &mut self,
        defs: &Definitions<'_>,
        caller: &Path,
        reference: &str,
        site: Site,
    ) -> Option<NodeIndex> {
        let (module, name) = reference.rsplit_once("::")?;
        let mut local = caller.parent()?.to_path_buf();
        let current = caller.file_stem()?.to_str()?;
        if !matches!(current, "lib" | "main" | "mod") {
            local.push(current);
        }
        let mut base = local.clone();
        let mut parts = module.split("::").peekable();
        if parts.peek() == Some(&"crate") {
            parts.next();
            base = caller
                .ancestors()
                .find(|p| p.ends_with("src"))
                .unwrap_or(Path::new(""))
                .to_owned();
        }
        while parts.peek() == Some(&"super") {
            parts.next();
            if base.ends_with("src") || !base.pop() {
                return None;
            }
        }
        if parts.peek() == Some(&"self") {
            parts.next();
        }
        let mut checks = Vec::new();
        for segment in parts {
            if matches!(segment, "" | "crate" | "super" | "self" | "Self") || checks.len() >= 16 {
                return None;
            }
            if base != local {
                checks.push((module_file(defs, &base)?, segment));
            }
            base.push(segment);
        }
        let target = if base == local {
            caller.to_owned()
        } else {
            module_file(defs, &base)?
        };
        let id = at(defs, &target, "", name)?;
        for (parent, child) in checks {
            self.parents
                .entry(parent)
                .or_default()
                .entry(child.to_owned())
                .or_default()
                .push(site);
        }
        Some(id)
    }

    pub(in crate::performance::project) fn needs_check(&self, path: &Path) -> bool {
        self.parents.contains_key(path)
    }

    pub(in crate::performance::project) fn check(
        &mut self,
        path: &Path,
        source: &mut impl std::io::Read,
        links: &mut Links,
    ) -> std::io::Result<blake3::Hash> {
        use std::io::Read;
        const LIMIT: usize = 1024 * 1024;
        let mut required = self.parents.remove(path).unwrap_or_default();
        let mut bytes = Vec::new();
        source
            .by_ref()
            .take(LIMIT as u64 + 1)
            .read_to_end(&mut bytes)?;
        let mut hash = blake3::Hasher::new();
        hash.update(&bytes);
        if bytes.len() > LIMIT {
            hash.update_reader(source)?;
        } else if let Ok(text) = std::str::from_utf8(&bytes) {
            for name in plain_modules(text) {
                required.remove(name);
            }
        }
        for site in required.into_values().flatten() {
            links.remove(&site);
        }
        Ok(hash.finalize())
    }
}

// Only use a plain leading list of module declarations as a cross-file
// witness. Stop at attributes, inline bodies and unsupported syntax rather
// than searching comments, string literals or macros for a matching name.
fn plain_modules(mut source: &str) -> impl Iterator<Item = &str> {
    std::iter::from_fn(move || {
        source = source.trim_start();
        while source.starts_with("//") {
            source = source.split_once('\n')?.1.trim_start();
        }
        let (statement, rest) = source.split_once(';')?;
        let mut words = statement.split_whitespace();
        let mut keyword = words.next()?;
        if matches!(keyword, "pub" | "pub(crate)" | "pub(super)" | "pub(self)") {
            keyword = words.next()?;
        }
        if keyword != "mod" {
            return None;
        }
        let name = words.next()?;
        if words.next().is_some() || !name.chars().all(|c| c == '_' || c.is_alphanumeric()) {
            return None;
        }
        source = rest;
        Some(name)
    })
}
