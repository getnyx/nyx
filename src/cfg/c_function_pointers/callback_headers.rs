//! Preprocessor facts from headers selected by the project scan.
use super::{c_identifier_macros, plain_identifier, text};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Component, Path, PathBuf};
use tree_sitter::{Node, Parser};

#[derive(Debug)]
pub(super) enum Include {
    Quoted(PathBuf),
    Angle(PathBuf),
    Unknown,
}

impl Include {
    pub(super) fn from_node(node: Node<'_>, code: &[u8]) -> Self {
        let Some(path) = node.child_by_field_name("path") else {
            return Self::Unknown;
        };
        let spelling = text(path, code);
        if let Some(inner) = spelling.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
            return Self::Quoted(PathBuf::from(inner));
        }
        if let Some(inner) = spelling.strip_prefix('<').and_then(|s| s.strip_suffix('>')) {
            return Self::Angle(PathBuf::from(inner));
        }
        Self::Unknown
    }
}

#[derive(Debug, Default)]
struct Header {
    macros: Vec<(String, String)>,
    includes: Vec<Include>,
    unsupported: bool,
}

impl Header {
    fn parse(parser: &mut Parser, source: &[u8]) -> Option<Self> {
        let tree = parser.parse(source, None)?;
        let root = tree.root_node();
        let mut header = Self::default();
        if c_identifier_macros::unsupported_translation(root, source, &[], true) {
            header.unsupported = true;
            return Some(header);
        }
        let mut pending = vec![root];
        while let Some(node) = pending.pop() {
            match node.kind() {
                "preproc_def" | "preproc_function_def" => {
                    let name = text(node.child_by_field_name("name")?, source);
                    if !plain_identifier(name) {
                        header.unsupported = true;
                        break;
                    }
                    let replacement = node
                        .child_by_field_name("value")
                        .map_or("", |node| text(node, source));
                    header
                        .macros
                        .push((name.to_owned(), replacement.to_owned()));
                }
                "preproc_include" => header.includes.push(Include::from_node(node, source)),
                _ => pending.extend(node.named_children(&mut node.walk())),
            }
        }
        Some(header)
    }
}

/// Macro declarations and include edges in the headers selected for a scan.
#[derive(Debug)]
pub struct CallbackMacroHeaders {
    headers: BTreeMap<PathBuf, Header>,
    names: BTreeMap<std::ffi::OsString, Vec<PathBuf>>,
    fingerprint: String,
}

fn normalize(path: &Path) -> PathBuf {
    let mut result = PathBuf::new();
    for part in path.components() {
        match part {
            Component::CurDir => {}
            Component::ParentDir if result.file_name().is_some() => {
                result.pop();
            }
            _ => result.push(part.as_os_str()),
        }
    }
    result
}

impl CallbackMacroHeaders {
    pub(crate) fn collect(files: &[PathBuf]) -> Option<Self> {
        let selected: BTreeSet<_> = files
            .iter()
            .filter(|file| {
                matches!(
                    crate::utils::ext::lowercase_ext(file),
                    Some("h" | "hh" | "hpp" | "hxx" | "inc")
                )
            })
            .collect();
        if selected.is_empty() {
            return None;
        }
        let mut parser = Parser::new();
        parser
            .set_language(&tree_sitter_cpp::LANGUAGE.into())
            .ok()?;
        let mut headers = BTreeMap::new();
        let mut names = BTreeMap::<_, Vec<_>>::new();
        let mut fingerprint = blake3::Hasher::new();
        for file in selected {
            let path = normalize(file);
            if headers.contains_key(&path) {
                continue;
            }
            let name = path.file_name()?.to_owned();
            let bytes = std::fs::read(file).ok();
            fingerprint.update(blake3::hash(path.as_os_str().as_encoded_bytes()).as_bytes());
            let header = bytes
                .as_deref()
                .and_then(|source| {
                    fingerprint.update(blake3::hash(source).as_bytes());
                    Header::parse(&mut parser, source)
                })
                .unwrap_or(Header {
                    unsupported: true,
                    ..Header::default()
                });
            names.entry(name).or_default().push(path.clone());
            headers.insert(path, header);
        }
        (!headers.is_empty()).then(|| Self {
            headers,
            names,
            fingerprint: fingerprint.finalize().to_hex().to_string(),
        })
    }

    pub(crate) fn fingerprint(&self) -> &str {
        &self.fingerprint
    }

    fn resolve(&self, source: &Path, include: &Path) -> Option<&PathBuf> {
        let local = normalize(&source.parent()?.join(include));
        if let Some((path, _)) = self.headers.get_key_value(&local) {
            return Some(path);
        }
        // A configured include directory may differ from the caller's folder.
        // Use a unique matching suffix and avoid guessing across duplicate names.
        let candidates = self.names.get(include.file_name()?)?;
        let mut matching = candidates.iter().filter(|entry| entry.ends_with(include));
        let path = matching.next()?;
        matching.next().is_none().then_some(path)
    }

    pub(super) fn visit_macros(
        &self,
        source: &Path,
        includes: &[Include],
        mut visit: impl FnMut(&str, &str),
    ) -> Option<()> {
        let mut pending: Vec<_> = includes.iter().map(|include| (source, include)).collect();
        let mut visited = BTreeSet::new();
        while let Some((source, include)) = pending.pop() {
            let path = match include {
                Include::Quoted(path) => self.resolve(source, path)?,
                Include::Angle(path) => {
                    let Some(header) = self.resolve(source, path) else {
                        continue;
                    };
                    header
                }
                Include::Unknown => return None,
            };
            if !visited.insert(path) {
                continue;
            }
            let header = self.headers.get(path)?;
            if header.unsupported {
                return None;
            }
            for (name, replacement) in &header.macros {
                visit(name, replacement);
            }
            pending.extend(header.includes.iter().map(|entry| (path.as_path(), entry)));
        }
        Some(())
    }
}
