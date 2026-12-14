//! Preprocessor facts from headers selected by the project scan.
use super::{c_identifier_macros, plain_identifier, text, unqualified_name};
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
pub(super) struct Header {
    pub(super) macros: Vec<(String, String)>,
    pub(super) function_names: BTreeSet<String>,
    pub(super) using_directive: bool,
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
                "preproc_call" if unmodeled_include(node, source) => {
                    header.unsupported = true;
                    break;
                }
                "function_declarator" => {
                    if let Some(declarator) = node.child_by_field_name("declarator") {
                        if let Some(name) = unqualified_name(declarator) {
                            header.function_names.insert(text(name, source).to_owned());
                        } else {
                            pending.push(declarator);
                        }
                    }
                }
                "using_declaration" => {
                    if let Some(name) = super::cpp_using_name(node) {
                        header.function_names.insert(text(name, source).to_owned());
                    } else {
                        header.using_directive = true;
                    }
                }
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
                    file.extension().and_then(std::ffi::OsStr::to_str),
                    Some("h" | "H" | "hh" | "hpp" | "hxx" | "h++" | "inc")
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

    fn resolve(&self, source: &Path, include: &Path, quoted: bool) -> Result<Option<&PathBuf>, ()> {
        if quoted && let Some(parent) = source.parent() {
            let local = normalize(&parent.join(include));
            if let Some((path, _)) = self.headers.get_key_value(&local) {
                return Ok(Some(path));
            }
        }
        // Include directories are outside the source snapshot. A unique
        // selected suffix can contribute facts, but an ambiguous suffix
        // cannot be treated as an external system header.
        let Some(candidates) = include.file_name().and_then(|name| self.names.get(name)) else {
            return Ok(None);
        };
        let mut matching = candidates.iter().filter(|path| path.ends_with(include));
        let chosen = matching.next();
        if matching.next().is_some() {
            return Err(());
        }
        Ok(chosen)
    }

    pub(super) fn visit_headers(
        &self,
        source: &Path,
        includes: &[Include],
        mut visit: impl FnMut(&Header),
    ) -> Option<()> {
        let mut pending: Vec<_> = includes.iter().map(|include| (source, include)).collect();
        let mut visited = BTreeSet::new();
        while let Some((source, include)) = pending.pop() {
            let path = match include {
                Include::Quoted(path) => self.resolve(source, path, true).ok()??,
                Include::Angle(path) => {
                    let Some(header) = self.resolve(source, path, false).ok()? else {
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
            visit(header);
            pending.extend(header.includes.iter().map(|entry| (path.as_path(), entry)));
        }
        Some(())
    }
}

/// Includes which the grammar leaves as generic preprocessor calls.
pub(super) fn unmodeled_include(node: Node<'_>, source: &[u8]) -> bool {
    node.child_by_field_name("directive")
        .is_some_and(|directive| {
            matches!(
                text(directive, source).trim_start_matches('#').trim(),
                "include_next" | "import"
            )
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn ambiguous_project_angle_header_leaves_callbacks_unresolved() {
        let root = tempfile::tempdir().unwrap();
        let local = root.path().join("callback.h");
        let other = root.path().join("other/callback.h");
        fs::create_dir(other.parent().unwrap()).unwrap();
        fs::write(&local, "#define LOCAL() observe()\n").unwrap();
        fs::write(&other, "#define COMPETING() observe()\n").unwrap();
        let headers = CallbackMacroHeaders::collect(&[local, other]).unwrap();
        let caller = root.path().join("caller.c");
        assert!(
            headers
                .visit_headers(&caller, &[Include::Angle("callback.h".into())], |_| {})
                .is_none()
        );
        let mut names = Vec::new();
        headers
            .visit_headers(&caller, &[Include::Quoted("callback.h".into())], |header| {
                names.extend(header.macros.iter().map(|(name, _)| name.clone()));
            })
            .unwrap();
        assert_eq!(names, ["LOCAL"]);
    }

    #[test]
    fn records_named_header_overloads_that_return_a_function_pointer() {
        let mut parser = Parser::new();
        parser
            .set_language(&tree_sitter_cpp::LANGUAGE.into())
            .unwrap();
        let header = Header::parse(&mut parser, b"void (*make_handler(int))(void);\n").unwrap();
        assert!(header.function_names.contains("make_handler"));
    }

    #[test]
    fn include_next_in_a_project_header_leaves_callbacks_unresolved() {
        let root = tempfile::tempdir().unwrap();
        let wrapper = root.path().join("callback.h");
        fs::write(&wrapper, "#include_next <callback.h>\n").unwrap();
        let headers = CallbackMacroHeaders::collect(&[wrapper]).unwrap();
        let caller = root.path().join("caller.c");
        assert!(
            headers
                .visit_headers(&caller, &[Include::Quoted("callback.h".into())], |_| {})
                .is_none()
        );
    }
}
