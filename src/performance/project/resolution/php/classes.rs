//! A class without methods has no summary. Check for competing declarations
//! while verifying file hashes. Source tokens can only veto an existing link.
use super::*;
use std::io::{self, Read};

struct Target<'a> {
    source: &'a Path,
    calls: Vec<(NodeIndex, u16)>,
}

#[derive(Default)]
pub(in crate::performance::project) struct PhpClasses<'a> {
    targets: HashMap<&'a [u8], HashMap<&'a [u8], Target<'a>>>,
    buffer: Vec<u8>,
}

impl<'a> PhpClasses<'a> {
    pub(in crate::performance::project) fn linked(
        functions: &Functions<'a>,
        links: &Links,
    ) -> Self {
        let mut result = Self::default();
        for (&id, f) in functions {
            if f.summary.lang != "php" {
                continue;
            }
            for call in &f.project.calls {
                let Reference::Php {
                    class: Some(class), ..
                } = &call.reference
                else {
                    continue;
                };
                let key = (id, call.op);
                let Some(link) = links.get(&key) else {
                    continue;
                };
                let (namespace, name) = class.rsplit_once('\\').unwrap_or(("", class));
                result
                    .targets
                    .entry(namespace.as_bytes())
                    .or_default()
                    .entry(name.as_bytes())
                    .or_insert_with(|| Target {
                        source: Path::new(&functions[&link.target].summary.file_path),
                        calls: Vec::new(),
                    })
                    .calls
                    .push(key);
            }
        }
        result
    }

    pub(in crate::performance::project) fn needs_check(&self, path: &Path) -> bool {
        !self.targets.is_empty() && crate::utils::ext::lowercase_ext(path) == Some("php")
    }

    pub(in crate::performance::project) fn check(
        &mut self,
        path: &Path,
        source: &mut std::fs::File,
        links: &mut Links,
    ) -> io::Result<blake3::Hash> {
        const LIMIT: usize = 16 * 1024 * 1024;
        self.buffer.clear();
        source
            .by_ref()
            .take(LIMIT as u64 + 1)
            .read_to_end(&mut self.buffer)?;
        let mut hash = blake3::Hasher::new();
        hash.update(&self.buffer);
        if self.buffer.len() > LIMIT {
            // Unknown declarations invalidate PHP static targets only.
            for target in self
                .targets
                .drain()
                .flat_map(|(_, classes)| classes.into_values())
            {
                for key in target.calls {
                    links.remove(&key);
                }
            }
            hash.update_reader(source)?;
        } else {
            self.buffer.make_ascii_lowercase();
            declarations(&self.buffer, |namespace, name| {
                if let Some(target) = self
                    .targets
                    .get_mut(namespace)
                    .and_then(|classes| classes.get_mut(name))
                    && target.source != path
                {
                    for key in target.calls.drain(..) {
                        links.remove(&key);
                    }
                }
            });
        }
        Ok(hash.finalize())
    }
}

fn trivia(mut bytes: &[u8]) -> &[u8] {
    loop {
        bytes = bytes.trim_ascii_start();
        if let Some(rest) = bytes.strip_prefix(b"/*") {
            let Some(end) = rest.windows(2).position(|w| w == b"*/") else {
                return &[];
            };
            bytes = &rest[end + 2..];
        } else if bytes.starts_with(b"//") || bytes.starts_with(b"#") && !bytes.starts_with(b"#[") {
            let Some(end) = bytes.iter().position(|b| matches!(b, b'\r' | b'\n')) else {
                return &[];
            };
            bytes = &bytes[end + 1..];
        } else {
            return bytes;
        }
    }
}

fn word(bytes: &[u8]) -> &[u8] {
    let len = bytes
        .iter()
        .take_while(|&&b| !b.is_ascii() || b.is_ascii_alphanumeric() || matches!(b, b'_' | b'\\'))
        .count();
    &bytes[..len]
}

fn declarations(mut bytes: &[u8], mut visit: impl FnMut(&[u8], &[u8])) {
    let mut namespace: &[u8] = b"";
    loop {
        bytes = trivia(bytes);
        let Some((&first, rest)) = bytes.split_first() else {
            return;
        };
        if matches!(first, b'\'' | b'"' | b'`') {
            bytes = rest;
            while let Some((&b, next)) = bytes.split_first() {
                bytes = next;
                if b == first {
                    break;
                }
                if b == b'\\' && !bytes.is_empty() {
                    bytes = &bytes[1..];
                }
            }
            continue;
        }
        let keyword = word(bytes);
        if keyword.is_empty() {
            bytes = rest;
            continue;
        }
        bytes = &bytes[keyword.len()..];
        match keyword {
            b"namespace" => {
                bytes = trivia(bytes);
                let name = word(bytes);
                if matches!(trivia(&bytes[name.len()..]).first(), Some(b';' | b'{')) {
                    namespace = name;
                }
                bytes = &bytes[name.len()..];
            }
            b"class" | b"interface" | b"trait" | b"enum" => {
                bytes = trivia(bytes);
                let name = word(bytes);
                if !name.is_empty() {
                    visit(namespace, name);
                }
                bytes = &bytes[name.len()..];
            }
            _ => {}
        }
    }
}
