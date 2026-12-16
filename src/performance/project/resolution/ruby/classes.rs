//! Empty methods, constant assignments and open classes may have no
//! summaries. While verifying the hashes, allow these source tokens to
//! veto a link. Only the parsed declarations can create a link.
use super::*;
use std::io::{self, Read};

struct Target<'a> {
    source: &'a Path,
    calls: Vec<(NodeIndex, u16)>,
}

#[derive(Default)]
pub(in crate::performance::project) struct RubyClasses<'a> {
    targets: HashMap<&'a [u8], Target<'a>>,
    buffer: Vec<u8>,
}

impl<'a> RubyClasses<'a> {
    pub(in crate::performance::project) fn linked(
        functions: &Functions<'a>,
        links: &Links,
    ) -> Self {
        let mut result = Self::default();
        for (&id, f) in functions {
            if f.summary.lang != "ruby" {
                continue;
            }
            for call in &f.project.calls {
                let Reference::Ruby { owner, name } = &call.reference else {
                    continue;
                };
                let key = (id, call.op);
                let Some(link) = links.get(&key) else {
                    continue;
                };
                // A second declaration of the receiver root can change any
                // member of that constant path, including nested modules.
                let root = owner
                    .as_deref()
                    .and_then(|s| s.split("::").next())
                    .unwrap_or(name);
                let target = &functions[&link.target];
                let models = target.project.ruby_method.iter().flat_map(|m| &m.models);
                for constant in std::iter::once(root).chain(models.map(String::as_str)) {
                    result
                        .targets
                        .entry(constant.as_bytes())
                        .or_insert_with(|| Target {
                            source: Path::new(&target.summary.file_path),
                            calls: Vec::new(),
                        })
                        .calls
                        .push(key);
                }
            }
        }
        result
    }

    pub(in crate::performance::project) fn needs_check(&self, path: &Path) -> bool {
        !self.targets.is_empty() && crate::utils::ext::lowercase_ext(path) == Some("rb")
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
            for (_, target) in self.targets.drain() {
                for key in target.calls {
                    links.remove(&key);
                }
            }
            hash.update_reader(source)?;
        } else {
            declarations(&self.buffer, |name| {
                if let Some(target) = self.targets.get_mut(name)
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

fn word(bytes: &[u8]) -> &[u8] {
    let len = bytes
        .iter()
        .take_while(|&&b| {
            !b.is_ascii() || b.is_ascii_alphanumeric() || matches!(b, b'_' | b'!' | b'?')
        })
        .count();
    &bytes[..len]
}

// A normal public_send(:lookup, ...) does not replace the lookup.
// Inspect the literal method selected by the reflective call.
pub(super) fn changes_lookup(call: &[u8]) -> bool {
    let mut name = word(call);
    if matches!(name, b"send" | b"public_send" | b"__send__") {
        let tail = call[name.len()..].trim_ascii_start();
        let arg = tail.strip_prefix(b"(").unwrap_or(tail).trim_ascii_start();
        let Some((b':' | b'\'' | b'"', rest)) = arg.split_first() else {
            return false;
        };
        name = word(rest);
    }
    matches!(
        name,
        b"define_singleton_method"
            | b"class_eval"
            | b"module_eval"
            | b"instance_eval"
            | b"const_set"
            | b"remove_const"
            | b"extend"
            | b"prepend"
            | b"define_method"
            | b"alias_method"
            | b"remove_method"
            | b"undef_method"
    )
}

fn declarations(mut bytes: &[u8], mut visit: impl FnMut(&[u8])) {
    while let Some((&first, rest)) = bytes.split_first() {
        if first == b'#' {
            let Some(end) = rest.iter().position(|&b| b == b'\n') else {
                break;
            };
            bytes = &rest[end + 1..];
            continue;
        }
        if matches!(first, b'\'' | b'"' | b'`') {
            bytes = rest;
            while let Some((&b, next)) = bytes.split_first() {
                bytes = next;
                if b == first {
                    break;
                }
                if b == b'\\' && !bytes.is_empty() {
                    bytes = &bytes[1..]
                }
            }
            continue;
        }
        let token = word(bytes);
        if token.is_empty() {
            bytes = rest;
            continue;
        }
        bytes = &bytes[token.len()..];
        let tail = bytes.trim_ascii_start();
        match token {
            b"class" | b"module" | b"def" => {
                let tail = tail.strip_prefix(b"<<").unwrap_or(tail).trim_ascii_start();
                visit(word(tail.strip_prefix(b"::").unwrap_or(tail)));
            }
            b"alias" | b"undef" | b"alias_method" | b"define_method" | b"undef_method"
            | b"remove_method" | b"memoize" => {
                let tail = tail.strip_prefix(b"(").unwrap_or(tail).trim_ascii_start();
                visit(word(tail.strip_prefix(b":").unwrap_or(tail)));
            }
            _ if first.is_ascii_uppercase() => {
                if matches!(tail, [b'=', b'=' | b'>' | b'~', ..]) {
                    continue;
                }
                if tail.starts_with(b"=")
                    || tail.starts_with(b"||=")
                    || tail.starts_with(b"&&=")
                    || tail
                        .strip_prefix(b".")
                        .is_some_and(|rest| changes_lookup(rest.trim_ascii_start()))
                {
                    visit(token);
                }
            }
            _ => {}
        }
    }
}
