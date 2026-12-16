//! Resolve supported API paths at the declaration site of each alias. No
//! method spelling alone establishes that an operation performs I/O.
use super::*;
use crate::performance::project::EcmaBindings;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Api {
    Global,
    Undici,
    Fetch,
    Fs,
    Promises,
    FileRead,
    SyncFile(usize),
    Pg,
    PgConstructor,
    PgClient,
}

impl Api {
    fn member(self, name: &str) -> Option<Self> {
        Some(match (self, name) {
            (Self::Global | Self::Undici, "fetch") => Self::Fetch,
            (Self::Pg, "Client" | "Pool") => Self::PgConstructor,
            (Self::Fs, "promises") => Self::Promises,
            (
                Self::Promises,
                "readFile" | "stat" | "lstat" | "readdir" | "readlink" | "realpath",
            ) => Self::FileRead,
            (
                Self::Fs,
                "readFileSync" | "statSync" | "lstatSync" | "readdirSync" | "readlinkSync"
                | "realpathSync" | "accessSync" | "existsSync" | "mkdirSync" | "mkdtempSync"
                | "rmdirSync" | "unlinkSync" | "rmSync" | "truncateSync" | "closeSync"
                | "fsyncSync" | "fstatSync" | "opendirSync",
            ) => Self::SyncFile(1),
            (
                Self::Fs,
                "writeFileSync" | "appendFileSync" | "openSync" | "renameSync" | "copyFileSync"
                | "cpSync" | "writeSync" | "readSync" | "chmodSync" | "linkSync" | "symlinkSync",
            ) => Self::SyncFile(2),
            _ => return None,
        })
    }

    fn import(module: &str, export: &str) -> Option<Self> {
        let root = match module {
            "fs" | "node:fs" => Self::Fs,
            "fs/promises" | "node:fs/promises" => Self::Promises,
            "pg" => Self::Pg,
            "undici" => Self::Undici,
            "node-fetch" if export == "default" => return Some(Self::Fetch),
            _ => return None,
        };
        if matches!(export, "default" | "*") {
            Some(root)
        } else {
            root.member(export)
        }
    }
}

pub(super) fn resolve(names: &EcmaBindings, node: Node<'_>, bytes: &[u8]) -> Option<Api> {
    fn path(names: &EcmaBindings, node: Node<'_>, bytes: &[u8], depth: u8) -> Option<Api> {
        let remaining = depth.checked_sub(1)?;
        let next = |n| path(names, n, bytes, remaining);
        let node = peel(node);
        match node.kind() {
            "member_expression" if node.child_by_field_name("optional_chain").is_none() => {
                next(node.child_by_field_name("object")?)?
                    .member(text(node.child_by_field_name("property")?, bytes))
            }
            "nested_type_identifier" => next(node.child_by_field_name("module")?)?
                .member(text(node.child_by_field_name("name")?, bytes)),
            "new_expression" => (next(node.child_by_field_name("constructor")?)?
                == Api::PgConstructor)
                .then_some(Api::PgClient),
            "identifier" | "type_identifier" => {
                let name = text(node, bytes);
                if !names.unchanged(node, name) {
                    return None;
                }
                if let Some((module, export)) = names.import(node, bytes, name) {
                    return Api::import(module, export);
                }
                if matches!(name, "fetch" | "globalThis" | "window")
                    && names.unbound(node, bytes, name)
                {
                    return Some(if name == "fetch" {
                        Api::Fetch
                    } else {
                        Api::Global
                    });
                }
                let declaration = names.declaration(node, bytes, name)?;
                match declaration.kind() {
                    "variable_declarator" => next(declaration.child_by_field_name("value")?),
                    "required_parameter" => {
                        let ty = only(declaration.child_by_field_name("type")?)?;
                        (next(ty)? == Api::PgConstructor).then_some(Api::PgClient)
                    }
                    _ => None,
                }
            }
            _ => None,
        }
    }
    path(names, node, bytes, 8)
}

fn literal<'a>(node: Node<'_>, bytes: &'a [u8]) -> Option<&'a str> {
    let node = peel(node);
    if !matches!(node.kind(), "string" | "template_string")
        || children(node).any(|c| c.kind() != "string_fragment")
    {
        return None;
    }
    let raw = text(node, bytes);
    raw.get(1..raw.len().checked_sub(1)?)
}

// A spread, accessor, computed property or inherited value can override the
// method or the file open flags. Only reason about visible data properties.
fn options(init: Node<'_>, bytes: &[u8], fetch: bool) -> Option<()> {
    let init = peel(init);
    if !fetch && literal(init, bytes).is_some() {
        return Some(());
    }
    if init.kind() != "object" || init.named_child_count() > 32 {
        return None;
    }
    let mut seen = false;
    for pair in children(init) {
        if pair.kind() != "pair" {
            return None;
        }
        let key = pair.child_by_field_name("key")?;
        let key = match key.kind() {
            "property_identifier" => text(key, bytes),
            "string" => literal(key, bytes)?,
            _ => return None,
        };
        match (fetch, key) {
            (_, "__proto__") | (true, "body") => return None,
            (true, "method") | (false, "flag") => {
                let value = literal(pair.child_by_field_name("value")?, bytes)?;
                if seen || (fetch && !value.eq_ignore_ascii_case("GET")) || (!fetch && value != "r")
                {
                    return None;
                }
                seen = true;
            }
            _ => {}
        }
    }
    Some(())
}

// A Request can carry its own method. A FileHandle can carry a shared
// offset. Neither establishes an independent read of an item URL or path.
pub(super) fn opaque_target(mut node: Node<'_>, bindings: &Bindings<'_>) -> bool {
    for _ in 0..8 {
        let Some(decl) = bindings.declaration(peel(node)) else {
            return false;
        };
        if bindings.declared_type(decl).is_some_and(|ty| {
            ty.split(|c: char| !c.is_alphanumeric() && c != '_')
                .any(|name| matches!(name, "Request" | "RequestInfo" | "FileHandle"))
        }) {
            return true;
        }
        let next = match decl.kind() {
            "for_in_statement" => decl.child_by_field_name("right"),
            "variable_declarator" => decl.child_by_field_name("value"),
            _ => None,
        };
        let Some(next) = next else { return false };
        node = next;
    }
    true
}

pub(super) fn target(
    args: Node<'_>,
    bytes: &[u8],
    bindings: &Bindings<'_>,
    fetch: bool,
) -> Option<()> {
    let mut args = children(args);
    let target = peel(args.next()?);
    if matches!(target.kind(), "object" | "array" | "new_expression")
        || opaque_target(target, bindings)
    {
        return None;
    }
    if let Some(init) = args.next() {
        options(init, bytes, fetch)?;
    }
    args.next().is_none().then_some(())
}

// Accept an executed pg SELECT with exactly the positional binds it consumes.
// The shared SQL tokenizer also supports SQLite's '?' bind syntax. A pg
// placeholder must be numbered, so conservatively skip '?' even in literals.
pub(super) fn query(args: Node<'_>, bytes: &[u8]) -> Option<()> {
    let mut args = children(args);
    let sql = literal(args.next()?, bytes)?;
    let binds = peel(args.next()?);
    if args.next().is_some() || binds.kind() != "array" || sql.contains('?') {
        return None;
    }
    let count = io::sql::pg_lookup(sql)?;
    // Holes shift the positions of later values. A trailing comma does not.
    let mut values = 0;
    let mut empty = true;
    for entry in binds.children(&mut binds.walk()).filter(|n| !n.is_extra()) {
        match entry.kind() {
            "[" | "]" => {}
            "," if !empty => empty = true,
            "," | "spread_element" => return None,
            _ => {
                values += 1;
                empty = false;
            }
        }
    }
    (values == count).then_some(())
}
