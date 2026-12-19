use super::*;
use std::collections::{HashSet, hash_map::Entry};

struct Declaration {
    visible: usize,
    definition: Option<usize>,
    function: CFunction,
}

#[derive(Default)]
pub(in crate::performance) struct CBindings {
    complete: bool,
    opaque_header: bool,
    headers: HashSet<String>,
    macros: HashSet<String>,
    shadowed: HashSet<String>,
    locals: HashMap<usize, HashSet<String>>,
    declarations: HashMap<String, Option<Declaration>>,
}

fn header(name: &str) -> Option<&'static str> {
    Some(match name {
        "strlen" | "strchr" | "strrchr" | "memchr" | "strcat" | "strncat" | "memset" | "memcpy" => {
            "<string.h>"
        }
        "malloc" | "calloc" | "realloc" | "free" => "<stdlib.h>",
        "true" | "false" => "<stdbool.h>",
        "pthread_create" | "pthread_join" => "<pthread.h>",
        "fopen" | "fread" | "fgetc" | "fgets" | "fclose" => "<stdio.h>",
        _ if name.starts_with("curl_easy_")
            || name.starts_with("CURLOPT_")
            || name.starts_with("CURLPROTO_") =>
        {
            "<curl/curl.h>"
        }
        _ if name.starts_with("sqlite3_") || name.starts_with("SQLITE_") => "<sqlite3.h>",
        _ => return None,
    })
}

impl CBindings {
    pub(in crate::performance) fn get<'a>(
        imports: &'a Imports<'_>,
        at: Node<'_>,
        bytes: &[u8],
    ) -> &'a Self {
        imports.c_project.get_or_init(|| {
            let root = std::iter::successors(Some(at), Node::parent)
                .last()
                .unwrap();
            let mut file = Self::default();
            file.complete = root.kind() == "translation_unit"
                && !root.has_error()
                && root.descendant_count() <= 131_072
                && file.visit(root, None, bytes, 96).is_some();
            file
        })
    }

    pub(in crate::performance) fn macro_name(&self, name: &str) -> bool {
        !self.complete || self.macros.contains(name)
    }

    pub(in crate::performance) fn builtin(&self, name: &str) -> bool {
        !self.macro_name(name)
            && !self.shadowed.contains(name)
            && header(name).is_some_and(|path| self.headers.contains(path))
    }

    pub(in crate::performance) fn unique(&self, function: Node<'_>, bytes: &[u8]) -> bool {
        !self.opaque_header && self.definition(function, bytes).is_some()
    }

    fn declaration(&self, name: &str) -> Option<&Declaration> {
        if self.macro_name(name) {
            return None;
        }
        self.declarations.get(name)?.as_ref()
    }

    pub(super) fn definition(&self, function: Node<'_>, bytes: &[u8]) -> Option<CFunction> {
        let name = declarator::name(function, bytes)?;
        let decl = self.declaration(name)?;
        (decl.definition == Some(function.id())).then_some(decl.function)
    }

    fn visible(&self, at: Node<'_>, bytes: &[u8]) -> Option<CFunction> {
        if at.kind() != "identifier" {
            return None;
        }
        let name = text(at, bytes);
        let decl = self.declaration(name)?;
        let caller = std::iter::successors(Some(at), Node::parent)
            .find(|n| n.kind() == "function_definition")?;
        if at.start_byte() < decl.visible
            || !self.unique(caller, bytes)
            || self
                .locals
                .get(&caller.id())
                .is_some_and(|names| names.contains(name))
        {
            return None;
        }
        Some(decl.function)
    }

    pub(in crate::performance) fn worker(&self, at: Node<'_>, bytes: &[u8]) -> bool {
        self.visible(at, bytes)
            .is_some_and(|decl| declarator::thread_entry(decl.signature))
    }

    pub(in crate::performance::project::resolution) fn reference(
        &self,
        call: &syntax::Call<'_, '_>,
        bytes: &[u8],
    ) -> Option<Reference> {
        if call.receiver.is_some() {
            return None;
        }
        Some(Reference::C {
            name: call.leaf.into(),
            declaration: self.visible(call.function, bytes)?,
        })
    }

    fn declare(&mut self, name: &str, scope: Option<usize>, decl: Option<Declaration>) {
        if let Some(scope) = scope {
            self.locals.entry(scope).or_default().insert(name.into());
            return;
        }
        if header(name).is_some() {
            self.shadowed.insert(name.into());
        }
        let entry = match self.declarations.entry(name.into()) {
            Entry::Vacant(slot) => {
                slot.insert(decl);
                return;
            }
            Entry::Occupied(slot) => slot.into_mut(),
        };
        // Once a name has internal linkage, a subsequent compatible
        // declaration without a storage class inherits that linkage.
        if let Some(old) = entry
            && let Some(new) = decl
            && old.function.signature == new.function.signature
            && (old.function.internal || !new.function.internal)
            && (old.definition.is_none() || new.definition.is_none())
        {
            old.definition = old.definition.or(new.definition);
        } else {
            *entry = None;
        }
    }

    // Return whether preprocessing or an unsupported binding can change
    // this declaration. Never export a cost from a conditional definition.
    fn visit(
        &mut self,
        node: Node<'_>,
        scope: Option<usize>,
        bytes: &[u8],
        depth: u8,
    ) -> Option<bool> {
        let next = depth.checked_sub(1)?;
        match node.kind() {
            "preproc_include" => {
                let path = node.child_by_field_name("path")?;
                if path.kind() == "system_lib_string"
                    && path.end_byte() - path.start_byte() <= 256
                    && node.parent()?.kind() == "translation_unit"
                {
                    // Headers outside the known set may replace even a
                    // locally visible function with a preprocessor macro.
                    let include = text(path, bytes);
                    if matches!(
                        include,
                        "<assert.h>"
                            | "<complex.h>"
                            | "<ctype.h>"
                            | "<errno.h>"
                            | "<fenv.h>"
                            | "<float.h>"
                            | "<inttypes.h>"
                            | "<iso646.h>"
                            | "<limits.h>"
                            | "<locale.h>"
                            | "<math.h>"
                            | "<setjmp.h>"
                            | "<signal.h>"
                            | "<stdalign.h>"
                            | "<stdarg.h>"
                            | "<stdatomic.h>"
                            | "<stdbool.h>"
                            | "<stddef.h>"
                            | "<stdint.h>"
                            | "<stdio.h>"
                            | "<stdlib.h>"
                            | "<stdnoreturn.h>"
                            | "<string.h>"
                            | "<tgmath.h>"
                            | "<threads.h>"
                            | "<time.h>"
                            | "<uchar.h>"
                            | "<wchar.h>"
                            | "<wctype.h>"
                            | "<pthread.h>"
                            | "<unistd.h>"
                            | "<sys/types.h>"
                            | "<sys/stat.h>"
                            | "<fcntl.h>"
                            | "<curl/curl.h>"
                            | "<sqlite3.h>"
                    ) {
                        self.headers.insert(include.into());
                    } else {
                        self.opaque_header = true;
                    }
                } else {
                    self.opaque_header = true;
                }
                return Some(true);
            }
            "preproc_def" | "preproc_function_def" => {
                let name = text(node.child_by_field_name("name")?, bytes);
                if name.len() > 256 {
                    return None;
                }
                self.macros.insert(name.into());
                return Some(true);
            }
            "preproc_call" => {
                let directive = text(node.child_by_field_name("directive")?, bytes);
                if directive.ends_with("undef") {
                    let name = text(node.child_by_field_name("argument")?, bytes)
                        .split_ascii_whitespace()
                        .next()?;
                    if name.len() > 256 {
                        return None;
                    }
                    self.macros.insert(name.into());
                }
                return Some(true);
            }
            "identifier" => {
                let name = text(node, bytes);
                if header(name).is_some_and(|path| !self.headers.contains(path)) {
                    self.shadowed.insert(name.into());
                }
            }
            _ => {}
        }
        let definition = node.kind() == "function_definition";
        let child_scope = if definition { Some(node.id()) } else { scope };
        let mut changed = node.kind().starts_with("preproc_");
        if !self.macros.is_empty() && node.child_count() == 0 {
            changed |= self.macros.contains(text(node, bytes));
        }
        for child in node.children(&mut node.walk()).filter(|n| !n.is_extra()) {
            if child.is_named() {
                changed |= self.visit(child, child_scope, bytes, next)?;
            } else if !self.macros.is_empty() {
                // Some C keywords, e.g. unsigned, are anonymous tokens.
                changed |= self.macros.contains(text(child, bytes));
            }
        }
        match node.kind() {
            "enumerator" => {
                let name = text(node.child_by_field_name("name")?, bytes);
                changed |= scope.is_some() && header(name).is_some();
                self.declare(name, scope, None)
            }
            "parameter_declaration" if scope.is_none() => {}
            "declaration" | "type_definition" | "function_definition" | "parameter_declaration" => {
                let mut cursor = node.walk();
                let mut parts = node
                    .children_by_field_name("declarator", &mut cursor)
                    .peekable();
                let direct = !changed
                    && matches!(node.kind(), "declaration" | "function_definition")
                    && node.parent()?.kind() == "translation_unit";
                let mut single = true;
                while let Some(part) = parts.next() {
                    let Some(name) = declarator::name(part, bytes) else {
                        if part.kind().starts_with("abstract_") {
                            continue;
                        }
                        return None;
                    };
                    let decl = if direct && single && parts.peek().is_none() {
                        declarator::signature(node, bytes).map(|function| Declaration {
                            visible: part.end_byte(),
                            definition: definition.then_some(node.id()),
                            function,
                        })
                    } else {
                        None
                    };
                    // Skip only the function hiding a library API locally.
                    changed |= scope.is_some() && header(name).is_some();
                    self.declare(name, scope, decl);
                    single = false;
                }
            }
            _ => {}
        }
        Some(changed || definition && scope.is_some())
    }
}
