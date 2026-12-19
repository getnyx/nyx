//! Java imports name types or static members. Keep their qualified names
//! through replay, and never turn a value receiver into a class reference.
mod methods;
pub(super) use methods::Methods;

use super::*;
use std::collections::HashSet;
use syntax::{children, text};

/// Scope in which a method has a proven direct target. Instance methods
/// require an implicit or explicit `this`, even if their visibility is public.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(in crate::performance::project) enum JavaMethod {
    ClassOnly,
    SamePackage,
    Public,
}

pub(in crate::performance::project) fn java_method(
    function: Node<'_>,
    bytes: &[u8],
    imports: &Imports<'_>,
) -> Option<JavaMethod> {
    let classes = JavaClasses::get(imports, function, bytes);
    let class = function.parent()?.parent()?;
    let name = text(function.child_by_field_name("name")?, bytes);
    if !classes.unique_method(function, name)
        || !JavaClasses::fixed_dispatch(function, class)
        || children(function.child_by_field_name("parameters")?)
            .any(|p| p.kind() != "formal_parameter")
    {
        return None;
    }
    Some(
        if !JavaClasses::modifier(function, "static") || JavaClasses::modifier(function, "private")
        {
            JavaMethod::ClassOnly
        } else if JavaClasses::modifier(class, "public")
            && JavaClasses::modifier(function, "public")
        {
            JavaMethod::Public
        } else {
            JavaMethod::SamePackage
        },
    )
}

struct Class {
    qualified: String,
    // Index *all* declarations before cheap bodies are skipped. In particular
    // even a constant-return overload rules out direct dispatch by name.
    methods: HashMap<String, Option<Member>>,
}

struct Member {
    id: usize,
    is_static: bool,
}

#[derive(Default)]
pub(in crate::performance) struct JavaClasses {
    package: String,
    declared: HashSet<String>,
    types: HashMap<String, Option<String>>,
    statics: HashMap<String, Option<String>>,
    static_wildcard: bool,
    classes: HashMap<usize, Class>,
}

fn path(node: Node<'_>, bytes: &[u8]) -> Option<String> {
    let raw = text(node, bytes);
    if raw.is_empty() || raw.len() > 512 {
        return None;
    }
    let name: String = raw.chars().filter(|c| !c.is_whitespace()).collect();
    name.chars()
        .all(|c| c.is_alphanumeric() || matches!(c, '_' | '$' | '.'))
        .then_some(name)
}

/// A missing declaration denotes the unnamed package. Keep it distinct
/// from unavailable source information, including in cheap summaries.
pub(in crate::performance) fn java_package(root: Node<'_>, bytes: &[u8]) -> Option<String> {
    if root.kind() != "program" || root.has_error() || root.descendant_count() > 131_072 {
        return None;
    }
    match children(root).next() {
        Some(item) if item.kind() == "package_declaration" => path(children(item).last()?, bytes),
        _ => Some(String::new()),
    }
}

impl JavaClasses {
    pub(in crate::performance) fn get<'a>(
        imports: &'a Imports<'_>,
        at: Node<'_>,
        bytes: &[u8],
    ) -> &'a Self {
        imports.java_project.get_or_init(|| {
            let root = std::iter::successors(Some(at), Node::parent)
                .last()
                .unwrap();
            Self::collect(root, bytes).unwrap_or_default()
        })
    }

    pub(in crate::performance) fn modifier(node: Node<'_>, name: &str) -> bool {
        children(node).next().is_some_and(|mods| {
            mods.kind() == "modifiers" && mods.children(&mut mods.walk()).any(|m| m.kind() == name)
        })
    }

    pub(in crate::performance) fn fixed_dispatch(function: Node<'_>, class: Node<'_>) -> bool {
        Self::modifier(function, "static")
            || Self::modifier(function, "private")
            || Self::modifier(function, "final")
            || Self::modifier(class, "final")
    }

    pub(in crate::performance) fn unique_method(&self, function: Node<'_>, name: &str) -> bool {
        function
            .parent()
            .and_then(|body| body.parent())
            .and_then(|class| self.classes.get(&class.id()))
            .and_then(|class| class.methods.get(name))
            .and_then(Option::as_ref)
            .is_some_and(|method| method.id == function.id())
    }

    pub(in crate::performance) fn class_receiver(
        &self,
        receiver: Node<'_>,
        bytes: &[u8],
        imports: &Imports<'_>,
    ) -> bool {
        receiver.kind() == "identifier"
            && receiver.end_byte() - receiver.start_byte() <= 256
            && !self.static_wildcard
            && !self.statics.contains_key(text(receiver, bytes))
            && crate::performance::java::unbound(imports, receiver, bytes)
    }

    fn qualify(&self, name: &str) -> Option<String> {
        if name.is_empty() || name.len() > 256 || self.package.len() + 1 + name.len() > 512 {
            return None;
        }
        Some(if self.package.is_empty() {
            name.to_owned()
        } else {
            format!("{}.{name}", self.package)
        })
    }

    fn collect(root: Node<'_>, bytes: &[u8]) -> Option<Self> {
        let mut file = Self {
            package: java_package(root, bytes)?,
            ..Self::default()
        };
        for (index, item) in children(root).enumerate() {
            match item.kind() {
                "package_declaration" if index == 0 => {}
                "import_declaration" if file.declared.is_empty() => file.import(item, bytes)?,
                "class_declaration"
                | "interface_declaration"
                | "enum_declaration"
                | "record_declaration"
                | "annotation_type_declaration" => {
                    let name = text(item.child_by_field_name("name")?, bytes);
                    let qualified = file.qualify(name)?;
                    if file.types.contains_key(name) || !file.declared.insert(name.into()) {
                        return None;
                    }
                    // Inherited methods, fields or nested types may change
                    // both bare calls and the meaning of a receiver.
                    if item.kind() != "class_declaration"
                        || item.child_by_field_name("superclass").is_some()
                        || item.child_by_field_name("interfaces").is_some()
                    {
                        continue;
                    }
                    let mut methods = HashMap::new();
                    for member in children(item.child_by_field_name("body")?)
                        .filter(|n| n.kind() == "method_declaration")
                    {
                        let name = text(member.child_by_field_name("name")?, bytes);
                        if name.is_empty() || name.len() > 256 {
                            return None;
                        }
                        methods
                            .entry(name.into())
                            .and_modify(|slot| *slot = None)
                            .or_insert_with(|| {
                                Some(Member {
                                    id: member.id(),
                                    is_static: Self::modifier(member, "static"),
                                })
                            });
                    }
                    file.classes.insert(item.id(), Class { qualified, methods });
                }
                _ => return None,
            }
        }
        Some(file)
    }

    fn import(&mut self, item: Node<'_>, bytes: &[u8]) -> Option<()> {
        let is_static = item
            .children(&mut item.walk())
            .any(|n| n.kind() == "static");
        let mut parts = children(item);
        let qualified = path(parts.next()?, bytes)?;
        if parts.any(|n| n.kind() == "asterisk") {
            // A static wildcard can also supply a field hiding a type.
            self.static_wildcard |= is_static;
            return Some(());
        }
        let (class, name) = qualified.rsplit_once('.')?;
        let (bindings, target) = if is_static {
            if !class.contains('.') {
                return None;
            }
            (&mut self.statics, class.to_owned())
        } else {
            (&mut self.types, qualified.clone())
        };
        bindings
            .entry(name.into())
            .and_modify(|slot| *slot = None)
            .or_insert(Some(target));
        Some(())
    }

    pub(super) fn reference(
        &self,
        call: &syntax::Call<'_, '_>,
        bytes: &[u8],
        imports: &Imports<'_>,
    ) -> Option<Reference> {
        let site = call.function.parent()?;
        let name = call.leaf;
        if site.kind() != "method_invocation"
            || name.is_empty()
            || name.len() > 256
            || children(site).any(|n| n.kind() == "super")
        {
            return None;
        }
        let caller = std::iter::successors(Some(site), Node::parent)
            .find(|n| matches!(n.kind(), "method_declaration" | "constructor_declaration"))?;
        let owner = self.classes.get(&caller.parent()?.parent()?.id())?;
        let class = if let Some(receiver) = call.receiver.filter(|n| n.kind() != "this") {
            let qualified = self.receiver_type(receiver, bytes, imports)?;
            if qualified == owner.qualified && !owner.methods.get(name)?.as_ref()?.is_static {
                return None;
            }
            qualified
        } else if let Some(member) = owner.methods.get(name) {
            // Only the current instance can be reached without a separate
            // proof of the receiver type. The target must also be nonvirtual.
            let requires_instance = !member.as_ref()?.is_static;
            if requires_instance && Self::modifier(caller, "static")
                || !requires_instance && call.receiver.is_some()
            {
                return None;
            }
            owner.qualified.clone()
        } else if call.receiver.is_none() {
            self.statics.get(name)?.clone()?
        } else {
            return None;
        };
        Some(Reference::Java {
            class,
            name: name.into(),
        })
    }

    fn receiver_type(
        &self,
        receiver: Node<'_>,
        bytes: &[u8],
        imports: &Imports<'_>,
    ) -> Option<String> {
        if receiver.end_byte() - receiver.start_byte() > 512 {
            return None;
        }
        let mut first = receiver;
        while first.kind() == "field_access" {
            first = first.child_by_field_name("object")?;
        }
        if !self.class_receiver(first, bytes, imports) {
            return None;
        }
        let head = text(first, bytes);
        if first != receiver {
            if self.types.contains_key(head) || self.declared.contains(head) {
                return None;
            }
            path(receiver, bytes)
        } else if let Some(imported) = self.types.get(head) {
            imported.clone()
        } else {
            // Without a single-type import only a definition from this
            // exact package can satisfy the reference.
            self.qualify(head)
        }
    }
}
