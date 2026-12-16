//! PHP resolves function imports separately from classes and namespaces.
//! Keep qualified, case-folded names through replay. Never fall through
//! from an unknown namespaced call to a same-spelled global function.
mod classes;
mod names;
mod symbols;
pub(in crate::performance::project) use classes::PhpClasses;
pub(in crate::performance) use names::{PhpNames, php_namespace};
pub(super) use symbols::Symbols;

use super::*;
use syntax::{children, text};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(in crate::performance::project) enum PhpTarget {
    Function,
    PublicStatic,
    ClassStatic,
}

pub(in crate::performance::project) fn php_target(
    function: Node<'_>,
    bytes: &[u8],
    imports: &Imports<'_>,
) -> Option<PhpTarget> {
    if !PhpNames::get(imports, function, bytes).unique(function, bytes)
        || children(function).any(|n| n.kind() == "reference_modifier")
        || children(function.child_by_field_name("parameters")?).any(|p| {
            p.kind() != "simple_parameter" || p.child_by_field_name("reference_modifier").is_some()
        })
    {
        return None;
    }
    if function.kind() == "function_definition" {
        return Some(PhpTarget::Function);
    }
    if !children(function).any(|n| n.kind() == "static_modifier") {
        return None;
    }
    // A protected method may be visible in related classes, but we
    // have no proof of that relationship at the call site.
    if children(function).any(|n| {
        n.kind() == "visibility_modifier" && !text(n, bytes).eq_ignore_ascii_case("public")
    }) {
        Some(PhpTarget::ClassStatic)
    } else {
        Some(PhpTarget::PublicStatic)
    }
}

impl PhpNames {
    pub(super) fn reference(&self, call: &syntax::Call<'_, '_>, bytes: &[u8]) -> Option<Reference> {
        crate::performance::php::args(call.args)?;
        let site = call.function.parent()?;
        let (class, name) = match site.kind() {
            "function_call_expression" => (None, self.function_name(call.function, bytes)?),
            "scoped_call_expression" => {
                // Even Class::{NAME}() evaluates an expression at runtime.
                if call.function.kind() != "name"
                    || site.children(&mut site.walk()).any(|n| n.kind() == "{")
                    || call.leaf.is_empty()
                    || call.leaf.len() > 256
                {
                    return None;
                }
                (
                    Some(self.class_name(call.receiver?, bytes)?),
                    call.leaf.to_ascii_lowercase(),
                )
            }
            _ => return None,
        };
        Some(Reference::Php { class, name })
    }
}

fn qualify(namespace: &str, name: &str) -> Option<String> {
    let path = if namespace.is_empty() {
        name.to_owned()
    } else {
        format!("{namespace}\\{name}")
    };
    (path.len() <= 512).then_some(path)
}
