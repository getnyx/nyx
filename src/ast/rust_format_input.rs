//! Confirm the getter and the module that supplies the format macro before
//! attaching a source label to the formatted binding.
use super::parsed_file::ParsedFile;
use crate::cfg::{BodyCfg, BodyId};
use crate::labels::{DataLabel, classify};
use crate::summary::GlobalSummaries;
use crate::utils::Config;
use std::collections::HashMap;
use std::path::Path;

pub(super) fn refined_bodies(
    parsed: &ParsedFile<'_>,
    cfg: &Config,
    globals: Option<&GlobalSummaries>,
    namespace: &str,
    root: Option<&Path>,
) -> HashMap<BodyId, BodyCfg> {
    let mut result = HashMap::new();
    let file = parsed.source.path;
    if parsed.source.lang_slug != "rust" {
        return result;
    }
    let (Some(globals), Some(root), Some(scopes), Some(includes)) = (
        globals,
        root,
        cfg.rust_crate_scopes.as_ref(),
        cfg.rust_include_paths.as_ref(),
    ) else {
        return result;
    };
    let complete = std::cell::LazyCell::new(|| {
        !includes.contains(file)
            && scopes.standard_map_scope(file)
            && !super::rust_format_scope::inherits_format_in(file, Some(root), scopes)
    });
    let mut confirmed_modules = std::collections::HashMap::new();
    for body in &parsed.file_cfg.bodies {
        let Some(input) = body.meta.format_input.as_deref() else {
            continue;
        };
        let Some((module, owner)) = input
            .accessor
            .receiver_type
            .strip_prefix("super::")
            .and_then(|path| path.split_once("::"))
            .filter(|(_, owner)| !owner.contains("::"))
        else {
            continue;
        };
        if !*complete {
            continue;
        }
        let expected = Path::new(namespace)
            .with_file_name(module)
            .with_extension("rs");
        let qualified = format!("{owner}::{}", input.accessor.method);
        let mut methods = globals
            .keys_qualified(crate::symbol::Lang::Rust, &qualified)
            .iter()
            .filter(|key| Path::new(&key.namespace) == expected);
        let Some(method) = methods.next() else {
            continue;
        };
        if methods.next().is_some()
            || !crate::cfg::rust_format_dirs::forwards_string(globals, method)
        {
            continue;
        }
        let Some(dir) = file.parent() else { continue };
        if !*confirmed_modules.entry(module).or_insert_with(|| {
            let sibling = dir.join(module).with_extension("rs");
            !includes.contains(&sibling)
                && super::rust_format_scope::direct_library_siblings(file, &sibling, root, scopes)
        }) {
            continue;
        }
        let Some(source @ DataLabel::Source(_)) =
            classify("rust", &format!("Request.{}", input.accessor.method), None)
        else {
            continue;
        };
        let mut refined = body.clone();
        let node = &mut refined.graph[input.node];
        node.taint.labels.push(source);
        node.call.outer_callee = node.call.callee.replace(input.callee.clone());
        node.call.callee_span = Some(input.span);
        result.insert(body.meta.id, refined);
    }
    result
}
