//! Narrow the ordinary return edges at a direct call to a pure selector.
use super::*;
use crate::summary::selector::Selector;

// A bare identifier can be shadowed by a parameter, local definition,
// callback or another function with the same name. Decline these cases.
fn unique_target(
    transfer: &SsaTaintTransfer,
    caller: &SsaBody,
    cfg: &Cfg,
    name: &str,
    info: &NodeInfo,
    selector: &Selector,
) -> bool {
    use crate::symbol::FuncKind;

    if callee_leaf_name(name) != name
        || (transfer.lang == Lang::Php && name.starts_with('$'))
        || transfer
            .callback_bindings
            .is_some_and(|m| m.contains_key(name))
        || caller.value_defs.iter().enumerate().any(|(i, def)| {
            def.var_name.as_deref() == Some(name)
                && !caller.synthetic_externals.contains(&SsaValue(i as u32))
        })
    {
        return false;
    }
    // Unscoped lowering can omit parameter instructions.
    if let Some(owner) = cfg
        .node_weights()
        .find_map(|n| n.ast.enclosing_func.as_deref())
        && transfer
            .local_summaries
            .iter()
            .any(|(k, s)| k.name == owner && s.param_names.iter().any(|p| p == name))
    {
        return false;
    }
    let mut local = transfer.local_summaries.keys().filter(|k| k.name == name);
    if let Some(key) = local.next() {
        if local.next().is_some()
            || key.lang != transfer.lang
            || key.arity != Some(selector.arity)
            || key.variadic_min_arity.is_some()
        {
            return false;
        }
        if transfer.lang == Lang::Java {
            // Extraction accepts only static Java methods. Restrict bare
            // calls to the declaring class, without inherited dispatch.
            return key.kind == FuncKind::Method
                && !key.container.is_empty()
                && cfg
                    .node_weights()
                    .find_map(|node| node.ast.enclosing_func.as_deref())
                    .and_then(|owner| calls::local_names::caller_container_for(transfer, owner))
                    .as_deref()
                    == Some(key.container.as_str());
        }
        return key.kind == FuncKind::Function && key.container.is_empty();
    }
    if transfer.recording_summary
        || transfer.context_depth != 0
        || !info.selector_direct_import
        || info.call.callee.as_deref() != Some(name)
    {
        return false;
    }
    let Some(gs) = transfer.global_summaries else {
        return false;
    };
    // A unique bare name may be unrelated to a re-export or alias.
    // Match the resolved definition to a direct import from this file.
    let key = gs.resolve_callee_key_unique(
        name,
        transfer.lang,
        transfer.namespace,
        Some(selector.arity),
    );
    key.is_some_and(|key| {
        let imported = if transfer.lang == Lang::Python {
            crate::ssa::type_facts::file_import_path(name).is_some_and(|path| {
                let Some((module, symbol)) = path.rsplit_once('.') else {
                    return false;
                };
                !module.starts_with('.')
                    && symbol == name
                    && key
                        .namespace
                        .strip_suffix(".py")
                        .is_some_and(|source| source.split('/').eq(module.split('.')))
            })
        } else {
            transfer
                .cross_package_imports
                .and_then(|m| m.get(name))
                .is_some_and(|target| {
                    target.lang == key.lang
                        && target.namespace == key.namespace
                        && target.name == key.name
                })
        };
        imported
            && key.lang == transfer.lang
            && key.kind == FuncKind::Function
            && key.container.is_empty()
            && key.variadic_min_arity.is_none()
            && key.arity == Some(selector.arity)
            && gs.get_ssa(&key).and_then(|s| s.selector.as_deref()) == Some(selector)
    })
}

pub(super) fn positions(
    transfer: &SsaTaintTransfer,
    caller: &SsaBody,
    cfg: &Cfg,
    inst: &SsaInst,
    summary: &ResolvedSummary,
) -> Option<SmallVec<[usize; 2]>> {
    let selector = summary.selector.as_deref()?;
    // An incomplete first pass could read a stale selector from the previous round.
    if transfer.recording_summary && transfer.ssa_summaries.is_none() {
        return None;
    }
    if !crate::utils::analysis_options::adaptive_summaries()
        || !summary.source_caps.is_empty()
        || !summary.sanitizer_caps.is_empty()
        || !summary.sink_caps.is_empty()
        || !summary.param_to_return_strip.is_empty()
        || !summary.propagates_taint
        || selector.returns.len() < 2
        || selector.returns.len() != summary.propagating_params.len()
        || !selector
            .returns
            .iter()
            .all(|(p, _)| summary.propagating_params.contains(p))
    {
        return None;
    }
    let SsaOp::Call {
        callee,
        args,
        receiver: None,
        callee_text: None,
    } = &inst.op
    else {
        return None;
    };
    let info = cfg.node_weight(inst.cfg_node)?;
    if info.call.callee_nesting != CalleeNesting::Own
        || info.call.outer_callee.is_some()
        || !info.taint.labels.is_empty()
    {
        return None;
    }
    let feasible = selector.feasible(caller, args, info, transfer.lang)?;
    let mut selected = SmallVec::new();
    let mut covered = 0u8;
    for &(param, support) in &selector.returns {
        if param >= selector.arity || support == 0 || covered & support != 0 {
            return None;
        }
        covered |= support;
        if support & feasible != 0 {
            selected.push(param);
        }
    }
    // Require a complete partition and an actual improvement. An empty
    // position list in ordinary transfer means "use every argument".
    if covered != u8::MAX
        || selected.is_empty()
        || selected.len() == selector.returns.len()
        || !unique_target(transfer, caller, cfg, callee, info, selector)
    {
        return None;
    }
    Some(selected)
}
