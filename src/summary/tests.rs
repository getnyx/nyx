//! Summary tests and shared fixtures.

use super::ssa_summary::{SsaFuncSummary, TaintTransform};
use super::*;
use smallvec::smallvec;

mod body_resolution;
mod dispatch;
mod hierarchy_widened_tests;
mod identity;
mod imports;
mod incremental;
mod merge;
mod qualified_resolution;
mod resolve_callee_oracle_tests;
mod return_effects;
mod router_deps;
mod serialization;
mod ssa_summaries;

/// Test helper: build a [`SmallVec`] of one cap-only [`SinkSite`] for a
/// parameter, matching the pre-`SinkSite` shape `(idx, Cap)`.  Source
/// coordinates stay default (`line=0, col=0`) since tests do not
/// exercise the primary-location attribution path at this layer.
fn cap_sites(cap: Cap) -> SmallVec<[SinkSite; 1]> {
    smallvec![SinkSite::cap_only(cap)]
}

fn make(name: &str, src: u32, san: u32, sink: u32) -> FuncSummary {
    FuncSummary {
        name: name.into(),
        file_path: "test.rs".into(),
        lang: "rust".into(),
        param_count: 0,
        param_names: vec![],
        source_caps: src,
        sanitizer_caps: san,
        sink_caps: sink,
        propagating_params: vec![],
        propagates_taint: false,
        tainted_sink_params: vec![],
        callees: vec![],
        ..Default::default()
    }
}

/// Helper: build a minimal CalleeSsaBody with a given number of blocks.
#[allow(dead_code)] // used by tests below
pub(super) fn make_callee_body(
    num_blocks: usize,
    param_count: usize,
) -> crate::taint::ssa_transfer::CalleeSsaBody {
    use crate::ssa::ir::*;
    use smallvec::smallvec;

    let mut blocks = Vec::new();
    for i in 0..num_blocks {
        blocks.push(SsaBlock {
            id: BlockId(i as u32),
            phis: vec![],
            body: vec![SsaInst {
                value: SsaValue(i as u32),
                op: SsaOp::Const(Some("0".into())),
                cfg_node: petgraph::graph::NodeIndex::new(0),
                var_name: None,
                span: (0, 0),
            }],
            terminator: if i + 1 < num_blocks {
                Terminator::Goto(BlockId((i + 1) as u32))
            } else {
                Terminator::Return(Some(SsaValue(0)))
            },
            preds: smallvec![],
            succs: smallvec![],
        });
    }

    let value_defs: Vec<ValueDef> = (0..num_blocks)
        .map(|i| ValueDef {
            var_name: None,
            cfg_node: petgraph::graph::NodeIndex::new(0),
            block: BlockId(i as u32),
        })
        .collect();

    crate::taint::ssa_transfer::CalleeSsaBody {
        ssa: SsaBody {
            blocks,
            entry: BlockId(0),
            value_defs,
            cfg_node_map: Default::default(),
            exception_edges: vec![],
            field_interner: crate::ssa::ir::FieldInterner::default(),
            field_writes: Default::default(),

            synthetic_externals: Default::default(),
            slot_scoped_assigns: Default::default(),
            call_writebacks: Default::default(),
        },
        opt: crate::ssa::OptimizeResult {
            const_values: crate::ssa::const_prop::ConstValues::default(),
            type_facts: crate::ssa::type_facts::TypeFactResult {
                facts: std::collections::HashMap::new(),
            },
            xml_parser_config: crate::ssa::xml_config::XmlParserConfigResult::default(),
            xpath_config: crate::ssa::xpath_config::XPathConfigResult::default(),
            alias_result: crate::ssa::alias::BaseAliasResult::empty(),
            points_to: crate::ssa::heap::PointsToResult::empty(),
            module_aliases: std::collections::HashMap::new(),
            branches_pruned: 0,
            copies_eliminated: 0,
            dead_defs_removed: 0,
        },
        param_count,
        node_meta: std::collections::HashMap::new(),
        body_graph: None,
        cross_package_imports: std::sync::Arc::new(std::collections::HashMap::new()),
    }
}

// couldn't express.  They guard the new `(lang, namespace, container, name,
// arity, disambig, kind)` model and the container-aware resolver.

fn fs_with(
    namespace: &str,
    container: &str,
    name: &str,
    arity: usize,
    kind: FuncKind,
    disambig: Option<u32>,
    sink_bits: u32,
) -> (FuncKey, FuncSummary) {
    let key = FuncKey::from_parts(
        Lang::Java,
        namespace,
        container,
        name,
        Some(arity),
        disambig,
        kind,
    );
    let summary = FuncSummary {
        name: name.into(),
        file_path: namespace.into(),
        lang: "java".into(),
        param_count: arity,
        sink_caps: sink_bits,
        container: container.into(),
        disambig,
        kind,
        ..Default::default()
    };
    (key, summary)
}

fn method_summary(
    namespace: &str,
    container: &str,
    name: &str,
    arity: usize,
    sink_bits: u32,
) -> (FuncKey, FuncSummary) {
    fs_with(
        namespace,
        container,
        name,
        arity,
        FuncKind::Method,
        Some((namespace.len() + container.len() + name.len()) as u32),
        sink_bits,
    )
}

fn free_summary(
    namespace: &str,
    name: &str,
    arity: usize,
    sink_bits: u32,
) -> (FuncKey, FuncSummary) {
    fs_with(
        namespace,
        "",
        name,
        arity,
        FuncKind::Function,
        Some((namespace.len() + name.len()) as u32),
        sink_bits,
    )
}

#[test]
fn performance_facts_survive_refinements_only_on_the_matching_key() {
    let plain = make("work", 1, 0, 0);
    let key = plain.func_key(None);
    let extracted = FuncSummary {
        performance: Some(std::sync::Arc::new(crate::performance::FunctionFacts {
            incomplete: true,
            ..Default::default()
        })),
        ..make("work", 0, 0, 2)
    };
    let sibling = FuncSummary {
        disambig: Some(1),
        ..plain.clone()
    };
    let sibling_key = sibling.func_key(None);
    let mut global = merge_summaries([plain.clone(), sibling], None);
    global.merge(merge_summaries([extracted.clone()], None));
    global.insert(key.clone(), plain);

    let merged = global.get(&key).unwrap();
    assert_eq!(merged.performance, extracted.performance);
    assert_eq!((merged.source_caps, merged.sink_caps), (1, 2));
    assert!(global.get(&sibling_key).unwrap().performance.is_none());

    let updated = FuncSummary {
        performance: Some(std::sync::Arc::default()),
        ..extracted
    };
    global.insert(key.clone(), updated);
    assert_eq!(
        global.get(&key).unwrap().performance,
        Some(std::sync::Arc::default())
    );
}

#[test]
fn performance_facts_are_optional_and_versioned_in_both_cache_formats() {
    let mut summary = make("work", 1, 0, 0);
    let legacy = serde_json::to_value(&summary).unwrap();
    assert!(legacy.get("performance").is_none());
    let loaded: FuncSummary = serde_json::from_value(legacy).unwrap();
    assert!(loaded.performance.is_none());

    summary.performance = Some(std::sync::Arc::default());
    let bytes = rmp_serde::to_vec_named(&summary).unwrap();
    let replayed: FuncSummary = rmp_serde::from_slice(&bytes).unwrap();
    assert_eq!(replayed.performance, summary.performance);

    std::sync::Arc::make_mut(summary.performance.as_mut().unwrap()).version = 0;
    let stale = serde_json::to_string(&summary).unwrap();
    let loaded: FuncSummary = serde_json::from_str(&stale).unwrap();
    assert!(loaded.performance.is_none());
    assert_eq!(loaded.source_caps, 1);
    let mut future = serde_json::to_value(&summary).unwrap();
    future["performance"][6] = serde_json::json!({"future_variant": 17});
    let bytes = rmp_serde::to_vec_named(&future).unwrap();
    for loaded in [
        serde_json::from_value::<FuncSummary>(future).unwrap(),
        rmp_serde::from_slice::<FuncSummary>(&bytes).unwrap(),
    ] {
        assert!(loaded.performance.is_none());
        assert_eq!(loaded.source_caps, 1);
    }
}

#[test]
fn performance_facts_do_not_turn_an_identical_refinement_into_a_cached_write() {
    use crate::commands::incremental::GsOp;
    let plain = make("work", 1, 0, 0);
    let key = plain.func_key(None);
    let mut first = plain.clone();
    first.performance = Some(std::sync::Arc::default());
    let global = merge_summaries([first.clone()], None);
    assert!(GsOp::Func(key.clone(), plain).is_noop(&global));
    assert!(!GsOp::Func(key.clone(), make("work", 3, 0, 0)).is_noop(&global));
    std::sync::Arc::make_mut(first.performance.as_mut().unwrap()).incomplete = true;
    assert!(!GsOp::Func(key, first).is_noop(&global));
}
