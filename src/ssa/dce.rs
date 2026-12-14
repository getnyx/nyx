use smallvec::SmallVec;

use super::const_prop::inst_uses_each;
use super::ir::*;
use crate::cfg::Cfg;
use crate::labels::DataLabel;

/// Remove unused definitions and return the number removed.
///
/// Count each operand occurrence once, then follow zero-use definitions back
/// to their operands. This preserves the fixed point of repeated deletion,
/// including cycles whose only remaining uses are internal to the cycle.
pub fn eliminate_dead_defs(body: &mut SsaBody, cfg: &Cfg) -> usize {
    let mut uses = vec![0usize; body.num_values()];
    let mut defs = vec![None; body.num_values()];
    let mut count_use = |v: SsaValue| {
        if let Some(count) = uses.get_mut(v.0 as usize) {
            *count += 1;
        }
    };

    for block in &body.blocks {
        for inst in block.phis.iter().chain(&block.body) {
            defs[inst.value.0 as usize] = Some(inst);
            inst_uses_each(inst, |v, _| count_use(v));
        }
        // A terminator can be the only reader of a return value or condition.
        terminator_uses_each(&block.terminator, &mut count_use);
    }

    // Value IDs stay stable across optimizations. A previous pass may have
    // removed an instruction without removing its slot in value_defs.
    let mut pending = SmallVec::<[SsaValue; 16]>::new();
    for (id, &count) in uses.iter().enumerate() {
        if count == 0 && defs[id].is_some() {
            pending.push(SsaValue(id as u32));
        }
    }

    let mut removed = 0;
    while let Some(value) = pending.pop() {
        let id = value.0 as usize;
        let Some(inst) = defs[id] else { continue };
        if must_preserve(inst, cfg) {
            // Treat protection as a permanent use. Its operands stay counted.
            uses[id] = 1;
            continue;
        }

        removed += 1;
        inst_uses_each(inst, |v, _| {
            if let Some(count) = uses.get_mut(v.0 as usize) {
                *count -= 1;
                if *count == 0 {
                    pending.push(v);
                }
            }
        });
    }

    if removed != 0 {
        let keep = |inst: &SsaInst| uses[inst.value.0 as usize] != 0;
        for block in &mut body.blocks {
            block.body.retain(keep);
            block.phis.retain(keep);
        }
    }
    removed
}

fn terminator_uses_each(term: &Terminator, mut visit: impl FnMut(SsaValue)) {
    use crate::constraint::lower::{ConditionExpr, Operand};
    match term {
        Terminator::Return(Some(rv)) => visit(*rv),
        Terminator::Branch { condition, .. } => match condition.as_deref() {
            Some(ConditionExpr::BoolTest { var, .. })
            | Some(ConditionExpr::NullCheck { var, .. })
            | Some(ConditionExpr::TypeCheck { var, .. }) => visit(*var),
            Some(ConditionExpr::Comparison { lhs, rhs, .. }) => {
                for operand in [lhs, rhs] {
                    if let Operand::Value(v) = operand {
                        visit(*v);
                    }
                }
            }
            Some(ConditionExpr::Unknown) | None => {}
        },
        Terminator::Switch { scrutinee, .. } => visit(*scrutinee),
        Terminator::Return(None) | Terminator::Goto(_) | Terminator::Unreachable => {}
    }
}

#[cfg(not(feature = "dynamic"))]
pub(crate) fn terminator_used_values(term: &Terminator) -> Vec<SsaValue> {
    let mut values = Vec::new();
    terminator_uses_each(term, |v| values.push(v));
    values
}

/// Preserve side effects, exception bindings and definitions needed by analysis.
fn must_preserve(inst: &SsaInst, cfg: &Cfg) -> bool {
    if matches!(
        inst.op,
        SsaOp::Source | SsaOp::Call { .. } | SsaOp::CatchParam
    ) {
        return true;
    }

    cfg.node_weight(inst.cfg_node).is_some_and(|info| {
        (info.cross_body_operand == crate::cfg::CrossBodyOperand::Export
            && inst.var_name == info.taint.defines)
            || info.taint.labels.iter().any(|l| {
                matches!(
                    l,
                    DataLabel::Sink(_) | DataLabel::Source(_) | DataLabel::Sanitizer(_)
                )
            })
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cfg::{NodeInfo, StmtKind};
    use petgraph::Graph;
    use smallvec::smallvec;

    fn make_cfg_node(kind: StmtKind) -> NodeInfo {
        NodeInfo {
            kind,
            ..Default::default()
        }
    }

    fn make_body(blocks: impl IntoIterator<Item = Vec<SsaOp>>) -> (Cfg, SsaBody) {
        let mut cfg = Cfg::new();
        let mut body = SsaBody {
            blocks: vec![],
            entry: BlockId(0),
            value_defs: vec![],
            cfg_node_map: Default::default(),
            exception_edges: vec![],
            field_interner: Default::default(),
            field_writes: Default::default(),
            synthetic_externals: Default::default(),
            slot_scoped_assigns: Default::default(),
            call_writebacks: Default::default(),
        };
        for ops in blocks {
            let id = BlockId(body.blocks.len() as u32);
            let mut block = SsaBlock {
                id,
                phis: vec![],
                body: vec![],
                terminator: Terminator::Return(None),
                preds: SmallVec::new(),
                succs: SmallVec::new(),
            };
            for op in ops {
                let value = SsaValue(body.num_values() as u32);
                let cfg_node = cfg.add_node(make_cfg_node(StmtKind::Seq));
                body.cfg_node_map.insert(cfg_node, value);
                body.value_defs.push(ValueDef {
                    var_name: None,
                    cfg_node,
                    block: id,
                });
                let inst = SsaInst {
                    value,
                    op,
                    cfg_node,
                    var_name: None,
                    span: (0, 0),
                };
                if matches!(inst.op, SsaOp::Phi(_)) {
                    block.phis.push(inst);
                } else {
                    block.body.push(inst);
                }
            }
            body.blocks.push(block);
        }
        (cfg, body)
    }

    fn ids(insts: &[SsaInst]) -> Vec<u32> {
        insts.iter().map(|inst| inst.value.0).collect()
    }

    #[test]
    fn repeated_reads_release_only_the_last_use() {
        let (cfg, mut body) = make_body([vec![
            SsaOp::Const(None),
            SsaOp::Const(None),
            SsaOp::Const(None),
            SsaOp::Const(None),
            SsaOp::Assign(smallvec![
                SsaValue(1),
                SsaValue(0),
                SsaValue(1),
                SsaValue(2)
            ]),
            SsaOp::Call {
                callee: "f".into(),
                callee_text: None,
                args: vec![smallvec![SsaValue(2), SsaValue(3)]],
                receiver: Some(SsaValue(0)),
            },
            SsaOp::Assign(smallvec![SsaValue(4), SsaValue(4), SsaValue(5)]),
        ]]);

        // The call loses its last reader but still needs its receiver and arguments.
        assert_eq!(eliminate_dead_defs(&mut body, &cfg), 3);
        assert_eq!(ids(&body.blocks[0].body), [0, 2, 3, 5]);
        assert_eq!(body.num_values(), 7);
        assert_eq!(eliminate_dead_defs(&mut body, &cfg), 0);
    }

    #[test]
    fn phi_cycle_survives_removal_of_its_last_external_reader() {
        let (cfg, mut body) = make_body([
            vec![SsaOp::Const(None)],
            vec![
                SsaOp::Phi(smallvec![
                    (BlockId(0), SsaValue(0)),
                    (BlockId(1), SsaValue(2))
                ]),
                SsaOp::Assign(smallvec![SsaValue(1)]),
                SsaOp::Assign(smallvec![SsaValue(1), SsaValue(2)]),
            ],
        ]);
        body.blocks[0].terminator = Terminator::Goto(BlockId(1));
        body.blocks[0].succs = smallvec![BlockId(1)];
        body.blocks[1].preds = smallvec![BlockId(0), BlockId(1)];
        body.blocks[1].terminator = Terminator::Goto(BlockId(1));
        body.blocks[1].succs = smallvec![BlockId(1)];

        assert_eq!(eliminate_dead_defs(&mut body, &cfg), 1);
        assert_eq!(ids(&body.blocks[0].body), [0]);
        assert_eq!(ids(&body.blocks[1].phis), [1]);
        assert_eq!(ids(&body.blocks[1].body), [2]);
    }

    #[test]
    fn comparison_and_switch_operands_survive_without_other_readers() {
        use crate::constraint::lower::{CompOp, ConditionExpr, Operand};
        let (cfg, mut body) = make_body([
            vec![
                SsaOp::Const(None),
                SsaOp::Const(None),
                SsaOp::Const(None),
                SsaOp::Nop,
            ],
            vec![],
            vec![],
            vec![],
        ]);
        body.blocks[0].terminator = Terminator::Branch {
            cond: body.blocks[0].body[3].cfg_node,
            true_blk: BlockId(1),
            false_blk: BlockId(2),
            condition: Some(Box::new(ConditionExpr::Comparison {
                lhs: Operand::Value(SsaValue(0)),
                op: CompOp::Eq,
                rhs: Operand::Value(SsaValue(1)),
            })),
        };
        body.blocks[0].succs = smallvec![BlockId(1), BlockId(2)];
        body.blocks[1].preds = smallvec![BlockId(0)];
        body.blocks[1].terminator = Terminator::Switch {
            scrutinee: SsaValue(2),
            targets: smallvec![BlockId(2)],
            default: BlockId(3),
            case_values: SmallVec::new(),
        };
        body.blocks[1].succs = smallvec![BlockId(2), BlockId(3)];
        body.blocks[2].preds = smallvec![BlockId(0), BlockId(1)];
        body.blocks[3].preds = smallvec![BlockId(1)];

        assert_eq!(eliminate_dead_defs(&mut body, &cfg), 1);
        assert_eq!(ids(&body.blocks[0].body), [0, 1, 2]);
    }

    #[test]
    fn catch_entry_keeps_binding_and_only_matching_cross_body_export() {
        let (mut cfg, mut body) = make_body([
            vec![],
            vec![
                SsaOp::CatchParam,
                SsaOp::Const(None),
                SsaOp::Assign(smallvec![SsaValue(1)]),
                SsaOp::Assign(smallvec![SsaValue(1)]),
            ],
        ]);
        body.exception_edges.push((BlockId(0), BlockId(1)));
        for inst in &mut body.blocks[1].body[2..] {
            cfg[inst.cfg_node].cross_body_operand = crate::cfg::CrossBodyOperand::Export;
            cfg[inst.cfg_node].taint.defines = Some("record".into());
        }
        body.blocks[1].body[2].var_name = Some("record".into());
        body.value_defs[2].var_name = Some("record".into());

        assert_eq!(eliminate_dead_defs(&mut body, &cfg), 1);
        assert_eq!(ids(&body.blocks[1].body), [0, 1, 2]);
    }

    #[test]
    fn dead_const_removed() {
        // v0 = const("42"), unused, should be removed
        // v1 = source(), must survive even if unused
        let mut cfg: Cfg = Graph::new();
        let n0 = cfg.add_node(make_cfg_node(StmtKind::Seq));
        let n1 = cfg.add_node(make_cfg_node(StmtKind::Seq));

        let mut body = SsaBody {
            blocks: vec![SsaBlock {
                id: BlockId(0),
                phis: vec![],
                body: vec![
                    SsaInst {
                        value: SsaValue(0),
                        op: SsaOp::Const(Some("42".into())),
                        cfg_node: n0,
                        var_name: Some("x".into()),
                        span: (0, 2),
                    },
                    SsaInst {
                        value: SsaValue(1),
                        op: SsaOp::Source,
                        cfg_node: n1,
                        var_name: Some("tainted".into()),
                        span: (3, 10),
                    },
                ],
                terminator: Terminator::Return(None),
                preds: SmallVec::new(),
                succs: SmallVec::new(),
            }],
            entry: BlockId(0),
            value_defs: vec![
                ValueDef {
                    var_name: Some("x".into()),
                    cfg_node: n0,
                    block: BlockId(0),
                },
                ValueDef {
                    var_name: Some("tainted".into()),
                    cfg_node: n1,
                    block: BlockId(0),
                },
            ],
            cfg_node_map: [(n0, SsaValue(0)), (n1, SsaValue(1))].into_iter().collect(),
            exception_edges: vec![],
            field_interner: crate::ssa::ir::FieldInterner::default(),
            field_writes: Default::default(),

            synthetic_externals: Default::default(),
            slot_scoped_assigns: Default::default(),
            call_writebacks: Default::default(),
        };

        let removed = eliminate_dead_defs(&mut body, &cfg);
        assert_eq!(removed, 1);
        assert_eq!(body.blocks[0].body.len(), 1);
        // Source survives
        assert!(matches!(body.blocks[0].body[0].op, SsaOp::Source));
    }

    #[test]
    fn dead_sanitizer_label_preserved() {
        // v0 has a Sanitizer label on its CFG node, must survive even if unused
        use crate::labels::{Cap, DataLabel};

        let mut cfg: Cfg = Graph::new();
        let n0 = cfg.add_node(NodeInfo {
            taint: crate::cfg::TaintMeta {
                labels: smallvec::smallvec![DataLabel::Sanitizer(Cap::HTML_ESCAPE)],
                ..Default::default()
            },
            ..make_cfg_node(StmtKind::Seq)
        });

        let mut body = SsaBody {
            blocks: vec![SsaBlock {
                id: BlockId(0),
                phis: vec![],
                body: vec![SsaInst {
                    value: SsaValue(0),
                    op: SsaOp::Assign(SmallVec::new()),
                    cfg_node: n0,
                    var_name: Some("sanitized".into()),
                    span: (0, 5),
                }],
                terminator: Terminator::Return(None),
                preds: SmallVec::new(),
                succs: SmallVec::new(),
            }],
            entry: BlockId(0),
            value_defs: vec![ValueDef {
                var_name: Some("sanitized".into()),
                cfg_node: n0,
                block: BlockId(0),
            }],
            cfg_node_map: [(n0, SsaValue(0))].into_iter().collect(),
            exception_edges: vec![],
            field_interner: crate::ssa::ir::FieldInterner::default(),
            field_writes: Default::default(),

            synthetic_externals: Default::default(),
            slot_scoped_assigns: Default::default(),
            call_writebacks: Default::default(),
        };

        let removed = eliminate_dead_defs(&mut body, &cfg);
        assert_eq!(
            removed, 0,
            "Sanitizer-labeled instruction must not be removed"
        );
        assert_eq!(body.blocks[0].body.len(), 1);
    }

    #[test]
    fn dead_source_label_preserved() {
        // v0 has a Source label on its CFG node, must survive even if unused
        use crate::labels::{Cap, DataLabel};

        let mut cfg: Cfg = Graph::new();
        let n0 = cfg.add_node(NodeInfo {
            taint: crate::cfg::TaintMeta {
                labels: smallvec::smallvec![DataLabel::Source(Cap::all())],
                ..Default::default()
            },
            ..make_cfg_node(StmtKind::Seq)
        });

        let mut body = SsaBody {
            blocks: vec![SsaBlock {
                id: BlockId(0),
                phis: vec![],
                body: vec![SsaInst {
                    value: SsaValue(0),
                    op: SsaOp::Assign(SmallVec::new()),
                    cfg_node: n0,
                    var_name: Some("src".into()),
                    span: (0, 3),
                }],
                terminator: Terminator::Return(None),
                preds: SmallVec::new(),
                succs: SmallVec::new(),
            }],
            entry: BlockId(0),
            value_defs: vec![ValueDef {
                var_name: Some("src".into()),
                cfg_node: n0,
                block: BlockId(0),
            }],
            cfg_node_map: [(n0, SsaValue(0))].into_iter().collect(),
            exception_edges: vec![],
            field_interner: crate::ssa::ir::FieldInterner::default(),
            field_writes: Default::default(),

            synthetic_externals: Default::default(),
            slot_scoped_assigns: Default::default(),
            call_writebacks: Default::default(),
        };

        let removed = eliminate_dead_defs(&mut body, &cfg);
        assert_eq!(removed, 0, "Source-labeled instruction must not be removed");
    }

    #[test]
    fn dead_sink_label_still_preserved() {
        // Regression: Sink-labeled dead instructions must still be kept
        use crate::labels::{Cap, DataLabel};

        let mut cfg: Cfg = Graph::new();
        let n0 = cfg.add_node(NodeInfo {
            taint: crate::cfg::TaintMeta {
                labels: smallvec::smallvec![DataLabel::Sink(Cap::SQL_QUERY)],
                ..Default::default()
            },
            ..make_cfg_node(StmtKind::Seq)
        });

        let mut body = SsaBody {
            blocks: vec![SsaBlock {
                id: BlockId(0),
                phis: vec![],
                body: vec![SsaInst {
                    value: SsaValue(0),
                    op: SsaOp::Assign(SmallVec::new()),
                    cfg_node: n0,
                    var_name: Some("q".into()),
                    span: (0, 2),
                }],
                terminator: Terminator::Return(None),
                preds: SmallVec::new(),
                succs: SmallVec::new(),
            }],
            entry: BlockId(0),
            value_defs: vec![ValueDef {
                var_name: Some("q".into()),
                cfg_node: n0,
                block: BlockId(0),
            }],
            cfg_node_map: [(n0, SsaValue(0))].into_iter().collect(),
            exception_edges: vec![],
            field_interner: crate::ssa::ir::FieldInterner::default(),
            field_writes: Default::default(),

            synthetic_externals: Default::default(),
            slot_scoped_assigns: Default::default(),
            call_writebacks: Default::default(),
        };

        let removed = eliminate_dead_defs(&mut body, &cfg);
        assert_eq!(removed, 0, "Sink-labeled instruction must not be removed");
    }

    #[test]
    fn dead_unlabeled_assign_still_removed() {
        // Negative test: unlabeled dead assignments must still be eliminated
        let mut cfg: Cfg = Graph::new();
        let n0 = cfg.add_node(make_cfg_node(StmtKind::Seq));

        let mut body = SsaBody {
            blocks: vec![SsaBlock {
                id: BlockId(0),
                phis: vec![],
                body: vec![SsaInst {
                    value: SsaValue(0),
                    op: SsaOp::Assign(SmallVec::new()),
                    cfg_node: n0,
                    var_name: Some("dead".into()),
                    span: (0, 4),
                }],
                terminator: Terminator::Return(None),
                preds: SmallVec::new(),
                succs: SmallVec::new(),
            }],
            entry: BlockId(0),
            value_defs: vec![ValueDef {
                var_name: Some("dead".into()),
                cfg_node: n0,
                block: BlockId(0),
            }],
            cfg_node_map: [(n0, SsaValue(0))].into_iter().collect(),
            exception_edges: vec![],
            field_interner: crate::ssa::ir::FieldInterner::default(),
            field_writes: Default::default(),

            synthetic_externals: Default::default(),
            slot_scoped_assigns: Default::default(),
            call_writebacks: Default::default(),
        };

        let removed = eliminate_dead_defs(&mut body, &cfg);
        assert_eq!(removed, 1, "unlabeled dead assignment must be removed");
        assert!(body.blocks[0].body.is_empty());
    }

    #[test]
    fn dce_keeps_field_proj_when_used() {
        // v0 = source(); v1 = field_proj(v0, "field"); ret v1
        // The terminator references v1, so the FieldProj's receiver chain
        // (v0) must stay reachable.
        let mut cfg: Cfg = Graph::new();
        let n0 = cfg.add_node(make_cfg_node(StmtKind::Seq));
        let n1 = cfg.add_node(make_cfg_node(StmtKind::Seq));

        let mut interner = crate::ssa::ir::FieldInterner::new();
        let fid = interner.intern("field");

        let mut body = SsaBody {
            blocks: vec![SsaBlock {
                id: BlockId(0),
                phis: vec![],
                body: vec![
                    SsaInst {
                        value: SsaValue(0),
                        op: SsaOp::Source,
                        cfg_node: n0,
                        var_name: Some("obj".into()),
                        span: (0, 5),
                    },
                    SsaInst {
                        value: SsaValue(1),
                        op: SsaOp::FieldProj {
                            receiver: SsaValue(0),
                            field: fid,
                            projected_type: None,
                        },
                        cfg_node: n1,
                        var_name: Some("obj.field".into()),
                        span: (10, 20),
                    },
                ],
                terminator: Terminator::Return(Some(SsaValue(1))),
                preds: SmallVec::new(),
                succs: SmallVec::new(),
            }],
            entry: BlockId(0),
            value_defs: vec![
                ValueDef {
                    var_name: Some("obj".into()),
                    cfg_node: n0,
                    block: BlockId(0),
                },
                ValueDef {
                    var_name: Some("obj.field".into()),
                    cfg_node: n1,
                    block: BlockId(0),
                },
            ],
            cfg_node_map: [(n0, SsaValue(0)), (n1, SsaValue(1))].into_iter().collect(),
            exception_edges: vec![],
            field_interner: interner,
            field_writes: Default::default(),

            synthetic_externals: Default::default(),
            slot_scoped_assigns: Default::default(),
            call_writebacks: Default::default(),
        };

        let removed = eliminate_dead_defs(&mut body, &cfg);
        assert_eq!(
            removed, 0,
            "FieldProj reachable from terminator must survive"
        );
        assert_eq!(body.blocks[0].body.len(), 2);
    }

    #[test]
    fn dce_removes_dead_field_proj() {
        // v0 = const("x"); v1 = field_proj(v0, "field"); ret (no v1 use)
        // Both should be removed since neither has a use and neither is
        // a Source/Call/labeled instruction.
        let mut cfg: Cfg = Graph::new();
        let n0 = cfg.add_node(make_cfg_node(StmtKind::Seq));
        let n1 = cfg.add_node(make_cfg_node(StmtKind::Seq));

        let mut interner = crate::ssa::ir::FieldInterner::new();
        let fid = interner.intern("field");

        let mut body = SsaBody {
            blocks: vec![SsaBlock {
                id: BlockId(0),
                phis: vec![],
                body: vec![
                    SsaInst {
                        value: SsaValue(0),
                        op: SsaOp::Const(Some("x".into())),
                        cfg_node: n0,
                        var_name: Some("obj".into()),
                        span: (0, 1),
                    },
                    SsaInst {
                        value: SsaValue(1),
                        op: SsaOp::FieldProj {
                            receiver: SsaValue(0),
                            field: fid,
                            projected_type: None,
                        },
                        cfg_node: n1,
                        var_name: Some("obj.field".into()),
                        span: (2, 12),
                    },
                ],
                terminator: Terminator::Return(None),
                preds: SmallVec::new(),
                succs: SmallVec::new(),
            }],
            entry: BlockId(0),
            value_defs: vec![
                ValueDef {
                    var_name: Some("obj".into()),
                    cfg_node: n0,
                    block: BlockId(0),
                },
                ValueDef {
                    var_name: Some("obj.field".into()),
                    cfg_node: n1,
                    block: BlockId(0),
                },
            ],
            cfg_node_map: [(n0, SsaValue(0)), (n1, SsaValue(1))].into_iter().collect(),
            exception_edges: vec![],
            field_interner: interner,
            field_writes: Default::default(),

            synthetic_externals: Default::default(),
            slot_scoped_assigns: Default::default(),
            call_writebacks: Default::default(),
        };

        let removed = eliminate_dead_defs(&mut body, &cfg);
        // Removing the FieldProj releases the only use of the Const.
        assert_eq!(
            removed, 2,
            "dead FieldProj and its dead receiver const must be removed"
        );
        assert!(body.blocks[0].body.is_empty());
    }

    #[test]
    fn used_def_preserved() {
        // v0 = const("42"), v1 = assign(v0), neither has a surviving reader.
        let mut cfg: Cfg = Graph::new();
        let n0 = cfg.add_node(make_cfg_node(StmtKind::Seq));
        let n1 = cfg.add_node(make_cfg_node(StmtKind::Seq));

        let mut body = SsaBody {
            blocks: vec![SsaBlock {
                id: BlockId(0),
                phis: vec![],
                body: vec![
                    SsaInst {
                        value: SsaValue(0),
                        op: SsaOp::Const(Some("42".into())),
                        cfg_node: n0,
                        var_name: Some("x".into()),
                        span: (0, 2),
                    },
                    SsaInst {
                        value: SsaValue(1),
                        op: SsaOp::Assign(SmallVec::from_elem(SsaValue(0), 1)),
                        cfg_node: n1,
                        var_name: Some("y".into()),
                        span: (3, 5),
                    },
                ],
                terminator: Terminator::Return(None),
                preds: SmallVec::new(),
                succs: SmallVec::new(),
            }],
            entry: BlockId(0),
            value_defs: vec![
                ValueDef {
                    var_name: Some("x".into()),
                    cfg_node: n0,
                    block: BlockId(0),
                },
                ValueDef {
                    var_name: Some("y".into()),
                    cfg_node: n1,
                    block: BlockId(0),
                },
            ],
            cfg_node_map: [(n0, SsaValue(0)), (n1, SsaValue(1))].into_iter().collect(),
            exception_edges: vec![],
            field_interner: crate::ssa::ir::FieldInterner::default(),
            field_writes: Default::default(),

            synthetic_externals: Default::default(),
            slot_scoped_assigns: Default::default(),
            call_writebacks: Default::default(),
        };

        let removed = eliminate_dead_defs(&mut body, &cfg);
        // Removing v1 makes v0 dead.
        assert_eq!(removed, 2);
        assert_eq!(body.blocks[0].body.len(), 0);
    }

    /// DCE must NEVER remove a Call instruction even when its result has
    /// zero uses, calls have side effects (I/O, throws, mutations) that
    /// cannot be modeled as SSA-value uses. This is the conservative
    /// invariant `must_preserve()` enforces; regressing it would silently drop
    /// real-world code from analysis (sinks, sanitizers expressed as
    /// expression-statements, etc.).
    #[test]
    fn dead_call_with_unused_result_preserved() {
        let mut cfg: Cfg = Graph::new();
        let n0 = cfg.add_node(make_cfg_node(StmtKind::Call));

        let mut body = SsaBody {
            blocks: vec![SsaBlock {
                id: BlockId(0),
                phis: vec![],
                body: vec![SsaInst {
                    value: SsaValue(0),
                    op: SsaOp::Call {
                        callee: "side_effect".into(),
                        callee_text: None,
                        args: Vec::new(),
                        receiver: None,
                    },
                    cfg_node: n0,
                    var_name: None,
                    span: (0, 12),
                }],
                terminator: Terminator::Return(None),
                preds: SmallVec::new(),
                succs: SmallVec::new(),
            }],
            entry: BlockId(0),
            value_defs: vec![ValueDef {
                var_name: None,
                cfg_node: n0,
                block: BlockId(0),
            }],
            cfg_node_map: [(n0, SsaValue(0))].into_iter().collect(),
            exception_edges: vec![],
            field_interner: crate::ssa::ir::FieldInterner::default(),
            field_writes: Default::default(),

            synthetic_externals: Default::default(),
            slot_scoped_assigns: Default::default(),
            call_writebacks: Default::default(),
        };

        let removed = eliminate_dead_defs(&mut body, &cfg);
        assert_eq!(
            removed, 0,
            "Call with unused result must be preserved (side effects)"
        );
        assert_eq!(body.blocks[0].body.len(), 1);
        assert!(matches!(body.blocks[0].body[0].op, SsaOp::Call { .. }));
    }

    /// A dead phi must be eliminated. We construct an entry block whose
    /// successor has a phi merging two unused constants and a Return(None).
    /// All defs are dead; DCE should strip every body and phi instruction.
    #[test]
    fn dead_phi_in_otherwise_dead_block_removed() {
        let mut cfg: Cfg = Graph::new();
        let n0 = cfg.add_node(make_cfg_node(StmtKind::Seq));
        let n1 = cfg.add_node(make_cfg_node(StmtKind::Seq));
        let n2 = cfg.add_node(make_cfg_node(StmtKind::Seq));

        let entry_block = SsaBlock {
            id: BlockId(0),
            phis: vec![],
            body: vec![
                SsaInst {
                    value: SsaValue(0),
                    op: SsaOp::Const(Some("1".into())),
                    cfg_node: n0,
                    var_name: Some("a".into()),
                    span: (0, 1),
                },
                SsaInst {
                    value: SsaValue(1),
                    op: SsaOp::Const(Some("2".into())),
                    cfg_node: n1,
                    var_name: Some("b".into()),
                    span: (1, 2),
                },
            ],
            terminator: Terminator::Goto(BlockId(1)),
            preds: SmallVec::new(),
            succs: SmallVec::from_elem(BlockId(1), 1),
        };
        let join_block = SsaBlock {
            id: BlockId(1),
            phis: vec![SsaInst {
                value: SsaValue(2),
                op: SsaOp::Phi(smallvec::smallvec![
                    (BlockId(0), SsaValue(0)),
                    (BlockId(0), SsaValue(1)),
                ]),
                cfg_node: n2,
                var_name: Some("phi".into()),
                span: (2, 3),
            }],
            body: vec![],
            terminator: Terminator::Return(None),
            preds: SmallVec::from_elem(BlockId(0), 1),
            succs: SmallVec::new(),
        };
        let mut body = SsaBody {
            blocks: vec![entry_block, join_block],
            entry: BlockId(0),
            value_defs: vec![
                ValueDef {
                    var_name: Some("a".into()),
                    cfg_node: n0,
                    block: BlockId(0),
                },
                ValueDef {
                    var_name: Some("b".into()),
                    cfg_node: n1,
                    block: BlockId(0),
                },
                ValueDef {
                    var_name: Some("phi".into()),
                    cfg_node: n2,
                    block: BlockId(1),
                },
            ],
            cfg_node_map: [(n0, SsaValue(0)), (n1, SsaValue(1)), (n2, SsaValue(2))]
                .into_iter()
                .collect(),
            exception_edges: vec![],
            field_interner: crate::ssa::ir::FieldInterner::default(),
            field_writes: Default::default(),

            synthetic_externals: Default::default(),
            slot_scoped_assigns: Default::default(),
            call_writebacks: Default::default(),
        };

        let removed = eliminate_dead_defs(&mut body, &cfg);
        // Removing the phi releases both operands.
        assert_eq!(removed, 3, "dead phi + two operands should be removed");
        assert!(
            body.blocks[1].phis.is_empty(),
            "dead phi must be eliminated"
        );
        assert!(body.blocks[0].body.is_empty());
    }

    /// Removing v2 makes v1 dead, which in turn makes v0 dead.
    /// Mirrors `used_def_preserved` but explicit about the chain.
    #[test]
    fn dce_iterates_until_fixpoint() {
        let mut cfg: Cfg = Graph::new();
        let n0 = cfg.add_node(make_cfg_node(StmtKind::Seq));
        let n1 = cfg.add_node(make_cfg_node(StmtKind::Seq));
        let n2 = cfg.add_node(make_cfg_node(StmtKind::Seq));

        let mut body = SsaBody {
            blocks: vec![SsaBlock {
                id: BlockId(0),
                phis: vec![],
                body: vec![
                    SsaInst {
                        value: SsaValue(0),
                        op: SsaOp::Const(Some("1".into())),
                        cfg_node: n0,
                        var_name: Some("a".into()),
                        span: (0, 1),
                    },
                    SsaInst {
                        value: SsaValue(1),
                        op: SsaOp::Assign(SmallVec::from_elem(SsaValue(0), 1)),
                        cfg_node: n1,
                        var_name: Some("b".into()),
                        span: (1, 2),
                    },
                    SsaInst {
                        value: SsaValue(2),
                        op: SsaOp::Assign(SmallVec::from_elem(SsaValue(1), 1)),
                        cfg_node: n2,
                        var_name: Some("c".into()),
                        span: (2, 3),
                    },
                ],
                terminator: Terminator::Return(None),
                preds: SmallVec::new(),
                succs: SmallVec::new(),
            }],
            entry: BlockId(0),
            value_defs: vec![
                ValueDef {
                    var_name: Some("a".into()),
                    cfg_node: n0,
                    block: BlockId(0),
                },
                ValueDef {
                    var_name: Some("b".into()),
                    cfg_node: n1,
                    block: BlockId(0),
                },
                ValueDef {
                    var_name: Some("c".into()),
                    cfg_node: n2,
                    block: BlockId(0),
                },
            ],
            cfg_node_map: [(n0, SsaValue(0)), (n1, SsaValue(1)), (n2, SsaValue(2))]
                .into_iter()
                .collect(),
            exception_edges: vec![],
            field_interner: crate::ssa::ir::FieldInterner::default(),
            field_writes: Default::default(),

            synthetic_externals: Default::default(),
            slot_scoped_assigns: Default::default(),
            call_writebacks: Default::default(),
        };

        let removed = eliminate_dead_defs(&mut body, &cfg);
        assert_eq!(
            removed, 3,
            "DCE must reach fixpoint and remove all 3 dead defs in the chain"
        );
        assert!(body.blocks[0].body.is_empty());
    }
}
