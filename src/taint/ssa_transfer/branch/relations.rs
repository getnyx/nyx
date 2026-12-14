//! A flag and a value merged at the same join share a predecessor.
//! Testing the flag immediately after the join selects the corresponding
//! input of each sibling phi without splitting the worklist state.

use crate::taint::ssa_transfer::*;

pub(super) fn narrow_siblings(
    block: &SsaBlock,
    guard: SsaValue,
    condition: &NodeInfo,
    cfg: &Cfg,
    ssa: &SsaBody,
    on_true: &mut SsaTaintState,
    on_false: &mut SsaTaintState,
) {
    let [a, b] = block.preds.as_slice() else {
        return;
    };
    let Some(flag) = block.phis.iter().find(|i| i.value == guard) else {
        return;
    };
    let Some(name) = flag.var_name.as_deref() else {
        return;
    };
    // A single SSA use can also stand for a comparison, a call or a
    // computation. Require the original condition to test this name.
    let (Some(test), Some(stores)) = (&condition.null_check, &condition.flag_assignments) else {
        return;
    };
    if !test.direct || test.var != name || block.body.iter().any(|i| !matches!(i.op, SsaOp::Nop)) {
        return;
    }
    let literal = |pred: BlockId| {
        let value = input(flag, pred)?;
        // Later calls or writes could change the flag before the join.
        let def = ssa
            .block(pred)
            .body
            .iter()
            .rev()
            .find(|i| !matches!(i.op, SsaOp::Nop))?;
        let node = cfg.node_weight(def.cfg_node)?;
        if def.value != value
            || def.var_name.as_deref() != Some(name)
            || !matches!(def.op, SsaOp::Const(_))
            || node.aliased_def
            || node.escaping_store
        {
            return None;
        }
        // An SSA constant by itself need not be the source-level store.
        let offset = node.ast.span.0;
        if offset == stores.true_at {
            Some((value, true))
        } else if offset == stores.false_at {
            Some((value, false))
        } else {
            None
        }
    };
    let (Some((va, x)), Some((vb, y))) = (literal(*a), literal(*b)) else {
        return;
    };
    // A discarded assignment such as flag = !flag can leave a use of the
    // earlier SSA value. Original definitions survive copy propagation.
    if x == y
        || ssa.value_defs.iter().enumerate().any(|(i, d)| {
            [*a, *b, block.id].contains(&d.block)
                && d.var_name.as_deref() == Some(name)
                && ![va, vb, guard].contains(&SsaValue(i as u32))
        })
    {
        return;
    }
    let (yes, no) = if x != test.null_on_true {
        (*a, *b)
    } else {
        (*b, *a)
    };
    for phi in &block.phis {
        if phi.value == guard {
            continue;
        }
        let (Some(left), Some(right)) = (input(phi, yes), input(phi, no)) else {
            continue;
        };
        // A loop back-edge can refer to a previous iteration of this join.
        if [left, right]
            .iter()
            .any(|&v| ssa.def_of(v).block == block.id)
        {
            continue;
        }
        for (state, value) in [(&mut *on_true, left), (&mut *on_false, right)] {
            let Some(joined) = state.get(phi.value) else {
                continue;
            };
            let Some(mut selected) = state.get(value).cloned() else {
                state.remove(phi.value);
                continue;
            };
            selected.caps &= joined.caps;
            if selected.caps.is_empty() {
                state.remove(phi.value);
            } else {
                state.set(phi.value, selected);
            }
        }
    }
}

// Operand order can differ between phis. Match by incoming block.
fn input(phi: &SsaInst, pred: BlockId) -> Option<SsaValue> {
    let SsaOp::Phi(inputs) = &phi.op else {
        return None;
    };
    if inputs.len() != 2 {
        return None;
    }
    inputs
        .iter()
        .find_map(|&(block, value)| (block == pred).then_some(value))
}
