//! Full-review results share the ordinary LOW budgets. Reorder only slots
//! already occupied by structural work, leaving every other finding in place.
use crate::commands::scan::Diag;
use std::{cmp::Reverse, collections::HashMap};

pub(crate) fn group_by_driver(diags: &mut [Diag]) {
    let mut drivers = HashMap::new();
    let mut items = Vec::new();
    let mut slots = Vec::new();
    for (position, d) in diags.iter().enumerate() {
        let Some(work) = d.evidence.as_ref().and_then(|ev| ev.performance.as_deref()) else {
            continue;
        };
        let driver = (&d.path, &work.function);
        let order = drivers.len();
        let (strongest, _) = drivers.entry(driver).or_insert((work.bound_kind, order));
        *strongest = (*strongest).max(work.bound_kind);
        items.push((driver, work.bound_kind, items.len()));
        slots.push(position);
    }
    if items.len() < 2 {
        return;
    }
    // Retain previous rank as the tie-breaker between equally strong drivers.
    items.sort_by_key(|(driver, kind, _)| {
        let (strongest, order) = drivers[driver];
        (Reverse(strongest), order, Reverse(*kind))
    });
    // Apply the permutation in place without cloning potentially long traces.
    let mut destinations = vec![0; slots.len()];
    for (dest, (_, _, source)) in items.into_iter().enumerate() {
        destinations[source] = dest;
    }
    for source in 0..slots.len() {
        while destinations[source] != source {
            let dest = destinations[source];
            diags.swap(slots[source], slots[dest]);
            destinations.swap(source, dest);
        }
    }
}
