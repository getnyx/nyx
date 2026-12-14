//! Reuse only the Boolean intersection test for a settled return edge.
//! Resolution, summary dependencies, taint and origins belong to the current
//! scan. None of them, including names or source locations, enter this table.

use super::Selector;
use std::sync::atomic::{AtomicU64, Ordering};

/// Arity followed by up to three ordered guard positions. One-based
/// positions distinguish a guard on parameter zero from an unused slot.
#[derive(Clone, Copy)]
pub(super) struct Shape([u8; 4]);

impl Shape {
    pub(super) fn checked(selector: &Selector) -> Option<Self> {
        if !(1..=64).contains(&selector.arity) || !(1..=3).contains(&selector.guards.len()) {
            return None;
        }
        let mut bytes = [selector.arity as u8, 0, 0, 0];
        for (i, &guard) in selector.guards.iter().enumerate() {
            if guard >= selector.arity || selector.guards[..i].contains(&guard) {
                return None;
            }
            bytes[i + 1] = guard as u8 + 1;
        }
        // A negative proof requires a complete relation. Refuse a malformed
        // or incomplete snapshot even when a previous proof would match.
        let mut covered = 0;
        let mut positions = 0u64;
        for &(position, support) in &selector.returns {
            if position >= selector.arity
                || positions & (1 << position) != 0
                || support == 0
                || covered & support != 0
            {
                return None;
            }
            positions |= 1 << position;
            covered |= support;
        }
        (covered == u8::MAX).then_some(Self(bytes))
    }
}

/// A direct-mapped 8 KiB table. Each entry is one atomic word so a reader
/// can never combine a key from one worker with evidence from another.
/// Replacement can cause a miss, but cannot affect the returned positions.
const INDEX_BITS: u32 = 10;
pub(super) struct Proofs([AtomicU64; 1 << INDEX_BITS]);

impl Proofs {
    pub(super) const fn new() -> Self {
        Self([const { AtomicU64::new(0) }; 1 << INDEX_BITS])
    }

    pub(super) fn answer(
        &self,
        shape: Shape,
        position: usize,
        question: u8,
        support: u8,
        project: impl FnOnce() -> bool,
    ) -> bool {
        let Shape([arity, a, b, c]) = shape;
        // Store the full key, including which formal is being returned.
        // The mask of feasible valuations normalizes caller identities.
        let key = u64::from_le_bytes([0, question, position as u8, arity, a, b, c, 0]);
        let index = key.wrapping_mul(0x9e37_79b9_7f4a_7c15) >> (64 - INDEX_BITS);
        let slot = &self.0[index as usize];
        let previous = slot.load(Ordering::Relaxed);
        if previous & !0xff == key {
            let witnesses = previous as u8;
            if witnesses != 0 {
                if witnesses & support != 0 {
                    return true;
                }
            } else if question & support == 0 {
                // Zero witnesses certifies absence on the *entire* question.
                // An edit outside it cannot invalidate that answer.
                return false;
            }
        }

        let answer = project();
        let hits = support & question;
        debug_assert_eq!(answer, hits != 0);
        // Each unused guard duplicates every valuation. Prefer witnesses
        // from separate assignments, taking the first bit in each group.
        let distinct = hits
            & if b == 0 {
                0x11
            } else if c == 0 {
                0x55
            } else {
                0xff
            };
        let first = distinct & distinct.wrapping_neg();
        let rest = distinct ^ first;
        let witnesses = first | (rest & rest.wrapping_neg());
        if answer == (witnesses != 0) {
            slot.store(key | u64::from(witnesses), Ordering::Relaxed);
        }
        answer
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn directed_one_bit_edits_match_cold_answers_and_invalidation_bound() {
        // The 37 normalized questions in research/summary-channels.
        let questions = [
            1, 2, 3, 4, 5, 8, 9, 10, 12, 15, 16, 17, 32, 33, 34, 48, 51, 64, 65, 68, 80, 85, 128,
            129, 130, 132, 136, 144, 153, 160, 165, 170, 192, 195, 204, 240, 255,
        ];
        let shape = Shape([5, 1, 2, 3]);
        let mut invalidations = 0;
        for truth in 0..=u8::MAX {
            let cache = Proofs::new();
            for question in questions {
                let original = truth & question != 0;
                for bit in 0..8 {
                    // Restore the base answer before each independent edit.
                    assert_eq!(
                        cache.answer(shape, 3, question, truth, || original),
                        original
                    );
                    let edited = truth ^ (1 << bit);
                    let cold = edited & question != 0;
                    let warm = cache.answer(shape, 3, question, edited, || {
                        invalidations += 1;
                        cold
                    });
                    assert_eq!(warm, cold);
                }
            }
        }
        assert_eq!(invalidations, 8_080);
    }

    #[test]
    fn either_witness_suffices_but_a_third_requires_a_fresh_projection() {
        let cache = Proofs::new();
        let shape = Shape([4, 1, 2, 0]);
        // Two guards leave pairs of identical bits. Retain witnesses
        // from the first two *different* assignments.
        assert!(cache.answer(shape, 2, 0xff, 0x3f, || true));
        assert!(cache.answer(shape, 2, 0xff, 0x03, || panic!("lost first witness")));
        assert!(cache.answer(shape, 2, 0xff, 0x0c, || panic!("lost second witness")));
        let mut fresh = false;
        assert!(cache.answer(shape, 2, 0xff, 0x30, || {
            fresh = true;
            true
        }));
        assert!(fresh);
    }

    #[test]
    fn slot_collisions_cannot_certify_an_unseen_key() {
        let cache = Proofs::new();
        let shape = Shape([64, 1, 2, 3]);
        let mut misses = 0;
        // More keys than slots, all with compatible witnesses. Comparing
        // only the slot index would let a stale witness count as a hit.
        for position in 0..64 {
            for q in 1..=u8::MAX {
                assert!(cache.answer(shape, position, q, u8::MAX, || {
                    misses += 1;
                    true
                }));
            }
        }
        assert_eq!(misses, 64 * 255);
    }

    #[test]
    fn arity_guard_order_position_and_valuation_distinguish_keys() {
        let cache = Proofs::new();
        let mut projected = 0;
        for (arity, guards, position, q) in [
            (4, [0, 1], 2, 0x0c),
            (5, [0, 1], 2, 0x0c),
            (5, [1, 0], 2, 0x0c),
            (5, [1, 0], 3, 0x0c),
            (5, [1, 0], 3, 0x30),
        ] {
            let selector = Selector {
                arity,
                guards: guards.to_vec(),
                returns: vec![(position, 0xc3), (1, 0x3c)],
            };
            let shape = Shape::checked(&selector).unwrap();
            assert!(!cache.answer(shape, position, q, 0xc3, || {
                projected += 1;
                false
            }));
            assert!(!cache.answer(shape, position, q, 0x03, || panic!("outside the question")));
        }
        assert_eq!(projected, 5);
    }
}
