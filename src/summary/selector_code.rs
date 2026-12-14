//! Caller-weighted two-bit summaries for the eight valuations of three Booleans.
//! A question asks whether any of its valuations occur in a truth mask.

use std::cmp::Reverse;

/// Mixed inputs use codes 0..=3. Top is implicit at code 3, since at least
/// one of the eight masks missing a single bit must round up to top.
/// The existing constant cases have separate tags outside the two-bit budget.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Codebook {
    masks: [u8; 3],
}

const EMPTY: u8 = 4;
const FULL: u8 = 5;

fn nonempty_subsets(mask: u8) -> u64 {
    (1 << mask.count_ones()) - 1
}

impl Codebook {
    /// Minimize false positives over uniformly weighted truth masks. Each
    /// occurrence of a caller question contributes one unit of weight.
    /// Only a closed codebook can be used to join intermediate answers.
    pub(crate) fn synthesize(questions: &[u8], closed: bool) -> Self {
        let mut best = Self { masks: [1, 2, 4] };
        let mut best_gain = 0;
        let mut possible = 0;
        let mut disjoint = [0_u64; 256];
        for &q in questions {
            // Empty questions already get an exact negative from top.
            if q != 0 {
                disjoint[!q as usize] += 1;
                possible += nonempty_subsets(!q);
            }
        }
        if possible == 0 {
            return best;
        }

        // A mask is disjoint from q iff it is a subset of !q. Sum counts
        // over supersets in eight passes, independent of the caller count.
        for bit in 0..8 {
            for m in 0..256 {
                if m & (1 << bit) == 0 {
                    disjoint[m] += disjoint[m | (1 << bit)];
                }
            }
        }
        let weight = |m: u8| disjoint[m as usize];
        let priority = |m| (Reverse(weight(m)), m);
        let gain = |m| weight(m) * nonempty_subsets(m);
        let overlap = |a, b| weight(a).min(weight(b)) * nonempty_subsets(a & b);

        // Search by decreasing standalone gain. Adding a mask can never
        // save more negatives than it would alone, so these bounds prune
        // whole suffixes without dropping a better family.
        let mut order: [u8; 254] = std::array::from_fn(|i| i as u8 + 1);
        order.sort_unstable_by_key(|&m| (Reverse(gain(m)), m));
        for (i, &a) in order.iter().enumerate() {
            if 3 * gain(a) < best_gain {
                break;
            }
            for j in i + 1..order.len() {
                let b = order[j];
                if gain(a) + 2 * gain(b) < best_gain {
                    break;
                }
                let pair = gain(a) + gain(b) - overlap(a, b);
                if pair + gain(b) < best_gain {
                    continue;
                }

                // If an intersection is still missing, the last slot is forced.
                let ab = a & b;
                let remaining = if closed && ![0, a, b].contains(&ab) {
                    std::slice::from_ref(&ab)
                } else {
                    &order[j + 1..]
                };
                for &c in remaining {
                    if pair + gain(c) < best_gain {
                        break;
                    }
                    let family = [0, a, b, c];
                    if closed && (!family.contains(&(a & c)) || !family.contains(&(b & c))) {
                        continue;
                    }

                    // Every nonempty subset takes its highest-weight cover.
                    // Inclusion-exclusion with minimum weights counts that
                    // maximum exactly, including for three overlapping covers.
                    let triple = weight(a).min(weight(b)).min(weight(c)) * nonempty_subsets(ab & c);
                    let score = pair + gain(c) + triple - overlap(a, c) - overlap(b, c);
                    if score < best_gain {
                        continue;
                    }
                    let mut masks = [a, b, c];
                    masks.sort_unstable_by_key(|&m| priority(m));
                    if score > best_gain || masks.map(priority) < best.masks.map(priority) {
                        best = Self { masks };
                        best_gain = score;
                        if score == possible {
                            return best;
                        }
                    }
                }
            }
        }
        best
    }

    /// Choose only supersets, so every hit survives projection. When the
    /// family is intersection-closed, the intersection of all covers is
    /// itself a cover. It sorts first because subsets have at least as much
    /// disjoint weight and proper subsets are numerically smaller.
    pub(crate) fn encode(&self, truth: u8) -> u8 {
        match truth {
            0 => EMPTY,
            u8::MAX => FULL,
            _ => self
                .masks
                .iter()
                .position(|&m| truth & m == truth)
                .unwrap_or(3) as u8,
        }
    }

    pub(crate) fn decode(&self, code: u8) -> u8 {
        match code {
            0..=2 => self.masks[code as usize],
            EMPTY => 0,
            _ => u8::MAX,
        }
    }

    pub(crate) fn project(&self, truth: u8) -> u8 {
        self.decode(self.encode(truth))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Distinct feasible sets from the constant and repeated-variable callers
    // in research/summary-channels.
    const QUESTIONS: &[u8] = &[
        1, 2, 3, 4, 5, 8, 9, 10, 12, 15, 16, 17, 32, 33, 34, 48, 51, 64, 65, 68, 80, 85, 128, 129,
        130, 132, 136, 144, 153, 160, 165, 170, 192, 195, 204, 240, 255,
    ];

    #[test]
    fn matches_reference_optima() {
        for (closed, masks, errors) in [
            (false, [0x2f, 0xdc, 0xf3], 1847),
            (true, [0x0f, 0x3f, 0xcf], 1910),
        ] {
            let book = Codebook::synthesize(QUESTIONS, closed);
            assert_eq!(book.masks, masks);
            let mut false_positives = 0;
            for truth in 0..=u8::MAX {
                for &q in QUESTIONS {
                    if truth & q == 0 && book.project(truth) & q != 0 {
                        false_positives += 1;
                    }
                }
            }
            assert_eq!(false_positives, errors);
        }
    }

    #[test]
    fn repeated_callers_change_priority_independently_of_order() {
        for closed in [false, true] {
            let uniform = Codebook::synthesize(&[!1, !2, !4, !8], closed);
            let weighted = Codebook::synthesize(&[!1, !2, !4, !8, !8], closed);
            assert_eq!(uniform.masks, [1, 2, 4]);
            assert_eq!(weighted.masks, [8, 1, 2]);
            assert_eq!(
                weighted,
                Codebook::synthesize(&[!8, !4, !8, !1, !2], closed)
            );
        }
    }

    #[test]
    fn conservative_for_every_truth_and_joinable_when_closed() {
        for qs in [QUESTIONS, &[], &[0, 255], &[1], &[1, 2, 4, 4, 128]] {
            for closed in [false, true] {
                let book = Codebook::synthesize(qs, closed);
                assert_eq!(book.project(0), 0);
                assert_eq!(book.project(255), 255);
                assert_ne!(book.encode(0), book.encode(255));
                for t in 0..=u8::MAX {
                    let projected = book.project(t);
                    assert_eq!(book.encode(t) < 4, t != 0 && t != 255);
                    assert_eq!(t & projected, t);
                    assert_eq!(book.project(projected), projected);
                    if closed {
                        for u in 0..=u8::MAX {
                            let other = book.project(u);
                            if t & u == t {
                                assert_eq!(projected & other, projected);
                            }
                            assert_eq!(book.project(t | u), book.project(projected | other));
                        }
                    }
                }
            }
        }
    }
}
