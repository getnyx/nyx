//! Controlled hide/reveal experiment. Helpers map one synthetic color to another.
use std::cmp::Reverse;

const NAMES: [&str; 5] = ["A", "B", "C", "D", "E"];
const N: usize = NAMES.len();
const A: usize = 0;
const B: usize = 1;
const C: usize = 2;
const D: usize = 3;
const E: usize = 4;

type Graph = [&'static [usize]; 10];
// Each path is a distinct caller. Apply helpers left to right. Repeated
// calls share one contract. The second graph gives all helpers equal degree.
const UNEVEN: Graph = [
    &[A, A, A, A, A, A],
    &[A, B],
    &[B, C],
    &[D, B],
    &[B, E],
    &[D, B, E],
    &[E, B, A],
    &[C],
    &[C, E],
    &[C, D],
];
const RING: Graph = [
    &[A],
    &[B],
    &[C],
    &[D],
    &[E],
    &[A, B],
    &[B, C],
    &[C, D],
    &[D, E],
    &[E, A],
];

#[derive(Clone, Copy, PartialEq, Eq)]
enum Contract {
    Keep,
    Grey,
    Swap,
}

const OPTIONS: [Contract; 3] = [Contract::Keep, Contract::Grey, Contract::Swap];

#[derive(Clone, Copy)]
struct World {
    contracts: [Contract; N],
    red: u32,
}

fn enumerate(graph: &Graph) -> Vec<World> {
    (0..OPTIONS.len().pow(N as u32))
        .map(|mut index| {
            let contracts = std::array::from_fn(|_| {
                let contract = OPTIONS[index % OPTIONS.len()];
                index /= OPTIONS.len();
                contract
            });
            let mut red = 0;
            for (i, path) in graph.iter().enumerate() {
                for input in [false, true] {
                    let output = path.iter().fold(input, |color, &h| match contracts[h] {
                        Contract::Keep => color,
                        Contract::Grey => false,
                        Contract::Swap => !color,
                    });
                    if output {
                        red |= 1 << (2 * i + usize::from(input));
                    }
                }
            }
            World { contracts, red }
        })
        .collect()
}

// A question remains open exactly when two compatible worlds disagree.
fn open(worlds: &[World]) -> u32 {
    worlds
        .iter()
        .fold(0, |mask, w| mask | (worlds[0].red ^ w.red))
}

#[derive(Clone, Copy, Debug)]
enum Policy {
    Value,
    Frequency,
    Degree,
}

const POLICIES: [Policy; 3] = [Policy::Value, Policy::Frequency, Policy::Degree];

// Uniform prior on surviving worlds. The expected gain denominator is the
// same for every helper. This function never receives the hidden assignment.
fn choose(graph: &Graph, possible: &[World], policy: Policy) -> usize {
    let before = open(possible).count_ones() as usize;
    (0..N)
        .filter(|&h| {
            possible
                .iter()
                .any(|w| w.contracts[h] != possible[0].contracts[h])
        })
        .max_by_key(|&h| {
            let score = match policy {
                Policy::Frequency => graph
                    .iter()
                    .flat_map(|path| path.iter())
                    .filter(|&&i| h == i)
                    .count(),
                Policy::Degree => graph.iter().filter(|path| path.contains(&h)).count(),
                Policy::Value => OPTIONS
                    .iter()
                    .map(|&option| {
                        let kept: Vec<_> = possible
                            .iter()
                            .copied()
                            .filter(|w| w.contracts[h] == option)
                            .collect();
                        kept.len() * (before - open(&kept).count_ones() as usize)
                    })
                    .sum(),
            };
            (score, Reverse(h))
        })
        .unwrap()
}

// Hide each complete assignment in turn. Reveal one real contract per step
// and check every settled answer against that held-out assignment.
fn replay(graph: &Graph, all: &[World], policy: Policy) -> [u32; N] {
    let initial = open(all);
    let mut settled = [0; N];
    for actual in all {
        let mut possible = all.to_vec();
        let mut previous = initial;
        for total in &mut settled {
            let helper = choose(graph, &possible, policy);
            let revealed = actual.contracts[helper];
            possible.retain(|w| w.contracts[helper] == revealed);
            let remaining = open(&possible);
            assert_eq!(remaining & !previous, 0);
            assert_eq!((possible[0].red ^ actual.red) & !remaining, 0);
            *total += (initial & !remaining).count_ones();
            previous = remaining;
        }
        assert_eq!(possible.len(), 1);
        assert_eq!(previous, 0);
    }
    settled
}

fn main() {
    println!(
        "fixture,policy,first,initially_open,settled_1,settled_2,settled_3,settled_4,settled_5"
    );
    for (name, graph) in [("uneven", UNEVEN), ("ring", RING)] {
        let all = enumerate(&graph);
        let count = open(&all).count_ones() as usize * all.len();
        for policy in POLICIES {
            let first = NAMES[choose(&graph, &all, policy)];
            let [a, b, c, d, e] = replay(&graph, &all, policy);
            println!("{name},{policy:?},{first},{count},{a},{b},{c},{d},{e}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    #[test]
    fn questions_are_distinct_and_repeated_calls_share_one_contract() {
        for graph in [UNEVEN, RING] {
            let worlds = enumerate(&graph);
            assert_eq!(worlds.len(), 243);
            let columns: BTreeSet<_> = (0..20)
                .map(|q| {
                    worlds
                        .iter()
                        .map(|w| w.red & (1 << q) != 0)
                        .collect::<Vec<_>>()
                })
                .collect();
            assert_eq!(columns.len(), 20);
        }
        // Six copies of A cannot turn grey red, even when A swaps colors.
        assert_eq!(open(&enumerate(&UNEVEN)), (1 << 20) - 2);
        assert_eq!(open(&enumerate(&RING)), (1 << 20) - 1);
    }

    #[test]
    fn policies_distinguish_value_from_calls_and_callers() {
        let mut all = enumerate(&UNEVEN);
        for _ in 0..2 {
            assert_eq!(POLICIES.map(|p| choose(&UNEVEN, &all, p)), [C, A, B]);
            all.reverse();
        }
        assert_eq!(
            POLICIES.map(|p| replay(&UNEVEN, &all, p)[0]),
            [648, 405, 324]
        );
    }

    #[test]
    fn value_reacts_to_the_first_reveal() {
        let worlds = enumerate(&UNEVEN);
        let second = OPTIONS.map(|c| {
            let mut compatible = worlds.clone();
            compatible.retain(|w| w.contracts[C] == c);
            choose(&UNEVEN, &compatible, Policy::Value)
        });
        // When C always returns grey, learning B cannot help on path BC.
        assert_eq!(second, [B, E, B]);
    }

    #[test]
    fn full_reveal_agrees_with_every_hidden_assignment() {
        for graph in [UNEVEN, RING] {
            let worlds = enumerate(&graph);
            for policy in POLICIES {
                let counts = replay(&graph, &worlds, policy);
                assert!(counts.windows(2).all(|p| p[0] <= p[1]));
                assert_eq!(
                    counts[N - 1],
                    open(&worlds).count_ones() * worlds.len() as u32
                );
            }
        }
    }
}
