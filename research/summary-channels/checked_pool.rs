//! Synthetic selectors over 70 red/grey inputs. No scanner or source files.
use Selector::*;

const WIDTH: usize = 70;
type Palette = u128;

enum Selector {
    Grey,
    Input(usize),
    // A fresh, independent Boolean permits either branch.
    Either(Box<Self>, Box<Self>),
    // A pure but color-dependent test, deliberately outside the pooling gate.
    IfRed(usize, Box<Self>, Box<Self>),
}

impl Selector {
    fn may_red(&self, red: Palette) -> bool {
        match self {
            Grey => false,
            Input(i) => red & (1 << i) != 0,
            Either(a, b) => a.may_red(red) || b.may_red(red),
            IfRed(i, a, b) => {
                let branch = if red & (1 << i) != 0 { a } else { b };
                branch.may_red(red)
            }
        }
    }

    // Structural proof of f(empty) = false and f(A | B) = f(A) || f(B).
    // Both hold for projections and grey. Pointwise OR preserves both laws.
    fn preserves_unions(&self) -> bool {
        match self {
            Grey | Input(_) => true,
            Either(a, b) => a.preserves_unions() && b.preserves_unions(),
            IfRed(..) => false,
        }
    }

    fn individual(&self) -> Palette {
        (0..WIDTH)
            .filter(|i| self.may_red(1 << i))
            .fold(0, |bits, i| bits | (1 << i))
    }

    // Independent baseline. Lane i evaluates the case where only i is red.
    fn bitset(&self) -> Palette {
        match self {
            Grey => 0,
            Input(i) => 1 << i,
            Either(a, b) => a.bitset() | b.bitset(),
            IfRed(i, a, b) => {
                let test = 1_u128 << i;
                (a.bitset() & test) | (b.bitset() & !test)
            }
        }
    }
}

struct Pools {
    columns: Vec<u8>,
    seeds: [Palette; 8],
}

#[derive(Debug, PartialEq, Eq)]
enum Route {
    Decoded,
    Ambiguous,
    Rejected,
}

impl Pools {
    fn new() -> Self {
        let columns: Vec<_> = (0..=u8::MAX).filter(|m| m.count_ones() == 4).collect();
        assert_eq!(columns.len(), WIDTH);
        let seeds = std::array::from_fn(|j| {
            (0..WIDTH)
                .filter(|&i| columns[i] & (1 << j) != 0)
                .fold(0, |bits, i| bits | (1 << i))
        });
        Self { columns, seeds }
    }

    fn observe(&self, selector: &Selector) -> u8 {
        self.seeds.iter().enumerate().fold(0, |bits, (j, &seed)| {
            bits | (u8::from(selector.may_red(seed)) << j)
        })
    }

    fn checked(&self, selector: &Selector) -> (Palette, Route) {
        if !selector.preserves_unions() {
            return (selector.individual(), Route::Rejected);
        }
        // The gate makes the observed bits the OR of contributing columns.
        // Two distinct four-bit columns always have a union larger than four.
        let observed = self.observe(selector);
        if observed == 0 {
            (0, Route::Decoded)
        } else if let Some(i) = self.columns.iter().position(|&m| m == observed) {
            (1 << i, Route::Decoded)
        } else {
            (selector.individual(), Route::Ambiguous)
        }
    }
}

// Every pool containing input 2 also contains input 0 or 1. Without the
// gate all eight observations are grey, even though input 2 alone returns red.
fn masking_guard() -> Selector {
    IfRed(
        0,
        Grey.into(),
        IfRed(1, Grey.into(), Input(2).into()).into(),
    )
}

fn report(pools: &Pools, name: &str, cases: impl IntoIterator<Item = Selector>) {
    let (mut decoded, mut ambiguous, mut rejected) = (0, 0, 0);
    for selector in cases {
        let (answer, route) = pools.checked(&selector);
        let reference = selector.individual();
        assert_eq!(answer, reference);
        assert_eq!(selector.bitset(), reference);
        match route {
            Route::Decoded => decoded += 1,
            Route::Ambiguous => ambiguous += 1,
            Route::Rejected => rejected += 1,
        }
    }
    let count = decoded + ambiguous + rejected;
    let ordinary = count * WIDTH;
    let checked = (decoded + ambiguous) * pools.seeds.len() + (ambiguous + rejected) * WIDTH;
    println!("{name},{count},{decoded},{ambiguous},{rejected},{checked},{ordinary},{count}");
}

fn main() {
    let pools = Pools::new();
    println!(
        "fixture,cases,decoded,ambiguous,rejected,checked_probes,individual_probes,bitset_passes"
    );
    report(&pools, "grey", [Grey]);
    report(&pools, "one", (0..WIDTH).map(Input));
    report(
        &pools,
        "two",
        (0..WIDTH).flat_map(|i| (0..i).map(move |j| Either(Input(i).into(), Input(j).into()))),
    );
    let dense = (0..WIDTH).fold(Grey, |tree, i| Either(tree.into(), Input(i).into()));
    report(&pools, "all", [dense]);
    report(&pools, "color_guard", [masking_guard()]);
}

#[cfg(test)]
mod tests {
    use super::*;
    use Route::*;

    #[test]
    fn checked_results_cover_every_singleton_and_pair() {
        let pools = Pools::new();
        assert_eq!(pools.checked(&Grey), (0, Decoded));
        for i in 0..WIDTH {
            assert_eq!(pools.checked(&Input(i)), (1 << i, Decoded));
            for j in 0..i {
                let pair = Either(Input(i).into(), Input(j).into());
                let expected = (1 << i) | (1 << j);
                assert_eq!(pools.checked(&pair), (expected, Ambiguous));
                assert_eq!(pair.bitset(), expected);
            }
        }
    }

    #[test]
    fn independent_choices_distribute_over_unions() {
        let tree = Either(Input(0).into(), Either(Input(2).into(), Grey.into()).into());
        assert!(tree.preserves_unions());
        assert!(!tree.may_red(0));
        for a in 0..8 {
            for b in 0..8 {
                assert_eq!(tree.may_red(a | b), tree.may_red(a) || tree.may_red(b));
            }
        }
    }

    #[test]
    fn nested_color_test_can_hide_a_real_singleton() {
        let pools = Pools::new();
        let tree = Either(Grey.into(), masking_guard().into());
        assert!(tree.may_red(4));
        assert!(!tree.may_red(4 | 1));
        assert_eq!(pools.observe(&tree), 0);
        assert_eq!(pools.checked(&tree), (4, Rejected));
        assert_eq!(tree.bitset(), 4);
    }
}
