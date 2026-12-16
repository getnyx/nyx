//! Establish an input-dependent recursive region. A lower stopping
//! boundary can make both paths feasible for larger inputs. An upper cap,
//! an arbitrary predicate or an exact exit with gaps cannot prove this.
use super::*;

#[derive(Default)]
struct Limit {
    // Small integral base cases, e.g. n == 0 or n == 1.
    points: u64,
    // A threshold like n <= 1 also covers negative values on signed types.
    signed_floor: bool,
    signed: bool,
    maximum: u32,
}

pub(super) struct Bounds {
    limits: Vec<Limit>,
    // On the Pascal domain 0 <= k <= n, the boundaries k == 0 and
    // k == n are lower stops for the independent coordinates k and n-k.
    diagonal: Option<(usize, usize)>,
}

impl Bounds {
    // Java int and long and JavaScript numbers all cover the small values
    // in our proofs, including negatives below a stopping threshold.
    pub(super) fn numeric(count: usize) -> Self {
        Self::integers(std::iter::repeat_n((true, u32::MAX), count))
    }

    pub(super) fn integers(domains: impl IntoIterator<Item = (bool, u32)>) -> Self {
        Self {
            limits: domains
                .into_iter()
                .map(|(signed, maximum)| Limit {
                    signed,
                    maximum,
                    ..Default::default()
                })
                .collect(),
            diagonal: None,
        }
    }

    pub(super) fn new<'tree>(
        function: Node<'tree>,
        params: &[String],
        bytes: &[u8],
        python: bool,
        unshadowed: &dyn Fn(Node<'tree>, &str) -> bool,
    ) -> Option<Self> {
        let mut limits = Vec::new();
        for (i, param) in children(function.child_by_field_name("parameters")?).enumerate() {
            let name = match param.kind() {
                "parameter" => param.child_by_field_name("pattern")?,
                "typed_parameter" => param.named_child(0)?,
                "identifier" => param,
                _ => return None,
            };
            if name.kind() != "identifier"
                || text(name, bytes) != params.get(i)?
                || params[..i].contains(&params[i])
            {
                return None;
            }
            let ty = param.child_by_field_name("type").map(|n| text(n, bytes));
            let mut limit = Limit::default();
            if python {
                if !matches!(ty, None | Some("int" | "builtins.int")) {
                    return None;
                }
                limit.signed = true;
                limit.maximum = u32::MAX;
            } else {
                let ty = ty?;
                if !matches!(
                    ty,
                    "u8" | "u16"
                        | "u32"
                        | "u64"
                        | "u128"
                        | "usize"
                        | "i8"
                        | "i16"
                        | "i32"
                        | "i64"
                        | "i128"
                        | "isize"
                ) || !unshadowed(param, ty)
                {
                    return None;
                }
                limit.signed = ty.starts_with('i');
                limit.maximum = match ty {
                    "u8" => 255,
                    "i8" => 127,
                    _ => u32::MAX,
                };
            }
            limits.push(limit);
        }
        (limits.len() == params.len()).then_some(Self {
            limits,
            diagonal: None,
        })
    }

    pub(super) fn point(&mut self, index: usize, value: u32) -> Option<()> {
        self.limits.get_mut(index)?.points |= 1u64.checked_shl(value)?;
        Some(())
    }

    pub(super) fn supports(&self, branches: &[RecursionBranch]) -> bool {
        let triangle = if let Some((a, b)) = self.diagonal {
            let fits = |k: usize, n: usize| {
                self.limits[k].points == 1
                    && self.limits[n].points == 0
                    && branches
                        .iter()
                        .all(|s| s.decrements[n] == 1 && s.decrements[k] <= 1)
            };
            if fits(a, b) {
                Some(b)
            } else if fits(b, a) {
                Some(a)
            } else {
                return false;
            }
        } else {
            None
        };
        self.limits.iter().enumerate().all(|(i, limit)| {
            let step = branches.iter().map(|s| s.decrements[i]).max().unwrap_or(0);
            if step == 0 || triangle == Some(i) {
                return true;
            }
            let width = u64::BITS - limit.points.leading_zeros();
            if limit.maximum.saturating_sub(width) / step <= SMALL as u32 {
                return false;
            }
            // Every path must meet the boundary, even when decrementing by
            // more than one. A run of consecutive exact base cases suffices.
            (limit.signed_floor && limit.signed)
                || (width >= step && (limit.points >> (width - step)).trailing_ones() >= step)
        })
    }
}

impl Recurrence<'_> {
    /// Normalize a test to the condition under which the function stops.
    pub(super) fn boundary(
        &mut self,
        test: Node<'_>,
        stop_when_true: bool,
        depth: usize,
    ) -> Option<()> {
        if depth >= MAX_DEPTH {
            return None;
        }
        let test = peel(self.condition(test)?);
        if test.kind() == "not_operator"
            || (test.kind() == "unary_expression" && self.text(test).starts_with('!'))
        {
            return self.boundary(test.named_child(0)?, !stop_when_true, depth + 1);
        }
        if test.kind() == "identifier"
            && matches!(self.lang, "c" | "cpp" | "python")
            && !stop_when_true
        {
            return self.bounds.point(self.parameter(test)?, 0);
        }
        let (mut lhs, op, mut rhs) = operands(test)?;
        let mut op = self.text(op);
        if self.lang == "python"
            && matches!((op, stop_when_true), ("in", true) | ("not in", false))
            && matches!(rhs.kind(), "tuple" | "list" | "set")
        {
            let index = self.parameter(lhs)?;
            for literal in children(rhs) {
                self.bounds.point(index, self.number(literal)?)?;
            }
            return Some(());
        }
        if matches!(
            (op, stop_when_true),
            ("or" | "||", true) | ("and" | "&&", false)
        ) {
            self.boundary(lhs, stop_when_true, depth + 1)?;
            return self.boundary(rhs, stop_when_true, depth + 1);
        }
        if self.number(lhs).is_some() {
            std::mem::swap(&mut lhs, &mut rhs);
            op = match op {
                "<" => ">",
                "<=" => ">=",
                ">" => "<",
                ">=" => "<=",
                other => other,
            };
        }
        if !stop_when_true {
            op = match op {
                ">" => "<=",
                ">=" => "<",
                "!=" | "!==" => "==",
                _ => return None,
            };
        } else if op == "===" {
            op = "==";
        }
        let index = self.parameter(lhs)?;
        if let Some(other) = self.parameter(rhs) {
            if op != "==" || index == other || self.bounds.diagonal.is_some() {
                return None;
            }
            self.bounds.diagonal = Some((index, other));
            return Some(());
        }
        let value = self.number(rhs)?;
        if op == "==" {
            return self.bounds.point(index, value);
        }
        let count = match op {
            "<" => value,
            "<=" => value.checked_add(1)?,
            _ => return None,
        };
        let limit = &mut self.bounds.limits[index];
        limit.points |= 1u64.checked_shl(count)? - 1;
        limit.signed_floor = true;
        Some(())
    }
}
