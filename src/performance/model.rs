//! Portable, bounded performance evidence. Function identity is the canonical
//! FuncKey of the enclosing FuncSummary. All other references are body-local.

use serde::{Deserialize, Serialize};
use tree_sitter::Node;

pub const MODEL_VERSION: u16 = 18;

/// Async behavior requires an execution witness. An async declaration or
/// an unpolled future alone is insufficient.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AsyncPattern {
    Blocking,
    SequentialAwait,
    SequentialRead,
    GoroutineLaunch,
    TaskSubmission,
    ThreadLaunch,
}

/// Two different paths through the same recurrence. Each path indexes
/// branches in source order. Neither path is a measured call stack.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecursionEvidence {
    pub parameters: Vec<String>,
    pub branches: Vec<RecursionBranch>,
    pub paths: [Vec<usize>; 2],
    pub shared_arguments: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecursionBranch {
    pub span: Span,
    /// One nonnegative step per positional parameter. Zero preserves it.
    pub decrements: Vec<u32>,
}

/// Source evidence for an operation. Quantity expressions describe
/// upper bounds for the modeled work, never observed execution time.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PerformanceEvidence {
    pub function: String,
    /// Blocking and recursion need no loop. Omit a missing location.
    #[serde(default, skip_serializing_if = "is_default")]
    pub loop_span: Span,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub async_pattern: Option<AsyncPattern>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recursion: Option<Box<RecursionEvidence>>,
    pub operation_span: Span,
    pub operation: String,
    pub conditional: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub iteration_bound: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub work_bound: Option<String>,
    #[serde(default)]
    pub bound_kind: WorkBoundKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub work_unit: Option<String>,
    pub suggestion: String,
    /// Outermost call first. The last frame is the actual operation.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub trace: Vec<PerformanceFrame>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PerformanceFrame {
    pub path: String,
    pub function: String,
    pub span: Span,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ordinal: Option<u32>,
}

/// Ordering of structural evidence within full performance review. The
/// input product may involve two different collections. It does not imply
/// a particular complexity class or a measured speedup.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkBoundKind {
    Fixed,
    #[default]
    Unknown,
    Input,
    InputProduct,
}

impl WorkBoundKind {
    pub(super) fn of(iterations: Bound, units: Bound) -> Self {
        use Bound::*;
        match (iterations, units) {
            (Unknown, _) => Self::Unknown,
            (Fixed(_), Fixed(_) | Unknown) => Self::Fixed,
            (Length(_) | Scalar(_), Length(_) | Scalar(_)) => Self::InputProduct,
            _ => Self::Input,
        }
    }
}

/// Byte offsets are half-open. Source coordinates are one-based.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Span {
    pub start: u32,
    pub end: u32,
    pub line: u32,
    pub col: u32,
}

impl From<Node<'_>> for Span {
    fn from(node: Node<'_>) -> Self {
        let point = node.start_position();
        Self {
            start: node.start_byte() as u32,
            end: node.end_byte() as u32,
            line: point.row as u32 + 1,
            col: point.column as u32 + 1,
        }
    }
}

/// Parameter indices match the function summary. Local identities use the
/// defining byte offset, so shadowed names never share a collection.
#[derive(
    Hash, Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize,
)]
pub enum Value {
    Param(u32),
    Local(u32),
    Item(u16),
    #[default]
    Unknown,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum Collection {
    Sequence,
    Map,
    Set,
    Text,
    Iterator,
    #[default]
    Unknown,
}

/// Supported upper bounds. Scalar input n and the length of input n are
/// different variables. Never substitute the solver's unrolling budget.
#[derive(Hash, Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum Bound {
    Fixed(u64),
    Length(Value),
    Scalar(Value),
    #[default]
    Unknown,
}

impl Bound {
    pub fn may_repeat(self) -> bool {
        !matches!(self, Self::Fixed(0 | 1))
    }
}

/// A symbolic count for a single resource. An unknown term prevents a total
/// from being evaluated, while the other terms retain their input identities.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Count {
    Units(Bound),
    Add(Vec<Count>),
    Max(Vec<Count>),
    Repeat(Bound, Box<Count>),
    /// An exit-only path can execute once, provided the loop was entered.
    IfNonempty(Bound, Box<Count>),
}

impl Default for Count {
    fn default() -> Self {
        Self::ZERO
    }
}

impl Count {
    const ZERO: Self = Self::Units(Bound::Fixed(0));
    const ONE: Self = Self::Units(Bound::Fixed(1));
    const UNKNOWN: Self = Self::Units(Bound::Unknown);

    /// Evaluate a structural bound in units of work. Unknowns and arithmetic
    /// overflow cannot be interpreted as a finite bound.
    pub fn evaluate(&self, input: &impl Fn(Bound) -> Option<u64>) -> Option<u64> {
        let bound = |b| match b {
            Bound::Fixed(n) => Some(n),
            Bound::Unknown | Bound::Length(Value::Unknown) | Bound::Scalar(Value::Unknown) => None,
            _ => input(b),
        };
        match self {
            Self::Units(b) => bound(*b),
            Self::Add(terms) => terms
                .iter()
                .try_fold(0u64, |n, term| n.checked_add(term.evaluate(input)?)),
            Self::Max(arms) => arms
                .iter()
                .try_fold(0u64, |n, arm| Some(n.max(arm.evaluate(input)?))),
            Self::Repeat(b, body) => match bound(*b)? {
                0 => Some(0),
                n => n.checked_mul(body.evaluate(input)?),
            },
            Self::IfNonempty(b, body) => match bound(*b)? {
                0 => Some(0),
                _ => body.evaluate(input),
            },
        }
    }

    fn add(self, other: Self) -> Self {
        match (self, other) {
            (Self::ZERO, x) | (x, Self::ZERO) => x,
            (Self::UNKNOWN, Self::UNKNOWN) => Self::UNKNOWN,
            (Self::Units(Bound::Fixed(a)), Self::Units(Bound::Fixed(b))) => a
                .checked_add(b)
                .map_or(Self::UNKNOWN, |v| Self::Units(Bound::Fixed(v))),
            (Self::Add(mut left), Self::Add(right)) => {
                left.extend(right);
                Self::Add(left)
            }
            (Self::Add(mut left), x) => {
                left.push(x);
                Self::Add(left)
            }
            (x, Self::Add(mut right)) => {
                right.push(x);
                Self::Add(right)
            }
            (a, b) => Self::Add(vec![a, b]),
        }
    }

    fn worst(self, other: Self) -> Self {
        match (self, other) {
            (Self::ZERO, x) | (x, Self::ZERO) => x,
            (Self::Units(Bound::Fixed(a)), Self::Units(Bound::Fixed(b))) => {
                Self::Units(Bound::Fixed(a.max(b)))
            }
            (a, b) if a == b => a,
            (Self::Max(mut arms), Self::Max(right)) => {
                arms.extend(right);
                Self::Max(arms)
            }
            (Self::Max(mut arms), x) | (x, Self::Max(mut arms)) => {
                arms.push(x);
                Self::Max(arms)
            }
            (a, b) => Self::Max(vec![a, b]),
        }
    }

    fn repeated(self, bound: Bound) -> Self {
        match (bound, self) {
            (_, Self::ZERO) | (Bound::Fixed(0), _) => Self::ZERO,
            (Bound::Fixed(1), x) => x,
            (b, Self::ONE) => Self::Units(b),
            (b, x) => Self::Repeat(b, Box::new(x)),
        }
    }

    fn if_nonempty(self, bound: Bound) -> Self {
        match (bound, self) {
            (_, Self::ZERO) | (Bound::Fixed(0), _) => Self::ZERO,
            // An unknown trip count still admits at most one exit.
            (Bound::Fixed(_) | Bound::Unknown, x) => x,
            (b, x) => Self::IfNonempty(b, Box::new(x)),
        }
    }
}

/// Counts modeled visits/operations, requested elements (bytes for byte
/// buffers), and I/O invocations separately. No estimate of wall clock time.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Cost {
    pub cpu: Count,
    pub allocation: Count,
    pub io: Count,
}

impl Cost {
    /// A tag and its array consume two JSON levels. Keep room for the
    /// surrounding summary and the leaves under serde_json's nesting limit.
    pub(super) fn fits_summary(&self) -> bool {
        let mut work = vec![(&self.cpu, 1), (&self.allocation, 1), (&self.io, 1)];
        while let Some((count, depth)) = work.pop() {
            if depth > 48 {
                return false;
            }
            match count {
                Count::Units(_) => {}
                Count::Add(xs) | Count::Max(xs) => {
                    work.extend(xs.iter().map(|child| (child, depth + 1)))
                }
                Count::Repeat(_, child) | Count::IfNonempty(_, child) => {
                    work.push((child, depth + 1))
                }
            }
        }
        true
    }

    pub(super) fn work(units: Bound) -> Self {
        Self {
            cpu: Count::Units(units),
            ..Self::default()
        }
    }

    pub(super) fn allocate(units: Bound) -> Self {
        Self {
            cpu: Count::ONE,
            allocation: Count::Units(units),
            io: Count::ZERO,
        }
    }

    pub(super) fn io() -> Self {
        Self {
            cpu: Count::ONE,
            io: Count::ONE,
            ..Self::default()
        }
    }

    pub(super) fn unknown() -> Self {
        Self {
            cpu: Count::UNKNOWN,
            allocation: Count::UNKNOWN,
            io: Count::UNKNOWN,
        }
    }

    pub(super) fn then(self, other: Self) -> Self {
        Self {
            cpu: self.cpu.add(other.cpu),
            allocation: self.allocation.add(other.allocation),
            io: self.io.add(other.io),
        }
    }

    pub(super) fn alternative(self, other: Self) -> Self {
        Self {
            cpu: self.cpu.worst(other.cpu),
            allocation: self.allocation.worst(other.allocation),
            io: self.io.worst(other.io),
        }
    }

    pub(super) fn repeated(self, bound: Bound) -> Self {
        Self {
            cpu: self.cpu.repeated(bound),
            allocation: self.allocation.repeated(bound),
            io: self.io.repeated(bound),
        }
    }

    pub(super) fn if_nonempty(self, bound: Bound) -> Self {
        Self {
            cpu: self.cpu.if_nonempty(bound),
            allocation: self.allocation.if_nonempty(bound),
            io: self.io.if_nonempty(bound),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum LoopKind {
    For,
    /// Zero-based C loop with a possibly negative signed limit.
    SignedFor,
    While,
    Comprehension,
    Iterator,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoopFact {
    pub span: Span,
    pub kind: LoopKind,
    pub input: Value,
    pub bound: Bound,
    pub parent: Option<u16>,
    pub conditional: bool,
    pub early_exit: bool,
    /// True only for explicit loops with an SSA back edge through the body.
    pub natural: Option<bool>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum OperationKind {
    LinearScan,
    KeyLookup,
    Allocate,
    Copy,
    Mutation,
    Blocking,
    Io,
    Compute,
    Call,
    Callback,
    /// A possible replacement of an accumulator by a concatenation.
    /// Its size changes from one visit to the next.
    Rebuild,
    /// One explicit thread launch, goroutine launch or task submission, independent of its workload.
    Launch,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Operation {
    pub span: Span,
    pub kind: OperationKind,
    #[serde(default, skip_serializing_if = "is_default")]
    pub subject: Value,
    #[serde(default, skip_serializing_if = "is_default")]
    pub collection: Collection,
    /// Bound for this operation before enclosing loops.
    #[serde(default, skip_serializing_if = "is_default")]
    pub units: Bound,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enclosing_loop: Option<u16>,
    /// Nearest loop for which this site can reach the back edge. An exit-only
    /// path may be syntactically nested without repeating in that loop.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repeated_by: Option<u16>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub conditional: bool,
    /// Precisely matched CalleeSite ordinal, never inferred by bare name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ordinal: Option<u32>,
    /// One identity per positional argument, preserving unknowns and order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub arguments: Vec<Value>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dependencies: Vec<Value>,
}

fn is_default<T: Default + PartialEq>(input: &T) -> bool {
    input == &T::default()
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FunctionFacts {
    pub version: u16,
    /// File digest for validating facts against the tree in a later pass.
    pub source_hash: u64,
    pub span: Span,
    pub natural_loops: u16,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub loops: Vec<LoopFact>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub operations: Vec<Operation>,
    pub cost: Cost,
    /// Conservative write set, including writes through known aliases.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mutated: Vec<Value>,
    /// Parameters possibly returned by reference in the existing alias summary.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub returned_aliases: Vec<u32>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub returns_fresh: bool,
    /// Limits, unknown writes or ambiguous aliasing preclude reuse advice.
    pub incomplete: bool,
    /// Only full reviews persist the additional cross-function proofs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) project: Option<Box<super::project::ProjectFacts>>,
}

impl Default for FunctionFacts {
    fn default() -> Self {
        Self {
            version: MODEL_VERSION,
            source_hash: 0,
            span: Span::default(),
            natural_loops: 0,
            loops: Vec::new(),
            operations: Vec::new(),
            cost: Cost::default(),
            mutated: Vec::new(),
            returned_aliases: Vec::new(),
            returns_fresh: false,
            incomplete: false,
            project: None,
        }
    }
}

impl FunctionFacts {
    pub fn is_current(&self) -> bool {
        self.version == MODEL_VERSION
    }

    /// Bounds from inner to outer. Invalid references cannot create cycles
    /// when reading a malformed or older summary.
    pub fn loop_nest(&self, op: &Operation) -> impl Iterator<Item = &LoopFact> {
        let mut next = op.enclosing_loop;
        std::iter::from_fn(move || {
            let index = next?;
            let current = self.loops.get(index as usize)?;
            next = current.parent.filter(|p| *p < index);
            Some(current)
        })
    }
}
