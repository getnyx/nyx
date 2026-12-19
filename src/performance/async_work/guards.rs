//! Small, source-free conditions for synchronous blocking witnesses.
//! Carry only direct formal references and the sign of literal arguments.
use super::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub(crate) struct Guard {
    truthy: u32,
    falsy: u32,
    positive: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum Actual {
    Unknown,
    Formal(u8),
    Positive,
    Negative,
    Zero,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Invocation {
    pub guard: Guard,
    pub args: Vec<Actual>,
}

impl Invocation {
    pub(crate) fn new<'t>(
        guard: Guard,
        args: Node<'t>,
        actual: impl Fn(Node<'t>) -> Actual,
    ) -> Self {
        // Keyword and unpacked arguments break positional correspondence.
        let args = children(args)
            .take(32)
            .take_while(|a| {
                !matches!(
                    a.kind(),
                    "keyword_argument" | "list_splat" | "dictionary_splat"
                )
            })
            .map(actual)
            .collect();
        Self { guard, args }
    }
}

impl Actual {
    pub(crate) fn literal(n: Node<'_>, bytes: &[u8]) -> Self {
        let value = text(n, bytes);
        match n.kind() {
            "true" | "false" | "boolean_literal" => {
                if matches!(value, "True" | "true") {
                    Self::Positive
                } else {
                    Self::Zero
                }
            }
            "integer" | "float" | "integer_literal" | "float_literal" | "unary_operator"
            | "unary_expression"
                if value.len() < 64 =>
            {
                match value.replace('_', "").parse::<f64>() {
                    Ok(0.0) => Self::Zero,
                    Ok(v) if v < 0.0 => Self::Negative,
                    Ok(v) if v > 0.0 => Self::Positive,
                    _ => Self::Unknown,
                }
            }
            _ => Self::Unknown,
        }
    }
}

impl Guard {
    fn require(&mut self, value: Actual, truthy: bool, falsy: bool, positive: bool) -> Option<()> {
        match value {
            Actual::Formal(i) => {
                let mask = 1u32.checked_shl(i.into())?;
                if truthy {
                    self.truthy |= mask
                }
                if falsy {
                    self.falsy |= mask
                }
                if positive {
                    self.positive |= mask
                }
                if (self.positive | self.truthy) & self.falsy != 0 {
                    return None;
                }
            }
            Actual::Zero if truthy || positive => return None,
            Actual::Negative if falsy || positive => return None,
            Actual::Positive if falsy => return None,
            _ => {}
        }
        Some(())
    }

    pub(crate) fn capture<'t>(
        function: Node<'t>,
        node: Node<'t>,
        bytes: &[u8],
        sleep: bool,
        actual: impl Fn(Node<'t>) -> Actual,
    ) -> Option<Self> {
        let mut guard = Self::default();
        if sleep && let Some(arg) = children(node.child_by_field_name("arguments")?).next() {
            guard.require(actual(arg), false, false, true)?;
        }
        for parent in
            std::iter::successors(node.parent(), Node::parent).take_while(|p| *p != function)
        {
            if parent.kind() == "binary_expression"
                && let Some(op) = parent
                    .child_by_field_name("operator")
                    .filter(|op| matches!(op.kind(), "&&" | "||"))
                && node.start_byte() > op.start_byte()
            {
                let sense = op.kind() == "&&";
                guard.condition(parent.child_by_field_name("left")?, sense, bytes, &actual)?;
                continue;
            }
            if let Some(block) = parent.parent()
                && matches!(block.kind(), "block" | "statement_block")
            {
                for previous in
                    std::iter::successors(parent.prev_named_sibling(), Node::prev_named_sibling)
                        .take(32)
                {
                    if previous.kind() == "if_statement"
                        && let Some(branch) = previous.child_by_field_name("consequence")
                        && if block.kind() == "block" {
                            python_exits(branch)
                        } else {
                            previous.child_by_field_name("alternative").is_none()
                                && super::super::ecma::exits(branch)
                        }
                    {
                        guard.condition(
                            previous.child_by_field_name("condition")?,
                            false,
                            bytes,
                            &actual,
                        )?;
                    }
                }
            }
            if !matches!(
                parent.kind(),
                "if_expression"
                    | "if_statement"
                    | "elif_clause"
                    | "while_statement"
                    | "while_expression"
                    | "conditional_expression"
                    | "ternary_expression"
            ) {
                continue;
            }
            let Some(test) = parent.child_by_field_name("condition").or_else(|| {
                (parent.kind() == "conditional_expression")
                    .then(|| parent.named_child(1))
                    .flatten()
            }) else {
                continue;
            };
            if test.byte_range().contains(&node.start_byte()) {
                continue;
            }
            let sense = if parent.kind() == "conditional_expression" {
                node.start_byte() < test.start_byte()
            } else {
                parent
                    .child_by_field_name("consequence")
                    .or_else(|| parent.child_by_field_name("body"))
                    .is_some_and(|n| n.byte_range().contains(&node.start_byte()))
            };
            guard.condition(test, sense, bytes, &actual)?;
        }
        Some(guard)
    }

    fn condition<'t>(
        &mut self,
        test: Node<'t>,
        mut sense: bool,
        bytes: &[u8],
        actual: &impl Fn(Node<'t>) -> Actual,
    ) -> Option<()> {
        let mut test = peel(test);
        while test.kind() == "not_operator"
            || (test.kind() == "unary_expression" && text(test, bytes).starts_with('!'))
        {
            sense = !sense;
            test = peel(test.named_child(0)?);
        }
        self.require(actual(test), sense, !sense, false)
    }

    pub(crate) fn rebind(self, call: &Invocation, offset: usize) -> Option<Self> {
        let mut outer = call.guard;
        let mut remaining = self.truthy | self.falsy | self.positive;
        while remaining != 0 {
            let i = remaining.trailing_zeros();
            remaining &= remaining - 1;
            let mask = 1u32 << i;
            let Some(arg) = (i as usize)
                .checked_sub(offset)
                .and_then(|i| call.args.get(i))
            else {
                continue;
            };
            outer.require(
                *arg,
                self.truthy & mask != 0,
                self.falsy & mask != 0,
                self.positive & mask != 0,
            )?;
        }
        Some(outer)
    }
}

fn python_exits(branch: Node<'_>) -> bool {
    // An exit in a nested statement can be conditional or apply only to its
    // own loop. Direct exits govern the remaining statements in this block.
    branch.kind() == "block"
        && !branch.has_error()
        && children(branch).any(|statement| {
            matches!(
                statement.kind(),
                "return_statement" | "raise_statement" | "break_statement" | "continue_statement"
            )
        })
}
