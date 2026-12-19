//! A repeated concatenation is useful evidence only when the new result
//! becomes the next iteration's input. Efficient in-place updates stay quiet.
mod python;
mod rust;
use super::*;

pub(super) fn classify(c: &Candidate<'_, '_>) -> Option<(Advice, Option<u32>)> {
    if c.helper()
        || c.op.enclosing_loop != c.op.repeated_by
        || !matches!(
            c.enclosing.kind(),
            "for_statement"
                | "while_statement"
                | "for_expression"
                | "while_expression"
                | "loop_expression"
        )
    {
        return None;
    }
    if c.python {
        return python::classify(c);
    }
    let name = rust::classify(c)?;
    Some((
        Advice {
            operation: format!("rebuilds `{name}` by copying the entire previous string"),
            suggestion: format!(
                "Append to `{name}` with `push_str()` or `write!()` to reuse its allocation."
            ),
        },
        None,
    ))
}
