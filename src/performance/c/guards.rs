use super::*;

// Restrict constant folding to literal truth values and aliases of the
// same type. In particular, don't fold a narrowing cast or an octal token.
pub(super) fn constant(n: Node<'_>, b: &Bindings<'_>) -> Option<bool> {
    let n = peel(n);
    let raw = text(n, b.bytes);
    if matches!(raw, "true" | "false") && b.names.builtin(raw) {
        return Some(raw == "true");
    }
    match n.kind() {
        "number_literal" => patterns::number(n, b.bytes).map(|k| k != 0),
        "identifier"
            if matches!(
                b.declared(n),
                Some(bindings::Shape::Int | bindings::Shape::Bool)
            ) =>
        {
            let init = peel(b.initializer(n)?);
            let literal = text(init, b.bytes);
            if matches!(literal, "true" | "false") && b.names.builtin(literal) {
                return Some(literal == "true");
            }
            patterns::number(init, b.bytes)
                .filter(|&k| k <= 32767)
                .map(|k| k != 0)
        }
        _ => None,
    }
}
