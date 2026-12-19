//! Preserve the facts that need the original syntax tree. Caller and callee
//! identities, including any effects of other calls, are resolved later.
use super::*;

pub(in crate::performance) fn proofs(
    function: Node<'_>,
    bytes: &[u8],
    imports: &Imports<'_>,
    types: &RefCell<TypeScope<'_>>,
    summary: &FuncSummary,
    facts: &FunctionFacts,
) -> (Vec<Export>, Vec<CallProof>) {
    if facts.incomplete
        || facts.operations.is_empty()
        || !matches!(function.kind(), "function_definition" | "function_item")
    {
        return Default::default();
    }
    // The body of an async or decorated function can itself drive a loop.
    // A call to it, however, does not prove that its body runs.
    let standalone = eager(function, bytes);
    // A leaf must account for every effect. A local write can be harmless
    // only when the allocation proof also establishes that it cannot escape.
    let mut leaf = standalone
        && facts.mutated.iter().all(|v| matches!(v, Value::Local(_)))
        && facts.operations.iter().all(|op| {
            op.enclosing_loop.is_none()
                && matches!(
                    op.kind,
                    OperationKind::LinearScan
                        | OperationKind::Allocate
                        | OperationKind::Copy
                        | OperationKind::Call
                        | OperationKind::Mutation
                )
        });
    let mut exports = Vec::new();
    let mut calls = Vec::new();
    let scope = OnceCell::new();
    let unshadowed = |node, name: &str| types.borrow_mut().unshadowed(node, name);
    let python = summary.lang == "python";
    for (index, op) in facts.operations.iter().enumerate() {
        if op.kind == OperationKind::Mutation || !leaf && op.kind != OperationKind::Call {
            continue;
        }
        // Exit-only and one-pass loop sites are neither direct forwarding
        // calls nor evidence of a repeated call inside this function.
        let region = match op.repeated_by {
            Some(i) => {
                let Some(region) = facts.loops.get(i as usize) else {
                    continue;
                };
                if matches!(region.bound, Bound::Fixed(n) if n <= SMALL) {
                    continue;
                }
                Some(region)
            }
            None if !standalone || op.enclosing_loop.is_some() => continue,
            None => None,
        };
        let Some(node) = exact(function, op.span) else {
            leaf = false;
            continue;
        };
        let enclosing = match region {
            Some(region) => {
                let Some(node) = exact(function, region.span) else {
                    continue;
                };
                node
            }
            None => function,
        };
        let Some(bindings) = scope.get_or_init(|| Bindings::new(function, bytes)) else {
            return Default::default();
        };
        let candidate = Candidate {
            op,
            facts,
            summary,
            node,
            enclosing,
            function,
            bytes,
            python,
            imports,
            bindings,
            unshadowed: &unshadowed,
        };
        if candidate.cached() || region.is_some_and(|r| candidate.small_input(r.input)) {
            leaf = false;
            continue;
        }
        let index = index as u16;
        if op.kind == OperationKind::Call
            && let Some(proof) = candidate.call_proof(index)
        {
            calls.push(proof);
        }
        if leaf {
            if !bindings.ordinary_helper(node, bytes) {
                leaf = false;
                continue;
            }
            if let Some(proven) = candidate.classify() {
                exports.push(Export {
                    op: index,
                    kind: proven.kind,
                    fixed_probe: proven.fixed_probe,
                });
            } else if !candidate.unwraps_regex(&exports) && !candidate.reads_copy(&exports) {
                leaf = false;
            }
        }
    }
    if !leaf
        || facts.mutated.iter().any(|v| {
            !exports.iter().any(|e| {
                matches!(e.kind, ExportKind::Buffer | ExportKind::Filled)
                    && *v == Value::Local(facts.operations[e.op as usize].span.start)
            })
        })
    {
        exports.clear();
    }
    (exports, calls)
}

// Invoking a coroutine or generator need not execute its body. Decorators
// may replace the function altogether, in particular with a memoized one.
pub(super) fn eager(function: Node<'_>, bytes: &[u8]) -> bool {
    match function.kind() {
        "function_definition" => {
            !function.child(0).is_some_and(|n| n.kind() == "async")
                && !function
                    .parent()
                    .is_some_and(|n| n.kind() == "decorated_definition")
        }
        "function_item" => {
            !children(function).any(|n| {
                n.kind() == "function_modifiers"
                    && text(n, bytes)
                        .split_whitespace()
                        .any(|m| matches!(m, "async" | "gen"))
            }) && !function
                .prev_named_sibling()
                .is_some_and(|n| n.kind() == "attribute_item")
        }
        _ => false,
    }
}

impl Candidate<'_, '_> {
    // A copy proof checks every use of the temporary, including scans such
    // as sum(copy). Only that allocation's own reads are covered.
    fn reads_copy(&self, exports: &[Export]) -> bool {
        self.op.kind == OperationKind::LinearScan
            && exports.iter().any(|e| {
                e.kind == ExportKind::ReadCopy
                    && self.op.subject
                        == Value::Local(self.facts.operations[e.op as usize].span.start)
            })
    }

    fn call_proof(&self, op: u16) -> Option<CallProof> {
        let f = call(self.node, self.bytes)?;
        if !self.callable(f.function) {
            return None;
        }
        let mut stable = 0;
        for (i, (arg, &value)) in children(f.args)
            .zip(&self.op.arguments)
            .take(32)
            .enumerate()
        {
            let arg = peel(arg);
            if arg.kind() == "identifier" && self.stable_argument(value, self.text(arg)) {
                stable |= 1 << i;
            }
        }
        Some(CallProof { op, stable })
    }

    // Extraction records the inner constructor before the enclosing method.
    // A method with the same name on another Result is not covered.
    fn unwraps_regex(&self, exports: &[Export]) -> bool {
        if self.python || self.op.kind != OperationKind::Call {
            return false;
        }
        let Some(f) = call(self.node, self.bytes) else {
            return false;
        };
        matches!(f.leaf, "unwrap" | "expect")
            && exports.last().is_some_and(|e| {
                e.kind == ExportKind::Regex
                    && f.receiver.map(Span::from) == Some(self.facts.operations[e.op as usize].span)
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ast::extract_all_summaries_from_bytes, utils::config::PerformanceMode};
    use std::collections::HashMap;

    // Check the proofs that survive summary capture, including the positional
    // argument mask. Resolution metadata belongs to the project review.
    #[derive(Debug, Default, serde::Deserialize)]
    #[serde(default)]
    struct Saved {
        exports: Vec<Export>,
        calls: Vec<SavedCall>,
    }
    #[derive(Debug, serde::Deserialize)]
    struct SavedCall {
        stable: Option<u32>,
        synchronous: Option<crate::performance::async_work::Invocation>,
    }

    fn captured(path: &str, source: &str) -> HashMap<String, Saved> {
        let mut cfg = Config::default();
        cfg.advisory.performance = PerformanceMode::Full;
        let (summaries, ..) =
            extract_all_summaries_from_bytes(source.as_bytes(), Path::new(path), &cfg, None)
                .unwrap();
        summaries
            .into_iter()
            .map(|s| {
                let saved = s
                    .performance
                    .as_ref()
                    .and_then(|f| f.project.as_deref())
                    .map(|project| {
                        serde_json::from_value(serde_json::to_value(project).unwrap()).unwrap()
                    })
                    .unwrap_or_default();
                (s.name, saved)
            })
            .collect()
    }

    #[test]
    fn standalone_helpers_preserve_the_proven_operation() {
        let py = captured(
            "helpers.py",
            "def total(data: list[int]):
    return sum(data)
def lookup(data: list[int]):
    return 42 in data
def count(data: list[int], key: int):
    return data.count(key)
def copied(data: list[int]):
    return len(data.copy())
def scratch(width: int):
    buf = bytearray(width)
    buf[0] = 1
    return len(buf)
",
        );
        let rs = captured(
            "helpers.rs",
            r#"fn total(data: &[u32]) -> u32 { data.iter().sum() }
fn lookup(data: &[u32], key: &u32) -> bool { data.contains(key) }
fn first(data: &[u32], key: u32) -> bool {
    for &item in data { if item == key { return true; } }
    false
}
fn copied(data: &[u8]) -> usize { data.to_vec().len() }
fn scratch(width: usize) -> usize {
    let mut buf = Vec::<u8>::with_capacity(width);
    buf.push(1);
    buf.len()
}
fn pattern() -> regex::Regex { regex::Regex::new("fixed").unwrap() }
"#,
        );
        for helpers in [&py, &rs] {
            for (name, kind) in [
                ("total", ExportKind::Sum),
                ("lookup", ExportKind::Search),
                ("copied", ExportKind::Copy),
                ("scratch", ExportKind::Buffer),
            ] {
                let entries = &helpers[name].exports;
                assert_eq!(entries.len(), 1, "{name}: {helpers:?}");
                assert_eq!(entries[0].kind, kind);
            }
        }
        assert!(py["lookup"].exports[0].fixed_probe);
        assert!(!rs["lookup"].exports[0].fixed_probe);
        assert_eq!(py["count"].exports[0].kind, ExportKind::Count);
        assert_eq!(rs["first"].exports[0].kind, ExportKind::FirstMatch);
        assert_eq!(rs["pattern"].exports[0].kind, ExportKind::Regex);
    }

    #[test]
    fn mutation_escape_and_deferred_execution_preclude_exports() {
        let py = captured(
            "helpers.py",
            "def change(data: list[int]):
    data.append(1)
    return sum(data)
def escaped(width: int):
    scratch = bytearray(width)
    scratch[0] = 1
    return scratch
def generate(data: list[int]):
    yield sum(data)
@cache
def cached(data: tuple[int, ...]):
    return sum(data)
async def later(data: list[int]):
    return sum(data)
def effect(data: list[int]):
    notify()
    return sum(data)
",
        );
        for name in ["change", "escaped", "generate", "cached", "later", "effect"] {
            assert!(py[name].exports.is_empty(), "{name}: {py:?}");
        }
        let rs = captured(
            "helpers.rs",
            "async fn later(data: &[u32]) -> u32 { data.iter().sum::<u32>() }
fn custom(data: &[u32]) -> Stats { data.iter().sum() }
",
        );
        for name in ["later", "custom"] {
            assert!(rs[name].exports.is_empty(), "{name}: {rs:?}");
        }
    }

    #[test]
    fn caller_stability_is_positional_and_independent_of_the_probe() {
        let py = captured(
            "orders.py",
            "from helpers import lookup
def forward(data, key):
    return lookup(key, data)
@route
async def caller(rows: list[int], data: list[int]):
    for key in rows:
        lookup(key, data)
def changed(rows: list[int], data: list[int]):
    for key in rows:
        lookup(key, data)
        data.append(key)
def indexed(rows: list[int], data: set[int]):
    for key in rows:
        lookup(key, data)
def tiny(data):
    for key in range(3):
        lookup(key, data)
def miss(rows: list[int], data: list[int], cache: dict):
    for key in rows:
        if key not in cache:
            cache[key] = lookup(key, data)
def shadow(rows, data, lookup):
    for key in rows:
        lookup(key, data)
",
        );
        assert_eq!(py["forward"].calls[0].stable, Some(0b11));
        assert_eq!(py["caller"].calls[0].stable, Some(0b10));
        for name in ["changed", "indexed"] {
            assert_eq!(py[name].calls[0].stable, Some(0), "{name}: {py:?}");
        }
        // Blocking still matters in a short loop or behind a cache
        // guard. Neither call can justify a reusable cost summary.
        for name in ["tiny", "miss"] {
            let [call] = py[name].calls.as_slice() else {
                panic!("{name}: {py:?}")
            };
            assert!(call.synchronous.is_some());
            assert_eq!(call.stable, None);
        }
        assert!(py["shadow"].calls.is_empty());
    }
}
