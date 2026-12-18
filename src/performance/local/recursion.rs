//! Find a pair of concrete paths to the same argument tuple. A recursive
//! edge alone says nothing about overlap. On a single eager path, fixed
//! coordinate-wise decrements commute, so taking A then B reaches B then A.
mod body;
mod c;
mod ecma;
mod go;
mod guards;
mod java;
mod php;
mod ruby;
use super::*;
use crate::performance::project::{GoBindings, RubyBindings};
use guards::Bounds;

const MAX_BRANCHES: usize = 8;
const MAX_PARAMS: usize = 8;
const MAX_DEPTH: usize = 32;

pub(in crate::performance) fn candidate(source: &[u8], name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && source.contains(&b'-')
        && std::str::from_utf8(source).is_ok_and(|s| {
            // In `const f = n => ...` the binding is outside the function span.
            let mut occurrences = s.matches(name);
            occurrences.nth(1).is_some() && (occurrences.next().is_some() || s.contains("=>"))
        })
}

fn rule(lang: &str) -> Option<&'static str> {
    Some(match lang {
        "c" => "perf.c.overlapping_recursion",
        "cpp" => "perf.cpp.overlapping_recursion",
        "python" => "perf.python.overlapping_recursion",
        "rust" => "perf.rust.overlapping_recursion",
        "go" => "perf.go.overlapping_recursion",
        "java" => "perf.java.overlapping_recursion",
        "php" => "perf.php.overlapping_recursion",
        "ruby" => "perf.ruby.overlapping_recursion",
        "javascript" => "perf.javascript.overlapping_recursion",
        "typescript" => "perf.typescript.overlapping_recursion",
        _ => return None,
    })
}

pub(super) fn eligible(
    facts: &FunctionFacts,
    summary: &FuncSummary,
    cfg: &Config,
    bytes: &[u8],
) -> bool {
    // A membership test against a small tuple of base cases can contribute
    // a scan and a literal allocation. The body proof checks their syntax.
    if facts.operations.len() < 2
        || !facts.mutated.is_empty()
        || (!matches!(summary.lang.as_str(), "cpp" | "java" | "php" | "ruby")
            && !summary.container.is_empty())
    {
        return false;
    }
    let Some(id) = rule(&summary.lang) else {
        return false;
    };
    let calls = facts
        .operations
        .iter()
        .filter(|op| op.kind == OperationKind::Call)
        .count();
    // Ruby can also have a type predicate and a raise for each parameter.
    let max_calls = if summary.lang == "ruby" {
        MAX_BRANCHES + 2 * MAX_PARAMS
    } else {
        MAX_BRANCHES
    };
    (2..=max_calls).contains(&calls)
        && !cfg.analysis.disabled_rules.iter().any(|r| r == id)
        && bytes
            .get(facts.span.start as usize..facts.span.end as usize)
            .is_some_and(|source| {
                // PHP calls may differ in case or use an imported alias.
                if summary.lang == "php" {
                    !summary.name.is_empty() && summary.name.len() <= 128 && source.contains(&b'-')
                } else {
                    candidate(source, &summary.name)
                }
            })
}

struct Recurrence<'a> {
    name: &'a str,
    params: &'a [String],
    bytes: &'a [u8],
    lang: &'a str,
    bounds: Bounds,
    branches: Vec<RecursionBranch>,
}

impl<'a> Recurrence<'a> {
    fn text(&self, node: Node<'_>) -> &'a str {
        text(node, self.bytes)
    }

    fn parameter(&self, node: Node<'_>) -> Option<usize> {
        let node = peel(node);
        matches!(node.kind(), "identifier" | "variable_name").then_some(())?;
        // Rust raw identifiers have the same binding as the plain spelling.
        let name = self.text(node).trim_start_matches("r#");
        self.params
            .iter()
            .position(|p| p.trim_start_matches("r#") == name)
    }

    fn number(&self, node: Node<'_>) -> Option<u32> {
        let node = peel(node);
        if node.end_byte() - node.start_byte() > 32 {
            return None;
        }
        if matches!(
            node.kind(),
            "number" | "number_literal" | "int_literal" | "decimal_integer_literal"
        ) || (matches!(self.lang, "php" | "ruby") && node.kind() == "integer")
        {
            let mut literal = self.text(node);
            if self.lang == "java" {
                literal = literal.strip_suffix(['L', 'l']).unwrap_or(literal);
            }
            // Suffixes can change signedness or invoke a C++ literal operator.
            if matches!(self.lang, "c" | "cpp") && !literal.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            // Accept only decimal steps. A leading zero can mean octal.
            if literal.starts_with('0') && literal.len() > 1 {
                return None;
            }
            return literal.replace('_', "").parse().ok();
        }
        if !matches!(node.kind(), "integer" | "integer_literal") {
            return None;
        }
        self.text(node)
            .split(['u', 'i'])
            .next()?
            .replace('_', "")
            .parse()
            .ok()
    }

    fn branch<'tree>(
        &self,
        node: Node<'tree>,
        args: impl Iterator<Item = Node<'tree>>,
    ) -> Option<RecursionBranch> {
        let mut decrements = Vec::new();
        for (index, arg) in args.enumerate() {
            let arg = peel(arg);
            let step = if self.parameter(arg) == Some(index) {
                0
            } else {
                let (left, op, right) = operands(arg)?;
                if self.text(op) != "-" || self.parameter(left) != Some(index) {
                    return None;
                }
                self.number(right).filter(|n| (1..=32).contains(n))?
            };
            decrements.push(step);
        }
        if decrements.len() != self.params.len() || decrements.iter().all(|&step| step == 0) {
            return None;
        }
        Some(RecursionBranch {
            span: node.into(),
            decrements,
        })
    }

    fn evidence(self) -> Option<RecursionEvidence> {
        if !self.bounds.supports(&self.branches) {
            return None;
        }
        let a = &self.branches[0].decrements;
        let b = &self.branches[1].decrements;
        let duplicate = a == b;
        let paths = if duplicate {
            [vec![0], vec![1]]
        } else {
            [vec![0, 1], vec![1, 0]]
        };
        let shared_arguments = self
            .params
            .iter()
            .enumerate()
            .map(|(i, name)| {
                let step = if duplicate { a[i] } else { a[i] + b[i] };
                if step == 0 {
                    name.clone()
                } else {
                    format!("{name} - {step}")
                }
            })
            .collect();
        Some(RecursionEvidence {
            parameters: self.params.to_vec(),
            branches: self.branches,
            paths,
            shared_arguments,
        })
    }
}

fn operands(node: Node<'_>) -> Option<(Node<'_>, Node<'_>, Node<'_>)> {
    if !matches!(
        node.kind(),
        "binary_operator"
            | "binary_expression"
            | "boolean_operator"
            | "comparison_operator"
            | "binary"
    ) {
        return None;
    }
    let mut parts = children(node);
    let left = parts.next()?;
    let right = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    let op = node
        .child_by_field_name("operator")
        .or_else(|| node.child_by_field_name("operators"))?;
    Some((peel(left), op, peel(right)))
}

pub(super) fn review<'tree>(
    function: Node<'tree>,
    bytes: &[u8],
    path: &Path,
    summary: &FuncSummary,
    facts: &FunctionFacts,
    unshadowed: &dyn Fn(Node<'tree>, &str) -> bool,
    imports: &Imports<'_>,
) -> Option<Diag> {
    let python = summary.lang == "python";
    let id = rule(&summary.lang)?;
    let name = &summary.name;
    let params = &summary.param_names;
    if !(1..=MAX_PARAMS).contains(&params.len())
        || params.iter().any(|n| {
            n.len() > 128
                || (summary.lang != "php"
                    && n.trim_start_matches("r#") == name.trim_start_matches("r#"))
        })
    {
        return None;
    }
    // PHP summaries omit the sigil. Use the source spelling in the proof.
    let php_params;
    let params = if summary.lang == "php" {
        php_params = params.iter().map(|p| format!("${p}")).collect::<Vec<_>>();
        &php_params
    } else {
        params
    };
    let is_ecma = crate::performance::ecma::supports(&summary.lang);
    let go_bindings = (summary.lang == "go").then(|| GoBindings::get(imports, function, bytes));
    let ruby_bindings =
        (summary.lang == "ruby").then(|| RubyBindings::get(imports, function, bytes));
    let mut body_start = 0;
    let bounds = if let Some(bindings) = go_bindings {
        go::signature(function, bytes, name, params, bindings)?
    } else if let Some(bindings) = ruby_bindings {
        body_start = ruby::signature(function, bytes, name, params, bindings)?;
        Bounds::numeric(params.len())
    } else if matches!(summary.lang.as_str(), "c" | "cpp") {
        c::signature(function, bytes, summary, imports)?
    } else if summary.lang == "java" {
        java::signature(function, bytes, name, params, imports)?
    } else if summary.lang == "php" {
        php::signature(function, bytes, name, params, imports)?
    } else if is_ecma {
        ecma::signature(function, bytes, name, params)?
    } else {
        let target = function.child_by_field_name("name")?;
        if !helper::eager(function, bytes) || text(target, bytes) != name {
            return None;
        }
        if python {
            if function.parent()?.kind() != "module"
                || !imports.local_function(name)
                || !imports.unbound("int")
            {
                return None;
            }
        } else if !matches!(
            function.parent()?.kind(),
            "source_file" | "declaration_list"
        ) || crate::advisory::rust_concurrency::disabled_by_cfg(function, bytes)
            || std::iter::successors(function.prev_named_sibling(), Node::prev_named_sibling)
                .find(|n| !n.is_extra())
                .is_some_and(|n| n.kind() == "attribute_item")
            || summary
                .rust_use_map
                .as_ref()
                .is_some_and(|m| m.contains_key(name))
        {
            return None;
        }
        let bindings = Bindings::new(function, bytes)?;
        if bindings.external || bindings.deferred || !bindings.unshadowed_target(target, bytes) {
            return None;
        }
        Bounds::new(function, params, bytes, python, unshadowed)?
    };
    let mut recurrence = Recurrence {
        name,
        params,
        bytes,
        lang: &summary.lang,
        branches: Vec::new(),
        bounds,
    };
    // The loop checks classify any match arm or membership guard as a
    // potential cache hit. Here we positively identify each scalar base
    // case and require the entire remaining body to be eager arithmetic.
    for op in facts
        .operations
        .iter()
        .filter(|op| op.kind == OperationKind::Call && op.span.start as usize >= body_start)
    {
        let node = exact(function, op.span)?;
        let call = call(node, bytes)?;
        if summary.lang == "php" {
            php::self_call(node, function, bytes, imports)?;
            let args = crate::performance::php::args(call.args)?;
            recurrence
                .branches
                .push(recurrence.branch(node, args.into_iter())?);
            continue;
        }
        if call.function.kind() != "identifier" || recurrence.text(call.function) != recurrence.name
        {
            return None;
        }
        recurrence
            .branches
            .push(recurrence.branch(node, children(call.args))?);
        if is_ecma {
            ecma::self_call(node, function, bytes, name, imports)?;
        } else if summary.lang == "java" {
            java::self_call(node, function, bytes, imports)?;
        } else if let Some(bindings) = ruby_bindings {
            bindings.resolves_to(&call, bytes, function).then_some(())?;
        } else if let Some(bindings) = go_bindings
            && (node.child_by_field_name("type_arguments").is_some()
                || !bindings.resolves_to(node, bytes, name, function))
        {
            return None;
        }
    }
    if !(2..=MAX_BRANCHES).contains(&recurrence.branches.len()) {
        return None;
    }
    recurrence.branches.sort_by_key(|b| b.span.start);
    let body = function.child_by_field_name("body")?;
    if ruby_bindings.is_some() {
        recurrence.check_statements(
            children(body).skip_while(|s| s.start_byte() < body_start),
            0,
        )?;
    } else {
        recurrence.check_body(body, 0)?;
    }
    let proof = recurrence.evidence()?;
    let site = proof.branches[0].span;
    let peer = proof.branches[1].span;
    let common = format!("{}({})", name, proof.shared_arguments.join(", "));
    let operation = if proof.paths[0].len() == 1 {
        format!("calls `{common}` more than once with identical arguments")
    } else {
        format!("can reach `{common}` through both recursive calls when both branches continue")
    };
    let suggestion = if proof.paths[0].len() == 1 {
        "Compute the result once and reuse it if the call is pure."
    } else {
        "If results depend only on the arguments, cache each result for this computation or build a table from the base cases. Check memory use."
    };
    let message = format!(
        "`{name}` {operation} ({}:{} and {}:{}). {suggestion}",
        site.line, site.col, peer.line, peer.col
    );
    let mut finding = diagnostic(
        path,
        site.line as usize,
        site.col as usize,
        id,
        Confidence::Medium,
        message,
    );
    finding.evidence = Some(Evidence {
        performance: Some(Box::new(PerformanceEvidence {
            function: display_name(summary),
            operation,
            operation_span: site,
            recursion: Some(Box::new(proof)),
            conditional: true,
            suggestion: suggestion.into(),
            async_pattern: None,
            loop_span: Span::default(),
            iteration_bound: None,
            work_bound: None,
            work_unit: None,
            bound_kind: WorkBoundKind::Unknown,
            trace: vec![],
        })),
        ..Default::default()
    });
    Some(finding)
}
