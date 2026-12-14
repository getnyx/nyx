//! Pool parameter probes on a synthetic string-copy grammar. No user code.
use nyx_scanner::{ast::extract_all_summaries_from_bytes, utils::Config};
use std::path::Path;

fn read_summary(
    ext: &str,
    arity: usize,
    bindings: &str,
    expression: &str,
) -> (Vec<usize>, Vec<usize>) {
    let args = (0..arity)
        .map(|i| format!("a{i}"))
        .collect::<Vec<_>>()
        .join(", ");
    let program = if ext == "py" {
        format!("def palette({args}):\n{bindings}    out = {expression}\n    return out\n")
    } else {
        format!(
            "function palette({args}) {{\n{bindings}    const out = {expression};\n    return out;\n}}\n"
        )
    };
    let (coarse, ssa, ..) = extract_all_summaries_from_bytes(
        program.as_bytes(),
        Path::new(&format!("palette.{ext}")),
        &Config::default(),
        None,
    )
    .unwrap();
    let f = coarse.iter().find(|f| f.name == "palette").unwrap();
    assert_eq!(f.param_count, arity);
    let s = &ssa.iter().find(|(k, _)| k.name == "palette").unwrap().1;
    (
        f.propagating_params.clone(),
        s.param_to_return.iter().map(|(i, _)| *i).collect(),
    )
}

fn main() {
    let columns: Vec<_> = (1..=255u8).filter(|c| c.count_ones() == 4).collect();
    let decode = |bits: u8| {
        columns
            .iter()
            .enumerate()
            .filter_map(|(i, c)| (c & !bits == 0).then_some(i))
            .collect::<Vec<_>>()
    };
    assert_eq!(columns.len(), 70);
    for ext in ["py", "js"] {
        let mut coarse = 0;
        let mut ssa = 0;
        let mut pooled = 0;
        let mut bindings = String::new();
        // Give every logical input a fixed subset of the eight probe
        // inputs before choosing a return. Only dependency is preserved.
        for (i, &column) in columns.iter().enumerate() {
            let expression = (0..8)
                .filter(|j| column & (1 << j) != 0)
                .map(|j| format!("a{j}"))
                .collect::<Vec<_>>()
                .join(" + ");
            if ext == "py" {
                bindings.push_str(&format!("    v{i} = {expression}\n"));
            } else {
                bindings.push_str(&format!("    const v{i} = {expression};\n"));
            }
        }
        for i in 0..columns.len() {
            let (original, selected) = read_summary(ext, columns.len(), "", &format!("a{i}"));
            coarse += usize::from(original == [i]);
            ssa += usize::from(selected == [i]);
            let (_, positions) = read_summary(ext, 8, &bindings, &format!("v{i}"));
            let observed = positions.iter().fold(0, |m, &j| m | (1 << j));
            pooled += usize::from(decode(observed) == [i]);
        }
        println!(
            "{ext} exact singleton sets out of 70: coarse {coarse}, SSA {ssa}, pooled SSA {pooled}"
        );
    }
    // Algebra only, intentionally stress the assumption of sparsity.
    let mut histogram = std::collections::BTreeMap::new();
    for i in 0..columns.len() {
        for j in 0..i {
            let candidates = decode(columns[i] | columns[j]);
            assert!(candidates.contains(&i) && candidates.contains(&j));
            *histogram.entry(candidates.len()).or_insert(0) += 1;
        }
    }
    println!("Two contributors, modeled candidate count -> pairs: {histogram:?}");
}
