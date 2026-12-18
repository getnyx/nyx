use nyx_scanner::ast::run_rules_on_bytes;
use nyx_scanner::commands::scan::Diag;
use nyx_scanner::utils::config::{Config, PerformanceMode};
use std::path::Path;

fn growth(source: &str) -> Vec<Diag> {
    let mut cfg = Config::default();
    cfg.advisory.performance = PerformanceMode::Full;
    run_rules_on_bytes(source.as_bytes(), Path::new("lib.rs"), &cfg, None, None)
        .unwrap()
        .into_iter()
        .filter(|d| d.id == "perf.rust.growing_concatenation")
        .collect()
}

fn join(body: &str) -> String {
    format!(
        "fn join(parts: &[&str]) -> String {{
    let mut out = String::new();
    for part in parts {{
        {body}
    }}
    out
}}"
    )
}

#[test]
fn copying_the_entire_prefix_keeps_the_loop_and_assignment_as_evidence() {
    for update in [
        r#"out = format!("{}{}", out, part);"#,
        r#"out = format!("{}{}\n", &out, part);"#,
        r#"out = format!("{out}{part}");"#,
        r#"out = format!("{prefix}[{part}]", prefix = out);"#,
        r#"out = std::format!("{out}:{}", part,);"#,
        r#"out = format!("{}!", out);"#,
        r#"out = out.clone() + part;"#,
        r#"out = out.clone() + part + ",";"#,
        r#"if !part.is_empty() { out = format!("{out}{part}"); }"#,
        r#"out = out.clone() + "!";"#,
    ] {
        let hits = growth(&join(update));
        assert_eq!(hits.len(), 1, "{update}: {hits:?}");
        let evidence = hits[0]
            .evidence
            .as_ref()
            .unwrap()
            .performance
            .as_deref()
            .unwrap();
        assert_eq!(evidence.loop_span.line, 3);
        assert_eq!(evidence.operation_span.line, 4);
        assert_eq!(evidence.iteration_bound.as_deref(), Some("len(parts)"));
        assert_eq!(evidence.work_bound.as_deref(), Some("len(parts)"));
        assert_eq!(evidence.work_unit.as_deref(), Some("rebuilds"));
        assert!(evidence.operation.contains("out"));
        assert!(evidence.suggestion.contains("push_str"));
    }
}

#[test]
fn an_owned_buffer_and_formatting_scalars_can_grow() {
    for code in [
        r#"fn build(parts: Vec<String>) -> String {
    let mut text = String::with_capacity(parts.len());
    for part in parts { text = text.clone() + &part; }
    text
}"#,
        r#"fn build(count: usize) -> String {
    let mut text = std::string::String::new();
    for i in 0..count { text = format!("{text},{i:04}"); }
    text
}"#,
        r#"fn build(values: &[u32]) -> String {
    let mut text = String::new();
    for n in values { text = format!("{}{:03}", text, n); }
    text
}"#,
    ] {
        assert_eq!(growth(code).len(), 1, "{code}");
    }
}

#[test]
fn an_indexed_string_slice_can_be_copied_into_a_loop_carried_prefix() {
    for update in [
        r#"out = format!("{}{}", out, parts[i]);"#,
        r#"out = out.clone() + parts[i];"#,
    ] {
        let source = format!(
            "fn build(parts: &[&str]) -> String {{
    let mut out = String::new();
    let mut i = 0;
    while i < parts.len() {{ {update} i += 1; }}
    out
}}"
        );
        assert_eq!(growth(&source).len(), 1, "{update}");
        for invalid in [
            source.replace("&[&str]", "&[Custom]"),
            source.replace("parts[i]", "parts[side_effect()]"),
            source.replace("i = 0", "i = custom_index()"),
            source.replace("parts[i]", "parts[i..]"),
        ] {
            assert!(growth(&invalid).is_empty(), "{invalid}");
        }
    }
}

#[test]
fn efficient_updates_and_non_growing_formats_are_quiet() {
    for body in [
        "out.push_str(part);",
        "out += part;",
        "out = out + part;",
        r#"write!(&mut out, "{part}").unwrap();"#,
        r#"out = out.clone() + "";"#,
        r#"out = format!("{out}");"#,
        r#"out = format!("{out}\
                     ");"#,
        r#"out = format!("{}{}", out, "");"#,
        r#"out = format!("{out:.0}{part}");"#,
        r#"out = format!("{out:03}{part}");"#,
        r#"out = format!("{{out}}{part}");"#,
        r#"out = format!("{out}{part}", out = part);"#,
        r#"out = format!("{prefix}{part}", prefix = part);"#,
        r#"out = format!("{prefix}{prefix}", prefix = out);"#,
        r#"out = format!("{}{}", part, out);"#,
        r#"out = format!("{out}{out}");"#,
        r#"out = format!("{}{}", out, make_part());"#,
        r#"out = format!("{out}{part}"); break;"#,
        r#"consume(out = format!("{out}{part}"));"#,
        r#"let result = out.clone() + part;"#,
        r#"let later = || { out = format!("{out}{part}"); };"#,
    ] {
        assert!(growth(&join(body)).is_empty(), "{body}");
    }
}

#[test]
fn shadowing_resets_and_escapes_break_the_accumulation_proof() {
    for other in [
        "let mut out = String::new();",
        "let part = custom();",
        "let (part, _) = custom();",
        "out.clear();",
        "out = String::new();",
        "save(&out);",
        "let ptr = out.as_ptr();",
        "let reset = || out.clear();",
        "let alias = &mut out;",
        "reset!(out);",
    ] {
        let code = join(&format!(r#"{other} out = format!("{{}}{{}}", out, part);"#));
        assert!(growth(&code).is_empty(), "{other}");
    }
    let code = join("out = out.clone() + part; out.clear();");
    assert!(growth(&code).is_empty());
    let code = join("out = out.clone() + part;").replace("for part", "save(&mut out); for part");
    assert!(growth(&code).is_empty());
}

#[test]
fn shadowed_macros_and_nonstandard_string_operations_are_quiet() {
    let format = join(r#"out = format!("{out}{part}");"#);
    let clone = join("out = out.clone() + part;");
    for code in [
        format!("macro_rules! format {{ ($s:expr) => {{ String::new() }} }}\n{format}"),
        format!("use other::format;\n{format}"),
        format!("struct String;\n{clone}"),
        format!("trait Other {{ fn clone(self) -> String; }}\n{clone}"),
        clone.replace("&[&str]", "&[Custom]"),
        format.replace("&[&str]", "&[Custom]"),
        clone.replace("for part in parts", "for part in parts.iter().map(convert)"),
    ] {
        assert!(growth(&code).is_empty(), "{code}");
    }
}

#[test]
fn reverse_traversal_can_charge_for_rebuilding_without_guessing_iteration_count() {
    let source = r#"fn reverse(parts: &[&str]) -> String {
    let mut i = parts.len();
    let mut text = String::new();
    while i > 0 {
        i -= 1;
        text = format!("{}{}", text, parts[i]);
    }
    text
}"#;
    let findings = growth(source);
    assert_eq!(findings.len(), 1);
    let work = findings[0]
        .evidence
        .as_ref()
        .unwrap()
        .performance
        .as_ref()
        .unwrap();
    assert!(work.work_bound.is_none());
    assert!(growth(&source.replace("i -= 1;", "i -= 1; text = String::new();")).is_empty());
}
