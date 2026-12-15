#![cfg(not(feature = "dynamic"))]

mod common;

use common::test_config;
use nyx_scanner::{labels::Cap, utils::config::AnalysisMode};
use std::collections::BTreeSet;

#[test]
fn react_effect_setters_update_only_their_own_state() {
    const IMPORT: &str = "import {useState, useEffect} from 'react';";
    const WRITE: &str = "const text = window.location.hash; write(text);";
    let cases = [
        ("direct", IMPORT, WRITE, "value", true),
        (
            "namespace",
            "import * as UI from 'react';",
            "write(window.location.hash);",
            "value",
            true,
        ),
        ("default", "import UI from 'react';", WRITE, "value", true),
        (
            "alias",
            "import {useState as cell, useEffect as effect} from 'react';",
            WRITE,
            "value",
            true,
        ),
        (
            "mixed",
            IMPORT,
            "if (window.name) { const text = window.location.hash; write(text); } else { write('fixed'); }",
            "value",
            true,
        ),
        (
            "last_input",
            IMPORT,
            "write('fixed'); const text = window.location.hash; write(text);",
            "value",
            true,
        ),
        (
            "last_fixed",
            IMPORT,
            "const text = window.location.hash; write(text); write('fixed');",
            "value",
            false,
        ),
        ("fixed", IMPORT, "write('fixed');", "value", false),
        (
            "sanitized",
            IMPORT,
            "const cleaned = DOMPurify.sanitize(window.location.hash); write(cleaned);",
            "value",
            false,
        ),
        ("other_cell", IMPORT, WRITE, "other", false),
        (
            "other_module",
            "import {useState, useEffect} from 'other-hooks';",
            WRITE,
            "value",
            false,
        ),
        (
            "other_effect",
            "import {useState} from 'react'; import {useEffect} from 'other-hooks';",
            WRITE,
            "value",
            false,
        ),
        (
            "shadow_setter",
            IMPORT,
            "{ const write = console.log; const text = window.location.hash; write(text); }",
            "value",
            false,
        ),
        ("shadow_hook", IMPORT, WRITE, "value", false),
        (
            "shadow_global",
            IMPORT,
            "const window = { location: { hash: 'fixed' } }; write(window.location.hash);",
            "value",
            false,
        ),
        (
            "record",
            IMPORT,
            "const record = { changed: window.location.hash, title: 'fixed' }; write(record);",
            "value.title",
            false,
        ),
        (
            "callback",
            IMPORT,
            "write(() => { console.log(window.location.hash); return 'fixed'; });",
            "value",
            false,
        ),
        (
            "uninvoked",
            IMPORT,
            "function unused() { const text = window.location.hash; write(text); }",
            "value",
            false,
        ),
        ("sibling", IMPORT, "write('fixed');", "value", false),
        ("initial", IMPORT, "write('fixed');", "input", true),
    ];
    let dir = tempfile::tempdir().unwrap();
    let mut expected = BTreeSet::new();
    for (name, imports, update, output, found) in cases {
        let (state, effect) = match name {
            "namespace" | "default" => ("UI.useState", "UI.useEffect"),
            "alias" => ("cell", "effect"),
            _ => ("useState", "useEffect"),
        };
        let shadow = if name == "shadow_hook" {
            "const useState = localHook;"
        } else {
            ""
        };
        let sibling = if name == "sibling" {
            "function Other() { const [value, write] = useState(''); useEffect(() => { const text = window.location.hash; write(text); }, []); return value; }"
        } else {
            ""
        };
        let source = format!(
            r#"{imports}
export function Preview() {{
    {shadow}
    const [value, write] = {state}('');
    const [other, writeOther] = {state}('');
    {effect}(() => {{ {update} }}, []);
    const input = window.location.hash;
    return <section dangerouslySetInnerHTML={{{{__html: {output}}}}} />;
}}
{sibling}"#
        );
        let file = format!("{name}.tsx");
        if found {
            expected.insert((file.clone(), if name == "initial" { 7 } else { 6 }, 8));
        }
        std::fs::write(dir.path().join(file), source).unwrap();
    }
    let findings =
        nyx_scanner::scan_no_index(dir.path(), &test_config(AnalysisMode::Full)).unwrap();
    let actual = findings
        .iter()
        .filter_map(|finding| {
            let evidence = finding.evidence.as_ref()?;
            if evidence.sink_caps & Cap::HTML_ESCAPE.bits() == 0 {
                return None;
            }
            let file = std::path::Path::new(&finding.path).file_name()?.to_str()?;
            Some((
                file.to_owned(),
                evidence.source.as_ref()?.line,
                finding.line,
            ))
        })
        .collect::<BTreeSet<_>>();
    assert_eq!(actual, expected);
}

#[test]
fn registered_effects_publish_the_last_reachable_write() {
    const IMPORTS: &str =
        "import React, {useState, useEffect} from 'react'; import DOMPurify from 'dompurify';";
    const RAW: &str = "write(window.location.hash);";
    const FIXED: &str = "write('fixed');";
    let setup = "const [value, write] = useState('');";
    let effect = |body: &str| format!("useEffect(() => {{ {body} }}, []);");
    let cases = [
        (
            "raw_binding",
            effect(
                "const text =\n      window.location.hash; { const text = 'fixed'; observe(text); } write(text);",
            ),
            true,
        ),
        (
            "fixed_binding",
            effect(
                "const text = 'fixed'; { const text = window.location.hash; observe(text); } write(text);",
            ),
            false,
        ),
        (
            "registered",
            format!("const load = () => {{ {RAW} }}; useEffect(load, []);"),
            true,
        ),
        (
            "nested",
            format!("function unused() {{ {} }}", effect(RAW)),
            false,
        ),
        (
            "other_callback",
            format!(
                "const load = () => {{ {RAW} }}; {{ const load = () => {{}}; useEffect(load, []); }}"
            ),
            false,
        ),
        (
            "reassigned",
            format!("function load() {{ {RAW} }} load = () => {{}}; useEffect(load, []);"),
            false,
        ),
        (
            "never_registered",
            format!("if (false) {{ {} }}", effect(RAW)),
            false,
        ),
        (
            "unreachable_write",
            effect(&format!("if (false) {{ {RAW} }}")),
            false,
        ),
        (
            "early_return",
            effect(&format!("{RAW} if (flag) return; {FIXED}")),
            true,
        ),
        (
            "last_effect_fixed",
            format!("{}\n{}", effect(RAW), effect(FIXED)),
            false,
        ),
        (
            "wrapped",
            effect("write((window.location.hash as string)!);"),
            true,
        ),
        (
            "always_fixed",
            effect(&format!("{RAW} if (true) {{ {FIXED} }}")),
            false,
        ),
        (
            "after_guard",
            format!("if (!flag) return null; {} {}", effect(RAW), effect(FIXED)),
            false,
        ),
        (
            "same_deps",
            format!(
                "useEffect(() => {{ {RAW} }}, [flag]); useEffect(() => {{ {FIXED} }}, [flag]);"
            ),
            false,
        ),
        (
            "template_live",
            effect("const text = `${true ? window.location.hash : 'fixed'}`; write(text);"),
            true,
        ),
        (
            "template_dead",
            effect("const text = `${false ? window.location.hash : 'fixed'}`; write(text);"),
            false,
        ),
        (
            "template_shadow",
            effect("const window = local; const text = `${window.location.hash}`; write(text);"),
            false,
        ),
        (
            "coerced_shadow",
            effect("const window = local; const text = String(window.location.hash); write(text);"),
            false,
        ),
        (
            "escaped_shadow",
            effect(r"{ const w\u0072ite = observe; write(window.location.hash); }"),
            false,
        ),
        (
            "last_effect_raw",
            format!("{}\n{}", effect(FIXED), effect(RAW)),
            true,
        ),
        (
            "maybe_fixed",
            format!(
                "{}\n{}",
                effect(RAW),
                effect(&format!("if (flag) {{ {FIXED} }}"))
            ),
            true,
        ),
        (
            "different_schedule",
            format!("useEffect(() => {{ {RAW} }}, [flag]);\n{}", effect(FIXED)),
            true,
        ),
        (
            "mixed_import",
            format!("React.useEffect(() => {{ {RAW} }}, []);"),
            true,
        ),
        (
            "mutated_import",
            format!("React.useEffect = other; React.useEffect(() => {{ {RAW} }}, []);"),
            false,
        ),
        (
            "unchanged_update",
            effect(&format!("{RAW} write(previous => previous);")),
            true,
        ),
        (
            "literal_replacement",
            effect(&format!("{RAW} write(null);")),
            false,
        ),
        (
            "call_replacement",
            effect(&format!(
                "{RAW} write(DOMPurify.sanitize(window.location.hash));"
            )),
            false,
        ),
        (
            "member_replacement",
            effect(&format!("{RAW} write(flag.title);")),
            false,
        ),
        (
            "later_effect_call",
            format!(
                "{}\n{}",
                effect(RAW),
                effect("write(DOMPurify.sanitize(window.location.hash));")
            ),
            false,
        ),
        (
            "changed_update",
            effect(&format!(
                "{RAW} write(previous => DOMPurify.sanitize(previous));"
            )),
            false,
        ),
        (
            "typed_unchanged_update",
            effect(&format!(
                "{RAW} write(function (previous: string) {{ return previous; }});"
            )),
            true,
        ),
        (
            "allowlist_guard",
            effect("const text = window.location.hash; if (ALLOWED.has(text)) write(text);"),
            false,
        ),
        (
            "pattern_guard",
            effect(
                "const text = window.location.hash; if (!/^#[a-z]+$/.test(text)) return; write(text);",
            ),
            false,
        ),
        (
            "presence_guard",
            effect("const text = window.location.hash; if (text) write(text);"),
            true,
        ),
        (
            "validator_guard",
            effect("const text = window.location.hash; if (isValidAnchor(text)) write(text);"),
            false,
        ),
        (
            "rejected_by_allowlist",
            effect("const text = window.location.hash; if (!ALLOWED.has(text)) write(text);"),
            true,
        ),
        (
            "allowlist_skips",
            effect(
                "const text = window.location.hash; if (ALLOWED.has(text)) return; write(text);",
            ),
            true,
        ),
        (
            "prefix_guard",
            effect("const text = window.location.hash; if (text.startsWith('#')) write(text);"),
            true,
        ),
        (
            "changed_guard",
            effect("const text = window.location.hash; if (text !== flag.current) write(text);"),
            true,
        ),
        (
            "other_operand_guard",
            effect(
                "const label = flag.label; const text = window.location.hash; if (ALLOWED.has(label)) write(label + text);",
            ),
            true,
        ),
        (
            "appending_update",
            effect(&format!("{RAW} write(previous => previous + '!');")),
            true,
        ),
        (
            "declared_unchanged_update",
            effect(&format!(
                "function keep(previous) {{ return previous; }} {RAW} write(keep);"
            )),
            true,
        ),
        (
            "declared_changed_update",
            effect(&format!(
                "function clean(previous) {{ return DOMPurify.sanitize(previous); }} {RAW} write(clean);"
            )),
            false,
        ),
        (
            "second_source_unchecked",
            effect(
                "const text = window.location.hash; const other = window.location.search; if (ALLOWED.has(other)) write(other + text);",
            ),
            true,
        ),
        (
            "both_sources_checked",
            effect(
                "const text = window.location.hash; const other = window.location.search; if (ALLOWED.has(text) && ALLOWED.has(other)) write(`${text}${other}`);",
            ),
            false,
        ),
        (
            "value_not_first_argument",
            effect(
                "const text = window.location.hash; if (isAuthorized(flag.user, text)) write(text);",
            ),
            true,
        ),
        (
            "value_inside_callback",
            effect(
                "const text = window.location.hash; if (flag.items.some((item) => ALLOWED.has(item) && text)) write(text);",
            ),
            true,
        ),
        (
            "derived_value_validated",
            effect(
                "const text = window.location.hash; if (isValidAnchor(text.toLowerCase())) write(text);",
            ),
            false,
        ),
        (
            "allowlisted_arm",
            effect("const text = window.location.hash; write(ALLOWED.has(text) ? text : '#top');"),
            false,
        ),
        (
            "rejected_arm",
            effect("const text = window.location.hash; write(ALLOWED.has(text) ? '#top' : text);"),
            true,
        ),
        (
            "fallback_update",
            effect(&format!("{RAW} write(previous => previous || '#top');")),
            true,
        ),
        (
            "trimmed_update",
            effect(&format!("{RAW} write(previous => previous.trim());")),
            true,
        ),
    ];
    let dir = tempfile::tempdir().unwrap();
    let mut expected = BTreeSet::new();
    for (name, update, found) in cases {
        let path = format!("{name}.tsx");
        let code = format!(
            "{IMPORTS}\nexport function Preview(flag) {{\n  {setup}\n  {update}\n  return <section dangerouslySetInnerHTML={{{{__html: value}}}} />;\n}}"
        );
        if found {
            let before = &code[..code.find("window.location.hash").unwrap()];
            let line = before.bytes().filter(|&b| b == b'\n').count() as u32 + 1;
            let col = before.rsplit('\n').next().unwrap().len() as u32 + 1;
            expected.insert((path.clone(), line, col));
        }
        std::fs::write(dir.path().join(path), code).unwrap();
    }
    let findings =
        nyx_scanner::scan_no_index(dir.path(), &test_config(AnalysisMode::Full)).unwrap();
    let mut actual = BTreeSet::new();
    for f in findings {
        let Some(ev) = f
            .evidence
            .filter(|e| e.sink_caps & Cap::HTML_ESCAPE.bits() != 0)
        else {
            continue;
        };
        let origin = ev.source.unwrap();
        let start = &ev.flow_steps[0];
        assert_eq!((start.line, start.col), (origin.line, origin.col));
        let file = std::path::Path::new(&f.path)
            .file_name()
            .unwrap()
            .to_str()
            .unwrap();
        actual.insert((file.to_owned(), origin.line, origin.col));
    }
    assert_eq!(actual, expected);
}

#[test]
fn render_reads_its_lexical_state_after_an_inner_binding() {
    let dir = tempfile::tempdir().unwrap();
    for (file, render) in [
        (
            "inside",
            "{ const value = 'fixed'; return <div dangerouslySetInnerHTML={{__html: value}} />; }",
        ),
        (
            "outside",
            "{ const value = 'fixed'; observe(value); } return <div dangerouslySetInnerHTML={{__html: value}} />;",
        ),
    ] {
        std::fs::write(dir.path().join(format!("{file}.tsx")), format!("import {{ useState, useEffect }} from 'react';\nexport function Card() {{\n  const [value, update] = useState('');\n  useEffect(() => {{ update(window.location.search); }}, []);\n  {render}\n}}")).unwrap();
    }
    let found = nyx_scanner::scan_no_index(dir.path(), &test_config(AnalysisMode::Full)).unwrap();
    let html: Vec<_> = found
        .iter()
        .filter_map(|d| {
            d.evidence
                .as_ref()
                .filter(|e| e.sink_caps & Cap::HTML_ESCAPE.bits() != 0)
        })
        .collect();
    assert_eq!(html.len(), 1);
    let source = html[0].source.as_ref().unwrap();
    assert!(source.path.ends_with("outside.tsx"));
    assert_eq!((source.line, source.col), (4, 28));
    assert_eq!(html[0].flow_steps[1].variable.as_deref(), Some("value"));
}
