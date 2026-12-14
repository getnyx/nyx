mod common;

use std::collections::BTreeSet;

use common::scan_fixture_dir;
use nyx_scanner::utils::config::AnalysisMode;

#[test]
fn rust_xpath_uses_only_the_expression_slot_of_recognized_apis() {
    let inputs = [
        (
            "compiles",
            "let factory = sxd_xpath::Factory::new(); let _ = factory.build(&input);",
            true,
        ),
        (
            "compiles_in_condition",
            "use sxd_xpath::Factory as Compiler; let factory = Compiler::default(); if let Ok(Some(_q)) = factory.build(&input) {}",
            true,
        ),
        (
            "nested_compiles",
            "let _ = consume(sxd_xpath::Factory::new().build(&input));",
            true,
        ),
        (
            "evaluates",
            "use sxd_xpath::evaluate_xpath as evaluate; let _ = evaluate(&doc, &input);",
            true,
        ),
        (
            "captures_format_operand",
            r#"let _ = sxd_xpath::evaluate_xpath(&doc, &format!("{input}"));"#,
            true,
        ),
        (
            "document_only",
            r#"let pkg = sxd_document::parser::parse(&input).expect("XML"); let _ = sxd_xpath::evaluate_xpath(&pkg.as_document(), "/catalog");"#,
            false,
        ),
        (
            "unrelated_builder",
            "let factory = local::Factory::new(); let _ = factory.build(&input);",
            false,
        ),
        (
            "shadowed_package",
            "mod sxd_xpath { pub struct Factory; } let _ = sxd_xpath::evaluate_xpath(&doc, &input);",
            false,
        ),
    ];
    let dir = tempfile::tempdir().unwrap();
    let mut expected = BTreeSet::new();
    for (name, body, detected) in inputs {
        let file = format!("{name}.rs");
        let code = format!(
            "fn view(request: &local::WebRequest, doc: sxd_document::dom::Document<'_>) -> local::Reply {{\nlet input = request.param(\"query\");\n{body}\nlocal::Reply::done()\n}}"
        );
        std::fs::write(dir.path().join(&file), code).unwrap();
        if detected {
            expected.insert(file);
        }
    }
    let actual: BTreeSet<_> = scan_fixture_dir(dir.path(), AnalysisMode::Full)
        .into_iter()
        .filter(|diagnostic| diagnostic.id.starts_with("taint-xpath-injection"))
        .map(|diagnostic| {
            std::path::Path::new(&diagnostic.path)
                .file_name()
                .unwrap()
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    assert_eq!(actual, expected);
}
