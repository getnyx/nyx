mod common;

use common::scan_fixture_dir;
use nyx_scanner::utils::config::AnalysisMode;
use std::collections::BTreeSet;

#[test]
fn handler_signatures_classify_request_accessors() {
    let fixtures = [
        (
            "returned",
            "fn handle(r: &local::WebRequest) -> local::Reply",
            "r.param(\"note\")",
            true,
        ),
        (
            "argument",
            "fn handle(r: &local::WebRequest, reply: &mut local::WebResponse)",
            "r.param(\"note\")",
            true,
        ),
        (
            "trait_return",
            "fn handle(r: &local::WebRequest) -> impl local::Responder",
            "r.param(\"note\")",
            true,
        ),
        (
            "route",
            "#[actix_web::get(\"/notes\")]\nfn handle(r: &local::WebRequest)",
            "r.param(\"note\")",
            true,
        ),
        (
            "client_annotation",
            "#[reqwest_compat::get(\"/notes\")]\nfn fetch(r: &local::WebRequest)",
            "r.param(\"note\")",
            false,
        ),
        (
            "aliased_client_module",
            "use reqwest as client; use client::blocking::Request as ApiRequest;\nfn handle(r: &ApiRequest) -> local::Reply",
            "r.param(\"note\")",
            false,
        ),
        (
            "imported_route",
            "use actix_web::get as read_page;\n#[read_page(\"/notes\")]\nfn handle(r: &local::WebRequest)",
            "r.param(\"note\")",
            true,
        ),
        (
            "outbound",
            "use reqwest::Request as WebRequest;\nfn handle(r: &WebRequest) -> local::Reply",
            "r.param(\"note\")",
            false,
        ),
        (
            "client_response",
            "use reqwest::Response as Out;\nfn convert(r: &local::WebRequest) -> Out",
            "r.param(\"note\")",
            false,
        ),
        (
            "unrelated",
            "fn persist(r: &local::WebRequest) -> local::Entry",
            "r.param(\"note\")",
            false,
        ),
        (
            "builder",
            "fn handle(r: &local::RequestBuilder) -> local::Reply",
            "r.param(\"note\")",
            false,
        ),
        (
            "field",
            "fn handle(r: &local::WebRequest) -> local::Reply",
            "r.notes.clone()",
            false,
        ),
    ];
    let directory = tempfile::tempdir().unwrap();
    let mut expected = BTreeSet::new();
    for (name, signature, value, inbound) in fixtures {
        let file = format!("{name}.rs");
        let code =
            format!("{signature} {{ let path = {value}; std::fs::read(path); unimplemented!() }}");
        std::fs::write(directory.path().join(&file), code).unwrap();
        if inbound {
            expected.insert(file);
        }
    }
    let actual = scan_fixture_dir(directory.path(), AnalysisMode::Full)
        .into_iter()
        .filter(|d| d.id.starts_with("taint-unsanitised-flow"))
        .map(|d| {
            std::path::Path::new(&d.path)
                .file_name()
                .unwrap()
                .to_str()
                .unwrap()
                .to_owned()
        })
        .collect::<BTreeSet<_>>();
    assert_eq!(actual, expected);
}

#[test]
fn formatted_paths_require_a_fixed_directory_and_a_checked_string() {
    // The charset permits a parent component. Checking its lexical value
    // exercises the path interpretation without performing a filesystem read.
    assert_eq!(
        std::path::Path::new("/srv/notes/..")
            .components()
            .next_back(),
        Some(std::path::Component::ParentDir)
    );
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("wire.rs"),
        r#"
        pub struct PageRequest;
        pub struct PageResponse;
        impl PageRequest {
            pub fn param(&self, name: &str) -> String { name.to_owned() }
        }
        pub struct TokenRequest;
        pub struct Token(String);
        impl Token {
            pub fn as_str(&self) -> &str { "/srv/guide" }
            pub fn contains(&self, _: impl ToString) -> bool { false }
        }
        impl std::fmt::Display for Token {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { f.write_str(&self.0) }
        }
        impl TokenRequest {
            pub fn param(&self, _: &str) -> Token { unimplemented!() }
        }"#,
    )
    .unwrap();
    let code = r#"
        pub fn handle(r: &super::wire::PageRequest) -> super::wire::PageResponse {
            let location = r.param("shelf");
            let page = r.param("page");
            let shelves = ["/srv/guide", "/opt/notes"];
            if !shelves.contains(&location.as_str()) { return unimplemented!(); }
            if page.contains("..") || page.contains('/') || page.contains('\\') { return unimplemented!(); }
            let path = format!("{}/{}", location, page);
            std::fs::read_to_string(&path);
            unimplemented!()
        }"#;
    let directory_guard =
        r#"if !shelves.contains(&location.as_str()) { return unimplemented!(); }"#;
    let cases = [
        ("checked", code.to_owned(), false),
        (
            "wrong_leaf",
            code.replace("page.contains(\"..\")", "location.contains(\"..\")"),
            true,
        ),
        (
            "transformed_leaf",
            code.replace(
                "page.contains(\"..\")",
                "page.trim_matches('.').contains(\"..\")",
            ),
            true,
        ),
        (
            "custom_contains",
            format!("use support::DirectoryFilter;\n{code}"),
            true,
        ),
        (
            "conditional_return",
            code.replace(
                "return unimplemented!(); }",
                "if enabled() { return unimplemented!(); } }",
            ),
            true,
        ),
        (
            "dotted_leaf",
            r#"
            pub fn handle(r: &super::wire::PageRequest) -> super::wire::PageResponse {
                let page = r.param("page");
                let root = "/srv/notes";
                let valid = page.chars().all(|c| c.is_alphanumeric() || c == '.');
                if !valid || page.is_empty() { return unimplemented!(); }
                let path = format!("{}/{}", root, page);
                std::fs::read_to_string(path);
                unimplemented!()
            }"#
            .to_owned(),
            true,
        ),
        (
            "unknown_display",
            code.replace("PageRequest", "TokenRequest"),
            true,
        ),
        ("missing_guard", code.replace(directory_guard, ""), true),
        (
            "wrong_root",
            code.replace("location.as_str()", "page.as_str()"),
            true,
        ),
        (
            "rebound_root",
            code.replace(
                directory_guard,
                &format!("{directory_guard} let location = r.param(\"alternative\");"),
            ),
            true,
        ),
        (
            "conditional_guard",
            code.replace(
                directory_guard,
                &format!("if enabled() {{ {directory_guard} }}"),
            ),
            true,
        ),
        (
            "unchecked_leaf",
            code.replace(r#"page.contains("..") || "#, ""),
            true,
        ),
        (
            "traversing_root",
            code.replace("/srv/guide", "/srv/../guide"),
            true,
        ),
        (
            "directory_operation",
            code.replace(
                "let location = r.param(\"shelf\");",
                "let location = \"/srv/guide\";",
            )
            .replace("page.contains(\"..\") || ", "")
            .replace("std::fs::read_to_string", "std::fs::remove_dir_all"),
            true,
        ),
    ];
    let mut expected = BTreeSet::new();
    for (name, body, reports) in cases {
        let file = format!("{name}.rs");
        std::fs::write(dir.path().join(&file), body).unwrap();
        if reports {
            expected.insert(file);
        }
    }
    let actual = scan_fixture_dir(dir.path(), AnalysisMode::Full)
        .into_iter()
        .filter(|d| d.id.starts_with("taint-unsanitised-flow"))
        .map(|d| {
            std::path::Path::new(&d.path)
                .file_name()
                .unwrap()
                .to_str()
                .unwrap()
                .to_owned()
        })
        .collect::<BTreeSet<_>>();
    assert_eq!(actual, expected);
}

#[test]
fn inline_modules_resolve_their_own_request_aliases() {
    let dir = tempfile::tempdir().unwrap();
    for (name, ty, local) in [
        ("service", "crate::protocol::PageRequest", "Envelope"),
        ("client", "reqwest::blocking::Request", "OutboundRequest"),
        ("shadow", "reqwest::blocking::Request", "Request"),
    ] {
        let code = format!(
            "use hyper::Request; mod {name} {{ use {ty} as {local}; fn process(r: &{local}) -> crate::Reply {{ std::fs::read(r.url().path()); unimplemented!() }} }}"
        );
        std::fs::write(dir.path().join(format!("{name}.rs")), code).unwrap();
    }
    let findings = scan_fixture_dir(dir.path(), AnalysisMode::Full)
        .into_iter()
        .filter(|d| d.id.starts_with("taint-unsanitised-flow"))
        .collect::<Vec<_>>();
    assert!(!findings.is_empty());
    assert!(findings.iter().all(|d| d.path.ends_with("service.rs")));
}

#[test]
fn returned_sql_text_uses_the_request_operand() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path();
    std::fs::write(
        root.join("wire.rs"),
        r#"
        pub struct Presets;
        impl Presets { fn get(&self, _: &str) -> Option<&String> { None } }
        pub struct NoteRequest { pub term: String, tags: std::collections::HashMap<String, String>, presets: Presets }
        impl NoteRequest {
            pub fn param(&self, _: &str) -> String { self.term.clone() }
            pub fn cookie(&self, key: &str) -> String { self.tags.get(key).cloned().unwrap_or_default() }
            pub fn body_string(&self) -> String { self.term.len().to_string() }
            pub fn uri(&self, key: &str) -> String { self.presets.get(key).cloned().unwrap_or_default() }
            pub fn header(&self, _: &str) -> String { "sample".to_owned() }
            pub fn Param(&self, _: &str) -> String { String::new() }
        }
        pub struct NoteReply(String);
        impl NoteReply {
            pub fn new(body: &str) -> Self { Self(body.len().to_string()) }
            pub fn from(_: &str) -> Self { Self(String::new()) }
            pub fn ok(body: &str) -> Self { Self(body.to_owned()) }
        }
    "#,
    )
    .unwrap();
    let signature = "fn render(req: &super::wire::NoteRequest) -> super::wire::NoteReply";
    let read = r#"let needle = req.param("q");"#;
    let text = r#"let preview = format!("select title from notes where tag = '{}'", needle);"#;
    let reply = "super::wire::NoteReply::ok(&preview)";
    let cases = [
        (
            "project_getter",
            format!("let needle = req.uri(\"tag\");\n{text}\n{reply}"),
        ),
        (
            "field_lookup",
            format!("let needle = req.cookie(\"tag\");\n{text}\n{reply}"),
        ),
        (
            "field_length",
            format!("let needle = req.body_string();\n{text}\n{reply}"),
        ),
        (
            "response_length",
            format!("{read}\n{text}\nsuper::wire::NoteReply::new(&preview)"),
        ),
        (
            "discarded",
            format!("{read}\n{text}\nsuper::wire::NoteReply::from(&preview)"),
        ),
        (
            "constant_accessor",
            format!("let needle: String = req.header(\"q\");\n{text}\n{reply}"),
        ),
        (
            "nested_alias",
            format!(
                "{read}\nlet preview = format!(\"INSERT INTO archive (num) VALUES ((SELECT 1 AS {{}}))\", needle);\n{reply}"
            ),
        ),
        (
            "capture",
            format!(
                "{read}\nlet preview = format!(\"SELECT title FROM notes WHERE owner = ? AND tag = '{{needle}}';\");\n{reply}"
            ),
        ),
        (
            "inline",
            format!(
                "{read}\nreturn super::wire::NoteReply::ok(&format!(\"SELECT title FROM notes WHERE tag = '{{}}' /* selected */\", needle));"
            ),
        ),
        ("plain", format!("{read}\n{text}\n{reply}")),
        (
            "wrapped",
            format!(
                "{read}\n{text}\nsuper::wire::NoteReply::ok(&format!(\"Showing {{}}\", preview))"
            ),
        ),
        (
            "log",
            format!(
                "{read}\n{text}\nprintln!(\"{{}}\", preview); super::wire::NoteReply::ok(\"ok\")"
            ),
        ),
        (
            "executed",
            format!("{read}\n{text}\nsqlx::query(&preview); {reply}"),
        ),
        (
            "bound",
            format!(
                "{read}\nlet preview = format!(\"SELECT title FROM notes WHERE tag = ? [bound {{}}]\", needle);\n{reply}"
            ),
        ),
        (
            "comment",
            format!(
                "{read}\nlet preview = format!(\"SELECT title FROM notes WHERE id = 1 /* tag = {{}} */\", needle);\n{reply}"
            ),
        ),
        (
            "typed",
            format!("let needle = req.param(\"q\").parse::<u32>().unwrap();\n{text}\n{reply}"),
        ),
        (
            "allowed",
            format!(
                "{read}\nif ![\"one\", \"two\"].contains(&needle.as_str()) {{ return super::wire::NoteReply::ok(\"\"); }}\n{text}\n{reply}"
            ),
        ),
        (
            "case",
            format!("let needle: String = req.Param(\"q\");\n{text}\n{reply}"),
        ),
        ("fixed", format!("let needle = \"safe\";\n{text}\n{reply}")),
        (
            "argument",
            format!(
                "{read}\nlet preview = format!(\"SELECT title FROM notes WHERE tag = '{{}}'\", needle.len());\n{reply}"
            ),
        ),
        ("shadow", format!("{read}\n{text}\n{reply}")),
        ("unrelated", format!("{read}\n{text}\n{reply}")),
    ];
    for (name, body) in cases {
        let file = match name {
            "shadow" => format!(
                "macro_rules! format {{ ($($t:tt)*) => {{ String::new() }} }}\n{signature} {{\n{body}\n}}"
            ),
            "unrelated" => {
                format!("fn render(req: &Other) -> super::wire::NoteReply {{\n{body}\n}}")
            }
            _ => format!("{signature} {{\n{body}\n}}"),
        };
        std::fs::write(root.join(format!("{name}.rs")), file).unwrap();
    }
    let mut config = common::test_config(AnalysisMode::Full);
    config.scanner.verify = false;
    let diagnostics = nyx_scanner::scan_no_index(root, &config).unwrap();
    let mut found = Vec::new();
    for d in &diagnostics {
        if d.id != "rs.sql.request_text" {
            continue;
        }
        let evidence = d.evidence.as_ref().unwrap();
        assert_eq!(d.line, 3);
        assert_eq!(evidence.source.as_ref().unwrap().line, 2);
        assert_eq!(evidence.sink.as_ref().unwrap().kind, "construction");
        assert_eq!(evidence.sink_caps, 0);
        #[cfg(feature = "dynamic")]
        assert!(nyx_scanner::dynamic::spec::HarnessSpec::from_finding_opts(d, true).is_err());
        found.push(
            std::path::Path::new(&d.path)
                .file_stem()
                .unwrap()
                .to_str()
                .unwrap(),
        );
    }
    found.sort_unstable();
    assert_eq!(
        found,
        ["capture", "field_lookup", "inline", "plain", "wrapped"]
    );
    assert!(diagnostics.iter().any(|d| {
        d.path.ends_with("executed.rs")
            && d.id.starts_with("taint-unsanitised-flow")
            && d.evidence
                .as_ref()
                .is_some_and(|e| e.sink_caps & nyx_scanner::labels::Cap::SQL_QUERY.bits() != 0)
    }));
}

#[test]
fn html_text_requires_a_request_value_in_the_returned_body() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path();
    std::fs::write(
        root.join("web.rs"),
        r#"
pub struct InboxRequest { value: String }
impl InboxRequest {
    pub fn param(&self, _: &str) -> String { self.value.clone() }
    pub fn header(&self, _: &str) -> String { String::new() }
    pub fn cookie(&self, key: &str) -> String {
        if key.is_empty() { String::new() } else { self.value.clone() }
    }
    pub fn query(&self, _: &str) -> String {
        self.value.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;")
            .replace('"', "&quot;").replace('\'', "&#39;")
    }
}
pub struct PageResponse { pub status: u16, pub body: String }
impl PageResponse {
    pub fn ok(value: &str) -> Self { Self {status: 200,body: value.to_owned()} }
    pub fn empty(value: &str) -> Self { Self {status: 204,body: value.to_owned()} }
}
pub struct LabelResponse { pub body: &'static str, pub label: String }
impl LabelResponse {
    pub fn ok(value: &str) -> Self { Self {body: "ok",label: value.to_owned()} }
}
"#,
    )
    .unwrap();
    for (name, getter, template, ty, method) in [
        (
            "markup",
            "param",
            "<article><p>Hi {}</p></article>",
            "PageResponse",
            "ok",
        ),
        (
            "ordinary",
            "param",
            "Return value: {}",
            "PageResponse",
            "ok",
        ),
        ("literal", "header", "<div>{}</div>", "PageResponse", "ok"),
        ("some_path", "cookie", "<div>{}</div>", "PageResponse", "ok"),
        (
            "escaped",
            "query",
            "<div title=\\\"{}\\\">x</div>",
            "PageResponse",
            "ok",
        ),
        (
            "metadata",
            "param",
            "<strong>{}</strong>",
            "LabelResponse",
            "ok",
        ),
        ("empty", "param", "<p>{}</p>", "PageResponse", "empty"),
        (
            "encoded",
            "param",
            "&lt;div&gt;{}&lt;/div&gt;",
            "PageResponse",
            "ok",
        ),
    ] {
        let code = format!(
            "fn render(req: &super::web::InboxRequest) -> super::web::{ty} {{\nlet value = req.{getter}(\"note\");\nlet page = format!(\"{template}\",value);\nsuper::web::{ty}::{method}(&page)\n}}"
        );
        std::fs::write(root.join(format!("{name}.rs")), code).unwrap();
    }
    let markup = std::fs::read_to_string(root.join("markup.rs")).unwrap();
    std::fs::write(
        root.join("data.rs"),
        markup
            .replace("super::web::PageResponse", "Draft")
            .replace("InboxRequest)", "InboxRequest, _response: &super::web::PageResponse)")
            + "\nstruct Draft { body: String }\nimpl Draft { fn ok(body: &str) -> Self { Self { body: body.to_owned() } } }",
    ).unwrap();
    std::fs::write(
        root.join("generic.rs"),
        markup.replace("super::web::PageResponse", "LocalReply")
            .replace("fn render(", "fn render<LocalReply: super::service::Create>(")
            + "\nstruct LocalReply { body: String }\nimpl LocalReply { fn ok(body: &str) -> Self { Self { body: body.to_owned() } } }",
    ).unwrap();
    std::fs::write(
        root.join("service.rs"),
        "pub trait Create { fn ok(body: &str) -> Self; }",
    )
    .unwrap();
    std::fs::write(
        root.join("extension.rs"),
        markup
            .replace("super::web::InboxRequest", "actix_web::HttpRequest")
            .replace("let value =", "let value: String =")
            + r#"
trait Param { fn param(&self, key: &str) -> String; }
impl Param for actix_web::HttpRequest { fn param(&self, _: &str) -> String { "local".to_owned() } }
"#,
    )
    .unwrap();
    std::fs::write(
        root.join("forwarded.rs"),
        markup
            .replace("super::web::InboxRequest", "actix_web::HttpRequest")
            .replace("let value =", "let value: String =")
            .replace("req.param(", "req.header(")
            + r#"
trait Header { fn header(&self, key: &str) -> String; }
impl Header for actix_web::HttpRequest { fn header(&self, _: &str) -> String { self.query_string().to_owned() } }
"#,
    )
    .unwrap();
    std::fs::write(
        root.join("text.rs"),
        markup.replace("super::web::PageResponse", "TextResponse")
            + "\npub struct TextResponse { pub body: String }\nimpl TextResponse { fn ok(body: &str) -> Self { Self { body: body.to_owned() } } }",
    ).unwrap();
    std::fs::write(
        root.join("adapter.rs"),
        r#"impl axum::response::IntoResponse for super::text::TextResponse {
    fn into_response(self) -> axum::response::Response {
        axum::response::IntoResponse::into_response(self.body)
    }
}"#,
    )
    .unwrap();
    std::fs::write(root.join("inherited.rs"), &markup).unwrap();
    std::fs::write(root.join("conditional.rs"), &markup).unwrap();
    let local_macro = r#"macro_rules! format { ($($t:tt)*) => { String::new() } }"#;
    std::fs::write(root.join("names.inc"), local_macro).unwrap();
    std::fs::write(root.join("macros.rs"), local_macro).unwrap();
    std::fs::write(
        root.join("included.rs"),
        format!("include!(\"names.inc\");\n{markup}"),
    )
    .unwrap();
    std::fs::write(
        root.join("lib.rs"),
        r#"mod web;
mod markup;
mod included;
#[cfg_attr(all(), macro_use)] mod macros;
mod conditional;
macro_rules! format { ($($t:tt)*) => { String::new() } }
mod inherited;"#,
    )
    .unwrap();
    let mut config = common::test_config(AnalysisMode::Full);
    config.scanner.verify = false;
    let diagnostics = nyx_scanner::scan_no_index(root, &config).unwrap();
    // A modelled HTML sink on the same flow takes the finding over. A read
    // the project implements itself is request text unless it returns a
    // constant (`header`, the extension trait's `param`) or escapes it.
    let mut actual: Vec<_> = diagnostics
        .iter()
        .filter(|d| d.id == "rs.html.request_markup" || html_taint(d))
        .map(|d| {
            let evidence = d.evidence.as_ref().unwrap();
            (
                std::path::Path::new(&d.path)
                    .file_name()
                    .unwrap()
                    .to_str()
                    .unwrap(),
                evidence.source.as_ref().unwrap().line,
                d.line,
            )
        })
        .collect();
    actual.sort_unstable();
    assert_eq!(
        actual,
        [
            ("forwarded.rs", 2, 4),
            ("markup.rs", 2, 4),
            ("some_path.rs", 2, 4)
        ]
    );
}

#[test]
fn html_loop_escape_helpers_are_credited_only_when_every_character_is_handled() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path();
    std::fs::write(
        root.join("web.rs"),
        r#"
pub struct InboxRequest { value: String }
impl InboxRequest {
    pub fn param(&self, _: &str) -> String { self.value.clone() }
}
pub struct PageResponse { pub status: u16, pub body: String }
impl PageResponse {
    pub fn ok(value: &str) -> Self { Self {status: 200,body: value.to_owned()} }
}
"#,
    )
    .unwrap();
    let helper = |start: &str, lt: bool| {
        format!(
            r#"
fn entities(text: &str) -> String {{
    let mut out = {start};
    for c in text.chars() {{
        match c {{
            '&' => out.push_str("&amp;"),
            {lt}'>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }}
    }}
    out
}}
"#,
            lt = if lt {
                "'<' => out.push_str(\"&lt;\"),\n            "
            } else {
                ""
            }
        )
    };
    let full = helper("String::with_capacity(text.len())", true);
    let no_lt = helper("String::new()", false);
    let prefixed = helper("text.to_string()", true);
    // (file, helper, statements building `page`, reported)
    let cases: &[(&str, &str, &str, bool)] = &[
        (
            "text",
            &full,
            r#"let page = format!("<p>{}</p>", entities(&value));"#,
            false,
        ),
        (
            "attribute",
            &full,
            "let safe = entities(&value);\nlet page = format!(\"<td title=\\\"{}\\\">x</td>\", safe);",
            false,
        ),
        (
            "partial",
            &no_lt,
            r#"let page = format!("<p>{}</p>", entities(&value));"#,
            true,
        ),
        (
            "partial_bound",
            &no_lt,
            "let safe = entities(&value);\nlet page = format!(\"<p>{}</p>\", safe);",
            true,
        ),
        (
            "prefixed",
            &prefixed,
            r#"let page = format!("<p>{}</p>", entities(&value));"#,
            true,
        ),
        (
            "appended",
            &full,
            "let mut safe = entities(&value);\nsafe.push_str(&value);\nlet page = format!(\"<p>{}</p>\", safe);",
            true,
        ),
        (
            "shadowed_inline",
            &full,
            "let entities = |s: &str| s.to_uppercase();\nlet page = format!(\"<p>{}</p>\", entities(&value));",
            true,
        ),
        (
            "shadowed",
            &full,
            "let entities = |s: &str| s.to_uppercase();\nlet safe = entities(&value);\nlet page = format!(\"<p>{}</p>\", safe);",
            true,
        ),
    ];
    for (name, helper, build, _) in cases {
        std::fs::write(
            root.join(format!("{name}.rs")),
            format!(
                "fn render(req: &super::web::InboxRequest) -> super::web::PageResponse {{\nlet value = req.param(\"note\");\n{build}\nsuper::web::PageResponse::ok(&page)\n}}\n{helper}"
            ),
        )
        .unwrap();
    }
    let mut config = common::test_config(AnalysisMode::Full);
    config.scanner.verify = false;
    let diagnostics = nyx_scanner::scan_no_index(root, &config).unwrap();
    let mut actual: Vec<_> = diagnostics
        .iter()
        .filter(|d| html_taint(d))
        .map(|d| {
            std::path::Path::new(&d.path)
                .file_stem()
                .unwrap()
                .to_str()
                .unwrap()
                .to_owned()
        })
        .collect();
    actual.sort_unstable();
    let mut expected: Vec<_> = cases
        .iter()
        .filter(|(_, _, _, reported)| *reported)
        .map(|(name, _, _, _)| name.to_string())
        .collect();
    expected.sort_unstable();
    assert_eq!(actual, expected);
}

fn html_taint(d: &nyx_scanner::commands::scan::Diag) -> bool {
    d.id.starts_with("taint-unsanitised-flow")
        && d.evidence
            .as_ref()
            .is_some_and(|e| e.sink_caps & nyx_scanner::labels::Cap::HTML_ESCAPE.bits() != 0)
}

#[test]
fn returned_html_templates_report_every_markup_context() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path();
    std::fs::write(
        root.join("web.rs"),
        r#"
pub struct InboxRequest { value: String }
impl InboxRequest {
    pub fn param(&self, _: &str) -> String { self.value.clone() }
}
pub struct PageResponse { pub status: u16, pub body: String }
impl PageResponse {
    pub fn ok(value: &str) -> Self { Self {status: 200,body: value.to_owned()} }
}
pub fn escape(value: &str) -> String { value.replace('<', "&lt;") }
"#,
    )
    .unwrap();
    // (file, format arguments, reported rule ids)
    // The response constructor is a modelled HTML sink, so the taint
    // finding at the constructor replaces the construction finding.
    let markup: &[&str] = &["taint-unsanitised-flow"];
    let both: &[&str] = &["taint-unsanitised-flow", "rs.redirect.meta_refresh"];
    let none: &[&str] = &[];
    let cases: &[(&str, &str, &[&str])] = &[
        (
            "quoted_attribute",
            r#""<a href='{}'>open</a>", value"#,
            markup,
        ),
        (
            "unquoted_attribute",
            r#""<img alt=photo src={}>", value"#,
            markup,
        ),
        ("escaped_quotes", r#""<input value=\"{}\">", value"#, markup),
        (
            "event_handler",
            r#""<button onclick='save(\"{}\")'>Save</button>", value"#,
            markup,
        ),
        (
            "script",
            r#""<script>const draft = \"{}\";</script>", value"#,
            markup,
        ),
        (
            "style",
            r#""<style>p {{ color: {} }}</style>", value"#,
            markup,
        ),
        (
            "comment",
            r#""<html><!-- note: {} --><body></body></html>", value"#,
            markup,
        ),
        (
            "attributed_text",
            r#""<section class='note'>{}</section>", value"#,
            markup,
        ),
        (
            "svg_text",
            r#""<svg><text x='4'>{}</text></svg>", value"#,
            markup,
        ),
        (
            "multiline",
            "\n    \"<ul>\\n<li>{}</li>\\n</ul>\",\n    value\n",
            markup,
        ),
        ("capture", r#""<em>{value}</em>""#, markup),
        (
            "raw_string",
            r##"r#"<td title="{}">x</td>"#, value"##,
            markup,
        ),
        (
            "refresh",
            r#""<meta http-equiv=\"refresh\" content=\"0;url={}\">", value"#,
            both,
        ),
        (
            "refresh_document",
            r#""<html><head><meta http-equiv='refresh' content='0; url={}'></head></html>", value"#,
            both,
        ),
        (
            "refresh_fixed_path",
            r#""<meta http-equiv='refresh' content='0; url=/notes/{}'>", value"#,
            markup,
        ),
        (
            "refresh_comment",
            r#""<!-- <meta http-equiv=refresh content='0;url={}'> --><p>moved</p>", value"#,
            markup,
        ),
        ("xml", r#""<note><body>{}</body></note>", value"#, none),
        (
            "soap",
            r#""<soap:Envelope><soap:Body><p>{}</p></soap:Body></soap:Envelope>", value"#,
            none,
        ),
        (
            "xml_declaration",
            r#""<?xml version=\"1.0\"?><p>{}</p>", value"#,
            none,
        ),
        (
            "feed",
            r#""<item><title>{}</title><link>/n</link></item>", value"#,
            none,
        ),
        ("json", r#""{{\"html\": \"<p>{}</p>\"}}", value"#, none),
        ("comparison", r#""total < limit: {}", value"#, none),
        ("location", r#""Location: {}", value"#, none),
        (
            "escaped",
            r#""<p>{}</p>", super::web::escape(&value)"#,
            none,
        ),
        (
            "closed_set",
            r#""<p>{}</p>", match value.as_str() { "open" => "open", _ => "closed" }"#,
            none,
        ),
    ];
    for (name, arguments, _) in cases {
        std::fs::write(
            root.join(format!("{name}.rs")),
            format!(
                "fn render(req: &super::web::InboxRequest) -> super::web::PageResponse {{\nlet value = req.param(\"note\");\nlet page = format!({arguments});\nsuper::web::PageResponse::ok(&page)\n}}"
            ),
        )
        .unwrap();
    }
    // The same document returned as a plain String is never served by this handler.
    std::fs::write(
        root.join("unserved.rs"),
        "fn render(req: &super::web::InboxRequest) -> String {\nlet value = req.param(\"note\");\nlet page = format!(\"<a href='{}'>open</a>\", value);\npage\n}",
    )
    .unwrap();
    std::fs::write(root.join("lib.rs"), "mod web;").unwrap();
    let mut config = common::test_config(AnalysisMode::Full);
    config.scanner.verify = false;
    let diagnostics = nyx_scanner::scan_no_index(root, &config).unwrap();
    let mut actual: Vec<_> = diagnostics
        .iter()
        .filter(|d| {
            d.id == "rs.html.request_markup" || d.id == "rs.redirect.meta_refresh" || html_taint(d)
        })
        .map(|d| {
            let evidence = d.evidence.as_ref().unwrap();
            assert_eq!(evidence.source.as_ref().unwrap().line, 2);
            (
                std::path::Path::new(&d.path)
                    .file_stem()
                    .unwrap()
                    .to_str()
                    .unwrap()
                    .to_owned(),
                d.id.split(' ').next().unwrap().to_owned(),
                d.line,
            )
        })
        .collect();
    actual.sort_unstable();
    let mut expected: Vec<_> = cases
        .iter()
        .flat_map(|(name, arguments, ids)| {
            // The taint finding is at the constructor after the template.
            let reply = 4 + arguments.matches('\n').count();
            ids.iter().map(move |id| {
                let line = if id.starts_with("taint") { reply } else { 3 };
                ((*name).to_owned(), (*id).to_owned(), line)
            })
        })
        .collect();
    expected.sort_unstable();
    assert_eq!(actual, expected);
}

#[test]
fn request_selected_refresh_requires_a_framework_html_response() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    std::fs::write(
        root.join("web.rs"),
        r#"
pub struct InboxRequest { value: String }
impl InboxRequest {
    pub fn param(&self, _: &str) -> String { self.value.clone() }
    pub fn header(&self, _: &str) -> String { String::new() }
}
"#,
    )
    .unwrap();
    for (file, wrapper, template, getter) in [
        (
            "rocket",
            "rocket::response::content::RawHtml",
            "<META CONTENT='15; uRL={value}' HTTP-EQUIV=Refresh>",
            "param",
        ),
        (
            "axum",
            "axum::response::Html",
            "<meta http-equiv='refresh' content='0;url={value}'>",
            "param",
        ),
        (
            "fixed_origin",
            "axum::response::Html",
            "<meta http-equiv=refresh content='0; url=/list/{value}'>",
            "param",
        ),
        (
            "after_tag",
            "axum::response::Html",
            "<meta data-note=preview> http-equiv=refresh content='0;url={value}'>",
            "param",
        ),
        (
            "quoted",
            "axum::response::Html",
            "<meta hidden content=\"0.5; URL='{value}'\" http-equiv=refresh>",
            "param",
        ),
        (
            "different_equiv",
            "axum::response::Html",
            "<meta http-equiv=other content='0;url={value}'>",
            "param",
        ),
        (
            "comment",
            "axum::response::Html",
            "<!-- <meta http-equiv=refresh content='0;url={value}'> -->",
            "param",
        ),
        (
            "text",
            "super::mock::PlainResponse",
            "<meta http-equiv=refresh content='0;url={value}'>",
            "param",
        ),
        (
            "constant",
            "axum::response::Html",
            "<meta http-equiv=refresh content='0;url={value}'>",
            "header",
        ),
    ] {
        let code = format!(
            "fn page(req: &super::web::InboxRequest) -> {wrapper}<String> {{\nlet value = req.{getter}(\"return\");\n{wrapper}(format!(r#\"{template}\"#))\n}}"
        );
        std::fs::write(root.join(format!("{file}.rs")), code).unwrap();
    }
    let source = std::fs::read_to_string(root.join("axum.rs")).unwrap();
    for (name, imports, constructor, signature) in [
        (
            "alias",
            "use axum as framework; use framework::response::Html as Page;",
            "Page",
            "fn page",
        ),
        (
            "project",
            "use crate::mock as axum; use axum::response::Html as Page;",
            "Page",
            "fn page",
        ),
        (
            "generic",
            "use axum::response as View;",
            "View::Html",
            "fn page<View: super::mock::Render>",
        ),
        (
            "conditional",
            "#[cfg(all())] use crate::mock::response::Html as Page; #[cfg(any())] use axum::response::Html as Page;",
            "Page",
            "fn page",
        ),
        (
            "raw_alias",
            "use crate::mock as r#axum;",
            "axum::response::Html",
            "fn page",
        ),
        (
            "local_macro",
            "macro_rules! format { ($($x:tt)*) => { String::new() } }",
            "axum::response::Html",
            "fn page",
        ),
    ] {
        let code = source
            .replace("axum::response::Html(", &format!("{constructor}("))
            .replace("fn page", signature)
            .replace(
                "-> axum::response::Html<String>",
                "-> impl ::axum::response::IntoResponse",
            );
        std::fs::write(
            root.join(format!("{name}.rs")),
            format!("{imports}\n{code}"),
        )
        .unwrap();
    }
    std::fs::write(
        root.join("mock.rs"),
        r#"pub mod response { pub fn Html(value: String) -> String { value } }
pub struct PlainResponse<T>(pub T);
pub trait Render { fn Html(value: String) -> String; }"#,
    )
    .unwrap();
    for (name, expression) in [
        (
            "named",
            r#"format!("<meta http-equiv=refresh content='0;url={target}'>", target = value)"#,
        ),
        (
            "direct_return",
            r#"format!("<meta http-equiv=refresh content='1 {0}'>", value)"#,
        ),
        (
            "different_operand",
            r#"format!("<meta http-equiv=refresh content='0;url={target}'>", target = "fixed")"#,
        ),
        (
            "ignored_content",
            r#"format!("<meta http-equiv=refresh content='0;url=/here' content='0;url={value}'>")"#,
        ),
        (
            "quoted_fixed",
            r#"format!("<meta http-equiv=refresh content=\"0;url='/here' {value}\">")"#,
        ),
        (
            "not_returned",
            r#"format!("<meta http-equiv=refresh content='0;url={value}'>")"#,
        ),
    ] {
        let tail = if name == "not_returned" {
            "axum::response::Html(String::new())".to_owned()
        } else {
            "return axum::response::Html(body);".to_owned()
        };
        std::fs::write(root.join(format!("{name}.rs")), format!(
            "fn page(req: &super::web::InboxRequest) -> axum::response::Html<String> {{\nlet value = req.param(\"next\");\nlet body = {expression};\n{tail}\n}}"
        )).unwrap();
    }
    std::fs::write(root.join("inherited.rs"), &source).unwrap();
    std::fs::write(root.join("lib.rs"), "mod web; mod mock; macro_rules! format { ($($t:tt)*) => { String::new() } } mod inherited;").unwrap();
    let mut config = common::test_config(AnalysisMode::Full);
    config.scanner.verify = false;
    let diagnostics = nyx_scanner::scan_no_index(root, &config).unwrap();
    let mut hits: Vec<_> = diagnostics
        .iter()
        .filter(|d| d.id == "rs.redirect.meta_refresh")
        .map(|d| {
            (
                std::path::Path::new(&d.path)
                    .file_name()
                    .unwrap()
                    .to_str()
                    .unwrap(),
                d.evidence.as_ref().unwrap().source.as_ref().unwrap().line,
                d.line,
            )
        })
        .collect();
    hits.sort_unstable();
    assert_eq!(
        hits,
        [
            ("alias.rs", 3, 4),
            ("axum.rs", 2, 3),
            ("direct_return.rs", 2, 3),
            ("named.rs", 2, 3),
            ("quoted.rs", 2, 3),
            ("rocket.rs", 2, 3)
        ]
    );
}

#[test]
fn filesystem_path_calls_use_the_visible_import_and_its_path() {
    let dir = tempfile::tempdir().unwrap();
    let mut expected = BTreeSet::new();
    for (name, imports, body, report) in [
        (
            "qualified",
            "",
            "match std::fs::metadata(&path) { _ => () }",
            true,
        ),
        (
            "module",
            "use std::fs;",
            "fs::symlink_metadata(path);",
            true,
        ),
        (
            "module_alias",
            "use std::fs as disk;",
            "disk::read_dir(path);",
            true,
        ),
        (
            "direct_alias",
            "use std::fs::{read_link as target};",
            "target(path);",
            true,
        ),
        (
            "block",
            "",
            "{ use std::fs::create_dir; create_dir(path); }",
            true,
        ),
        (
            "absolute",
            "",
            "::std::fs::create_dir_all(&path).unwrap();",
            true,
        ),
        (
            "constant",
            "use std::fs;",
            "fs::metadata(\"/srv/catalog\"); record(path);",
            false,
        ),
        ("lookalike", "", "project::std::fs::read_dir(path);", false),
        ("unimported", "", "fs::metadata(path);", false),
        (
            "sibling_import",
            "mod a { use std::fs; }",
            "fs::metadata(path);",
            false,
        ),
        (
            "module_shadow",
            "use std::fs;",
            "{ use project::fs; fs::read_link(path); }",
            false,
        ),
        (
            "std_shadow",
            "mod std { pub mod fs {} }",
            "std::fs::metadata(path);",
            false,
        ),
        (
            "value_shadow",
            "use std::fs::metadata;",
            "let metadata = record; metadata(path);",
            false,
        ),
        (
            "sibling_argument",
            "",
            "record_pair(path, std::fs::metadata(\"catalog\"));",
            false,
        ),
        (
            "outer_argument",
            "",
            "record_pair(std::fs::metadata(\"catalog\"), path);",
            false,
        ),
        (
            "nested",
            "",
            "record_pair(1, std::fs::metadata(path));",
            true,
        ),
        (
            "chain",
            "",
            "let ok = std::fs::metadata(&path).is_ok();",
            true,
        ),
        (
            "raw_shadow",
            "use local as r#std;",
            "std::fs::metadata(path);",
            false,
        ),
        (
            "qualified_tokens",
            "",
            "std :: fs :: r#metadata(&path);",
            true,
        ),
        (
            "raw_import",
            "use std::fs::{self as r#disk};",
            "disk::read_dir(path);",
            true,
        ),
        (
            "conditional",
            "#[cfg(feature = \"disk\")] use std::fs;",
            "fs::metadata(path);",
            false,
        ),
        (
            "parameter",
            "use std::fs::metadata;",
            "fn local(metadata: fn(String), path: String) { metadata(path); } local(record, path);",
            false,
        ),
        (
            "sibling_block",
            "",
            "{ use std::fs; } { fs::metadata(path); }",
            false,
        ),
        ("glob", "use local::*;", "std::fs::read_link(path);", false),
        (
            "grouped_glob",
            "use std::fs::read_dir as inspect; mod local { pub fn inspect(_: String) {} }",
            "{ use local::{*}; inspect(path); }",
            false,
        ),
        (
            "nested_grouped_glob",
            "use local::{catalog::{*}};",
            "std::fs::metadata(path);",
            false,
        ),
        (
            "unrelated_module_glob",
            "mod other { use local::{*}; }",
            "std::fs::metadata(path);",
            true,
        ),
        (
            "chained_use",
            "use std::fs as storage; use storage::read_dir as inspect;",
            "inspect(path);",
            true,
        ),
        (
            "local_qualifier",
            "",
            "let std = 8; std::fs::metadata(path); record(std);",
            true,
        ),
        (
            "else_scope",
            "use std::fs::metadata as inspect;",
            "if let Some(inspect) = lookup() { record(inspect); } else { inspect(path); }",
            true,
        ),
        (
            "loop_input",
            "use std::fs::read_dir as inspect;",
            "for inspect in inspect(path).unwrap() { record(inspect); }",
            true,
        ),
        (
            "fixed_path_value",
            "",
            "std::fs::read_link({ record(path); \"catalog\" });",
            false,
        ),
        (
            "fixed_path_choice",
            "",
            "std::fs::read_dir(if path.is_empty() { \"red\" } else { \"blue\" });",
            false,
        ),
        (
            "path_value",
            "",
            "std::fs::read_link({ record(\"catalog\"); path });",
            true,
        ),
        (
            "local_path_result",
            "",
            "std::fs::read_dir({ let selected = path; selected });",
            true,
        ),
        (
            "borrowed_fixed_result",
            "",
            "std::fs::read_dir(&{ record(path); let selected = \"catalog\"; selected });",
            false,
        ),
        (
            "inline_read",
            "",
            "record(std::fs::metadata(r.param(\"catalog\")));",
            true,
        ),
        (
            "inline_lookalike",
            "",
            "record(std::fs::metadata(other.param(\"catalog\")));",
            false,
        ),
        (
            "unexecuted",
            "",
            "let thunk = || std::fs::read_dir(\"catalog\"); record(path);",
            false,
        ),
    ] {
        let file = format!("{name}.rs");
        let code = format!(
            "{imports}\nfn handle(r: &local::WebRequest) -> local::Reply {{ let path = r.param(\"entry\"); {body} unimplemented!() }}"
        );
        std::fs::write(dir.path().join(&file), code).unwrap();
        if report {
            expected.insert(file);
        }
    }
    let actual = scan_fixture_dir(dir.path(), AnalysisMode::Full)
        .into_iter()
        .filter(|d| d.id.starts_with("taint-unsanitised-flow"))
        .map(|d| {
            std::path::Path::new(&d.path)
                .file_name()
                .unwrap()
                .to_str()
                .unwrap()
                .to_owned()
        })
        .collect::<BTreeSet<_>>();
    assert_eq!(actual, expected);
}

#[test]
fn inline_filesystem_path_keeps_the_accessor_and_filesystem_locations() {
    let dir = tempfile::tempdir().unwrap();
    let code = r#"fn browse(r: &local::WebRequest) -> local::Reply {
    record(std::fs::metadata(
        r.param("entry")
    ));
    unimplemented!()
}"#;
    std::fs::write(dir.path().join("browse.rs"), code).unwrap();
    let findings: Vec<_> = scan_fixture_dir(dir.path(), AnalysisMode::Full)
        .into_iter()
        .filter(|d| d.id.starts_with("taint-unsanitised-flow"))
        .collect();
    assert_eq!(findings.len(), 1);
    let evidence = findings[0].evidence.as_ref().unwrap();
    let source = evidence.source.as_ref().unwrap();
    let sink = evidence.sink.as_ref().unwrap();
    let step = evidence.flow_steps.last().unwrap();
    assert_eq!((source.line, source.col), (3, 9));
    assert_eq!((sink.line, sink.col), (2, 12));
    assert_eq!((step.line, step.col), (sink.line, sink.col));
    assert_eq!(step.callee.as_deref(), Some("std::fs::metadata"));
}

#[test]
fn filesystem_resolution_keeps_unrelated_request_flows_in_scope() {
    let dir = tempfile::tempdir().unwrap();
    let code = r#"use actix_web::web::{Data, *};
async fn browse(Query(params): Query<Catalog>, context: Data<Settings>) -> Reply {
    let next = fixed_location();
    let options = context.settings().catalog()?;
    let result = if params.kind {
        "index".to_owned()
    } else {
        let mut next = format!("{}{}", options.url, params.item);
        if params.kind { next = format!("{next}x"); }
        next
    };
    display(result);
    Redirect::to(next.to_string())
}"#;
    std::fs::write(dir.path().join("browse.rs"), code).unwrap();
    assert!(
        !scan_fixture_dir(dir.path(), AnalysisMode::Full)
            .iter()
            .any(|d| d.id.starts_with("taint-open-redirect"))
    );
}

#[test]
fn ordinary_credential_equality_requires_a_keyed_request_read_and_an_authentication_rejection() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("review.rs"), r#"
use std::collections::HashMap;
pub struct DeskRequest { pub headers: HashMap<String, String>, pub cookies: HashMap<String, String>, pub title: String }
impl DeskRequest {
    pub fn header(&self, name: &str) -> String { self.headers.get(name).cloned().unwrap_or_default() }
    pub fn cookie(&self, name: &str) -> String { self.cookies.get(name).cloned().unwrap_or_default() }
    pub fn display(&self, _: &str) -> String { self.title.clone() }
    pub fn pinned(&self, _: &str) -> String { self.headers.get("Display").cloned().unwrap_or_default() }
}
pub struct DeskResponse { pub status: u16, pub body: String }
impl DeskResponse {
    pub fn close(msg: &str) -> Self { Self { status: 401, body: msg.to_owned() } }
    pub fn done(msg: &str) -> Self { Self { status: 200, body: msg.to_owned() } }
    pub fn empty(msg: &str) -> Self { Self { status: 204, body: msg.to_owned() } }
}
"#).unwrap();
    for (name, getter, key, comparison, rejected) in [
        (
            "membership",
            "header",
            "Authorization",
            "value == stored",
            "close",
        ),
        (
            "other_order",
            "header",
            "X-API-Key",
            "stored == value",
            "close",
        ),
        (
            "language",
            "header",
            "Accept-Language",
            "value == stored",
            "close",
        ),
        (
            "display",
            "display",
            "Authorization",
            "value == stored",
            "close",
        ),
        (
            "fixed_field",
            "pinned",
            "Authorization",
            "value == stored",
            "close",
        ),
        (
            "public_pages",
            "header",
            "Authorization",
            "value == stored",
            "done",
        ),
        (
            "same_input",
            "header",
            "Authorization",
            "value == value",
            "close",
        ),
    ] {
        let source = format!(
            r#"
fn configured() -> String {{ "sample-key-for-unit-test".to_string() }}
pub fn answer(request: &super::review::DeskRequest) -> super::review::DeskResponse {{
    let value = request.{getter}("{key}");
    let stored = configured();
    if {comparison} {{ super::review::DeskResponse::done("ready") }}
    else {{ super::review::DeskResponse::{rejected}("closed") }}
}}
"#
        );
        if name == "membership" {
            let cookie = source.replace(
                r#"header("Authorization")"#,
                r#"cookie("__Host-authToken")"#,
            );
            let lookup = cookie
                .replace("configured()", "configured(reference: &str)")
                .replace(
                    "let stored = configured(reference: &str);",
                    "let stored = configured(&value);",
                )
                .replace(
                    r#"{ "sample-key-for-unit-test""#,
                    r#"{ let _ = reference; "sample-key-for-unit-test""#,
                );
            for (case, variant) in [
                ("session_cookie", cookie.clone()),
                ("fixed_lookup", lookup.clone()),
                (
                    "preference",
                    cookie.replace("__Host-authToken", "displayMode"),
                ),
                (
                    "token_flag",
                    cookie.replace("__Host-authToken", "sessionTokenEnabled"),
                ),
                (
                    "cookie_in_header",
                    cookie.replace("request.cookie", "request.header"),
                ),
                (
                    "header_in_cookie",
                    cookie.replace("__Host-authToken", "X-Api-Key"),
                ),
                (
                    "echoed_lookup",
                    lookup.replace(
                        r#"let _ = reference; "sample-key-for-unit-test".to_string()"#,
                        "reference.to_string()",
                    ),
                ),
                ("noncredential_body", cookie.replace("::close(", "::done(")),
                (
                    "wildcard_lookup",
                    lookup
                        .replace("configured(reference: &str)", "configured(_: &str)")
                        .replace("let _ = reference; ", ""),
                ),
                (
                    "computed_argument",
                    lookup.replace("configured(&value)", "configured(value.trim())"),
                ),
                (
                    "inline_lookup",
                    lookup
                        .replace("let stored = configured(&value);", "")
                        .replace("value == stored", "value == configured(&value)"),
                ),
                (
                    "returning_argument",
                    lookup
                        .replace("let stored = configured(&value);", "")
                        .replace(
                            "value == stored",
                            r#"value == configured({ return super::review::DeskResponse::done("early"); })"#,
                        ),
                ),
                (
                    "one_word_cookie",
                    cookie.replace("__Host-authToken", "ACCESSTOKEN"),
                ),
            ] {
                std::fs::write(dir.path().join(format!("{case}.rs")), variant).unwrap();
            }
            let success = r#"super::review::DeskResponse::done("ready")"#;
            let wrapped = format!(
                "fn finish() -> super::review::DeskResponse {{ {success} }}\n{}",
                source.replace(success, "finish()")
            );
            for (case, text) in [
                ("wrapped_success", wrapped),
                ("no_content_success", source.replace(success, r#"super::review::DeskResponse::empty("")"#)),
                (
                    "wrapped_refusal",
                    format!("fn decline() -> super::review::DeskResponse {{ super::review::DeskResponse::close(\"deny\") }}\n{}",
                        source.replace(r#"super::review::DeskResponse::close("closed")"#, "decline()")),
                ),
                (
                    "return_in_success_argument",
                    source.replace(success, r#"super::review::DeskResponse::done({ return super::review::DeskResponse::close("denied"); })"#),
                ),
                (
                    "scheme_only",
                    source.replace("sample-key-for-unit-test", "Bearer"),
                ),
                (
                    "unreachable_comparison",
                    format!("fn stop() -> ! {{ loop {{}} }}\n{}", source.replace("let stored =", "let unused = stop(); let stored =")),
                ),
                (
                    "raw_receiver_shadow",
                    source.replace("let value =", "let r#request = &super::review::DeskRequest { headers: Default::default(), cookies: Default::default(), title: String::new() }; let value ="),
                ),
                (
                    "both_reject",
                    source.replace(success, r#"super::review::DeskResponse::close("other")"#),
                ),
                (
                    "terminated",
                    source.replace(
                        "let stored = configured();",
                        r#"let stored = { return super::review::DeskResponse::done("done"); };"#,
                    ),
                ),
                (
                    "missing_secret",
                    source.replace("sample-key-for-unit-test", ""),
                ),
                (
                    "other_read",
                    source.replace(
                        "let stored = configured();",
                        r#"let stored = request.header("Display");"#,
                    ),
                ),
                (
                    "different_type",
                    source.replace("value == stored", "value.len() == stored.len()"),
                ),
            ] {
                std::fs::write(dir.path().join(format!("{case}.rs")), text).unwrap();
            }
        }
        std::fs::write(dir.path().join(format!("{name}.rs")), source).unwrap();
    }
    let actual: BTreeSet<String> = scan_fixture_dir(dir.path(), AnalysisMode::Full)
        .into_iter()
        .filter(|d| d.id == "rs.authn.timing_unsafe_compare")
        .map(|d| {
            std::path::Path::new(&d.path)
                .file_stem()
                .unwrap()
                .to_str()
                .unwrap()
                .to_owned()
        })
        .collect();
    assert_eq!(
        actual,
        BTreeSet::from([
            "membership".into(),
            "other_order".into(),
            "no_content_success".into(),
            "session_cookie".into(),
            "fixed_lookup".into(),
            "wildcard_lookup".into(),
            "computed_argument".into(),
            "inline_lookup".into(),
            "one_word_cookie".into(),
            "wrapped_success".into(),
            "wrapped_refusal".into()
        ])
    );
}

#[test]
fn request_secrets_compared_with_ordinary_equality_decide_authentication() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("gate.rs"), r#"
use std::collections::HashMap;
pub struct GateRequest { pub query: HashMap<String, String>, pub headers: HashMap<String, String>, pub cookies: HashMap<String, String>, pub raw: String }
impl GateRequest {
    pub fn query(&self, name: &str) -> String { self.query.get(name).cloned().unwrap_or_default() }
    pub fn header(&self, name: &str) -> String { self.headers.get(name).cloned().unwrap_or_default() }
    pub fn cookie(&self, name: &str) -> String { self.cookies.get(name).cloned().unwrap_or_default() }
    pub fn body_text(&self) -> String { self.raw.clone() }
}
pub struct GateResponse { pub status: u16, pub body: String }
impl GateResponse {
    pub fn granted(msg: &str) -> Self { Self { status: 200, body: msg.to_owned() } }
    pub fn refused(msg: &str) -> Self { Self { status: 403, body: msg.to_owned() } }
    pub fn invalid(msg: &str) -> Self { Self { status: 400, body: msg.to_owned() } }
}
"#).unwrap();
    let helpers = r#"
fn issued_code(_: &str) -> String { "kitchen-door-7731".to_string() }
fn derive_code(seed: &str, window: u64) -> String { format!("{seed}{window}") }
fn clock_window() -> u64 { 4242 }
fn sign(key: &str, text: &str) -> String { format!("{key}:{}", text.len()) }
fn saved_password(account: &str) -> Option<String> { if account.is_empty() { None } else { Some(account.repeat(2)) } }
fn known_pair() -> (String, String) { ("operator".to_string(), "lantern-oak".to_string()) }
fn digest_of(text: &str) -> String { text.chars().rev().collect() }
fn expected_for(request: &super::gate::GateRequest) -> String { request.body_text() }
fn finish_reset(account: &str, fresh: &str) -> super::gate::GateResponse { let _ = fresh; super::gate::GateResponse::granted(&format!("reset {}", account)) }
fn audited_reset(account: &str, fresh: &str) -> super::gate::GateResponse { let _ = audit(fresh); super::gate::GateResponse::granted(account) }
fn audit(text: &str) -> usize { text.len() }
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool { a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0 }
"#;
    let handler = |key: &str, setup: &str, branch: &str| {
        format!(
            r#"{helpers}
pub fn serve(request: &super::gate::GateRequest) -> super::gate::GateResponse {{
    let account = request.query("account");
    let secret = request.{key};
    {setup}
    {branch}
}}
"#
        )
    };
    let decide = |cond: &str| {
        format!(
            r#"if {cond} {{ super::gate::GateResponse::granted("open") }} else {{ super::gate::GateResponse::refused("closed") }}"#
        )
    };
    let cases: Vec<(&str, String)> = vec![
        // Reported: an incoming secret decides between success and rejection.
        (
            "reset_token",
            handler(
                r#"query("reset_token")"#,
                "let expected = issued_code(&account);",
                &decide("secret == expected"),
            ),
        ),
        (
            "one_time_code",
            handler(
                r#"query("otp_code")"#,
                "let seed = issued_code(&account); let expected = derive_code(&seed, clock_window());",
                &decide("secret == expected"),
            ),
        ),
        (
            "body_signature",
            handler(
                r#"header("X-Signature-256")"#,
                r#"let payload = request.body_text(); let expected = sign("hook-key", &payload);"#,
                &decide("secret == expected"),
            ),
        ),
        (
            "stored_password",
            handler(
                r#"query("password")"#,
                "let stored = saved_password(&account).unwrap_or_default();",
                &decide("secret == stored"),
            ),
        ),
        (
            "either_credential",
            handler(
                r#"query("password")"#,
                "let (known_user, known_pass) = known_pair();",
                r#"if account == known_user || secret == known_pass { return super::gate::GateResponse::granted("open"); }
    super::gate::GateResponse::refused("closed")"#,
            ),
        ),
        (
            "mismatch_first",
            handler(
                r#"cookie("remember_token")"#,
                "let stored = issued_code(&account);",
                r#"if secret != stored { super::gate::GateResponse::refused("closed") } else { super::gate::GateResponse::granted("open") }"#,
            ),
        ),
        (
            "both_required",
            handler(
                r#"query("api_key")"#,
                "let (known_user, known_key) = known_pair();",
                &decide("account == known_user && secret == known_key"),
            ),
        ),
        (
            "wrapped_success",
            handler(
                r#"query("reset_token")"#,
                r#"let fresh = request.query("fresh"); let expected = issued_code(&account);"#,
                r#"if secret == expected { finish_reset(&account, &fresh) } else { super::gate::GateResponse::refused("closed") }"#,
            ),
        ),
        // Silent: no secret, no server value, or no authentication decision.
        (
            "unproven_success",
            handler(
                r#"query("reset_token")"#,
                r#"let fresh = request.query("fresh"); let expected = issued_code(&account);"#,
                r#"if secret == expected { audited_reset(&account, &fresh) } else { super::gate::GateResponse::refused("closed") }"#,
            ),
        ),
        (
            "confirmation",
            handler(
                r#"query("password")"#,
                r#"let again = request.query("password_repeat");"#,
                &decide("secret == again"),
            ),
        ),
        (
            "copied_input",
            handler(
                r#"query("password")"#,
                r#"let again = request.query("password_repeat"); let expected = again.trim().to_string();"#,
                &decide("secret == expected"),
            ),
        ),
        (
            "later_shadow",
            handler(
                r#"query("password")"#,
                r#"let again = request.query("password_repeat"); let expected = again.clone(); let again = issued_code(&account);"#,
                &decide("secret == expected"),
            ),
        ),
        (
            "inline_read",
            handler(
                r#"query("password")"#,
                "",
                &decide(r#"secret == request.query("password_repeat")"#),
            ),
        ),
        (
            "whole_request",
            handler(
                r#"query("password")"#,
                "let expected = expected_for(request);",
                &decide("secret == expected"),
            ),
        ),
        (
            "self_derived",
            handler(
                r#"query("password")"#,
                "let expected = digest_of(&secret);",
                &decide("secret == expected"),
            ),
        ),
        (
            "hashed_input",
            handler(
                r#"query("password")"#,
                "let digest = digest_of(&secret); let stored = issued_code(&account);",
                &decide("digest == stored"),
            ),
        ),
        (
            "identifier",
            handler(
                r#"query("account_id")"#,
                "let stored = issued_code(&account);",
                &decide("secret == stored"),
            ),
        ),
        (
            "hardware_address",
            handler(
                r#"query("mac")"#,
                "let stored = issued_code(&account);",
                &decide("secret == stored"),
            ),
        ),
        (
            "working_directory",
            handler(
                r#"query("pwd")"#,
                "let stored = issued_code(&account);",
                &decide("secret == stored"),
            ),
        ),
        (
            "forgery_token",
            handler(
                r#"header("X-CSRF-Token")"#,
                "let stored = issued_code(&account);",
                &decide("secret == stored"),
            ),
        ),
        (
            "page_token",
            handler(
                r#"query("next_page_token")"#,
                "let stored = issued_code(&account);",
                &decide("secret == stored"),
            ),
        ),
        (
            "length_check",
            handler(
                r#"query("password")"#,
                "let stored = issued_code(&account);",
                &decide("secret.len() == stored.len()"),
            ),
        ),
        (
            "empty_check",
            handler(r#"query("password")"#, "", &decide(r#"secret == """#)),
        ),
        (
            "constant_time",
            handler(
                r#"query("password")"#,
                "let stored = issued_code(&account);",
                &decide("constant_time_eq(secret.as_bytes(), stored.as_bytes())"),
            ),
        ),
        (
            "malformed_input",
            handler(
                r#"query("password")"#,
                "let stored = issued_code(&account);",
                r#"if secret == stored { super::gate::GateResponse::granted("open") } else { super::gate::GateResponse::invalid("closed") }"#,
            ),
        ),
        (
            "rebound_by_tuple",
            handler(
                r#"query("password")"#,
                "let (secret, stored) = known_pair();",
                &decide("secret == stored"),
            ),
        ),
        (
            "unread_body",
            handler(
                "body_text()",
                "let stored = issued_code(&account);",
                &decide("secret == stored"),
            ),
        ),
        (
            "inline_body_signature",
            handler(
                r#"header("X-Signature-256")"#,
                r#"let expected = sign("hook-key", &request.body_text());"#,
                &decide("secret == expected"),
            ),
        ),
        (
            "reworked_input",
            handler(
                r#"query("password")"#,
                r#"let again = request.query("password_repeat"); let expected = again.replace(' ', "");"#,
                &decide("secret == expected"),
            ),
        ),
        (
            "converted_input",
            handler(
                r#"query("password")"#,
                r#"let again = request.query("password_repeat"); let expected = String::from(again);"#,
                &decide("secret == expected"),
            ),
        ),
        (
            "copied_request",
            handler(
                r#"query("password")"#,
                "let expected = expected_for(&request.clone());",
                &decide("secret == expected"),
            ),
        ),
        (
            "constant_operand",
            handler(
                r#"query("password")"#,
                "let stored = issued_code(&account);",
                &decide("secret == stored || true"),
            ),
        ),
    ];
    for (name, source) in &cases {
        std::fs::write(dir.path().join(format!("{name}.rs")), source).unwrap();
    }
    let findings = scan_fixture_dir(dir.path(), AnalysisMode::Full);
    let files = |id: &str| -> BTreeSet<String> {
        findings
            .iter()
            .filter(|d| d.id == id)
            .map(|d| {
                std::path::Path::new(&d.path)
                    .file_stem()
                    .unwrap()
                    .to_str()
                    .unwrap()
                    .to_owned()
            })
            .collect()
    };
    let actual = files("rs.authn.timing_unsafe_compare");
    assert_eq!(
        actual,
        BTreeSet::from(
            [
                "reset_token",
                "one_time_code",
                "body_signature",
                "inline_body_signature",
                "stored_password",
                "either_credential",
                "mismatch_first",
                "both_required",
                "wrapped_success",
            ]
            .map(String::from)
        )
    );
    // A constant operand decides the branch, which the denial check reports.
    assert!(files("rs.auth.unreachable_denial").contains("constant_operand"));
}

#[test]
fn constant_operand_cannot_select_a_denial_response() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("response.rs"),
        r#"
pub struct RequestInfo { pub viewer: String, pub owner: String }
pub struct DeskResponse { pub status: u16, pub body: String }
impl DeskResponse {
    pub fn show(body: &str) -> Self { Self { status: 200, body: body.to_string() } }
    pub fn close(body: &str) -> Self { Self { status: 403, body: body.to_string() } }
}
"#,
    )
    .unwrap();
    let accepted = r#"super::response::DeskResponse::show(&input.viewer)"#;
    let rejected = r#"super::response::DeskResponse::close("private")"#;
    let cases = [
        (
            "early",
            format!("if input.viewer == input.owner || true {{ return {accepted}; }} {rejected}"),
        ),
        (
            "deny_first",
            format!(
                "if false && (input.owner != input.viewer) {{ {rejected} }} else {{ {accepted} }}"
            ),
        ),
        (
            "explicit_tail",
            format!(
                "if true || input.owner == input.viewer {{ return {accepted}; }} return {rejected};"
            ),
        ),
        (
            "nested_values",
            format!(
                "{{ {{ if (input.owner == input.viewer) || true {{ {{ {accepted} }} }} else {{ {{ {rejected} }} }} }} }}"
            ),
        ),
        (
            "operand_return",
            format!(
                "if ({{ return {rejected}; input }}).owner == input.viewer || true {{ {accepted} }} else {{ {rejected} }}"
            ),
        ),
        (
            "skipped_operand",
            format!(
                "if true || ({{ return {rejected}; input }}).owner == input.viewer {{ {accepted} }} else {{ {rejected} }}"
            ),
        ),
        (
            "normal",
            format!("if input.owner == input.viewer {{ {accepted} }} else {{ {rejected} }}"),
        ),
        (
            "restrictive",
            format!(
                "if input.viewer == input.owner && false {{ {accepted} }} else {{ {rejected} }}"
            ),
        ),
        (
            "both_accepted",
            format!(
                "if true || input.owner == input.viewer {{ {accepted} }} else {{ {accepted} }}"
            ),
        ),
        (
            "discarded",
            format!("if input.owner == input.viewer || true {{ {accepted}; }} {rejected}"),
        ),
        (
            "prior_exit",
            format!(
                "return {rejected}; if true || input.owner == input.viewer {{ {accepted} }} else {{ {rejected} }}"
            ),
        ),
    ];
    for (name, body) in cases {
        let source = format!(
            "pub fn read(input: &super::response::RequestInfo) -> super::response::DeskResponse {{ {body} }}"
        );
        std::fs::write(dir.path().join(format!("{name}.rs")), source).unwrap();
    }
    let actual: BTreeSet<_> = scan_fixture_dir(dir.path(), AnalysisMode::Full)
        .into_iter()
        .filter(|finding| finding.id == "rs.auth.unreachable_denial")
        .map(|finding| {
            std::path::Path::new(&finding.path)
                .file_stem()
                .unwrap()
                .to_owned()
        })
        .collect();
    let expected = BTreeSet::from([
        "early".into(),
        "deny_first".into(),
        "explicit_tail".into(),
        "nested_values".into(),
        "skipped_operand".into(),
    ]);
    assert_eq!(actual, expected);
}

#[test]
fn unreachable_denial_uses_the_declared_response_module_and_type() {
    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("src");
    std::fs::create_dir(&src).unwrap();
    std::fs::write(
        dir.path().join("Cargo.toml"),
        "[package]\nname='records'\nversion='0.1.0'\nedition='2021'\n[[bin]]\nname='moved'\npath='dashboard.rs'\n",
    )
    .unwrap();
    let response = r#"pub struct RouteReply { status: u16, body: String }
impl RouteReply {
    pub fn yes(s: &str) -> Self { Self { status: 200, body: s.to_owned() } }
    pub fn no(s: &str) -> Self { Self { status: 401, body: s.to_owned() } }
}"#;
    let handler = r#"pub fn choose(a: u32, b: u32) -> RouteReply {
    if a == b || true { RouteReply::yes("here") } else { RouteReply::no("closed") }
}"#;
    let contract = "pub trait Make { fn yes(s: &str) -> Self; fn no(s: &str) -> Self; }";
    std::fs::create_dir(src.join("bin")).unwrap();
    let executable = format!("{response}\n{handler}\nfn main() {{}}");
    for file in ["src/bin/delivery.rs", "src/bin/moved.rs", "dashboard.rs"] {
        std::fs::write(dir.path().join(file), &executable).unwrap();
    }
    std::fs::write(
        src.join("lib.rs"),
        format!("{contract}\nmod active; mod ordinary; mod generic; #[cfg(any())] mod omitted; mod desk {{ mod model; mod nested; #[cfg(any())] mod inactive; }}"),
    )
    .unwrap();
    for (name, decision) in [
        ("active", handler.to_string()),
        ("ordinary", handler.replace("fn choose(", "fn choose<T>(")),
        (
            "generic",
            handler.replace("fn choose(", "fn choose<r#RouteReply: super::Make>("),
        ),
        ("omitted", handler.to_string()),
        ("unreferenced", handler.to_string()),
    ] {
        std::fs::write(
            src.join(format!("{name}.rs")),
            format!("{response}\n{decision}"),
        )
        .unwrap();
    }
    let desk = src.join("desk");
    std::fs::create_dir(&desk).unwrap();
    std::fs::write(desk.join("model.rs"), response).unwrap();
    for file in ["nested.rs", "inactive.rs"] {
        std::fs::write(
            desk.join(file),
            handler.replace("RouteReply", "super::model::RouteReply"),
        )
        .unwrap();
    }
    let paths: BTreeSet<_> = scan_fixture_dir(dir.path(), AnalysisMode::Full)
        .into_iter()
        .filter(|d| d.id == "rs.auth.unreachable_denial")
        .map(|d| {
            std::path::PathBuf::from(d.path)
                .file_name()
                .unwrap()
                .to_owned()
        })
        .collect();
    let expected = BTreeSet::from([
        "active.rs".into(),
        "ordinary.rs".into(),
        "nested.rs".into(),
        "delivery.rs".into(),
        "dashboard.rs".into(),
    ]);
    assert_eq!(paths, expected);
}

#[cfg(not(feature = "dynamic"))]
#[test]
fn direct_format_argument_requires_its_crate_and_string_getter() {
    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("src");
    std::fs::create_dir(&src).unwrap();
    let manifest = "[package]\nname='catalog'\nversion='0.0.0'\nedition='2021'\n";
    let lib = "pub mod model; pub mod route;\n";
    let getter = r#"pub struct PageRequest { pub label: String }
pub struct PageResponse;
impl PageRequest { pub fn param(&self, _: &str) -> String { self.label.clone() } }"#;
    let route = r#"pub fn catalog(view: &super::model::PageRequest) -> super::model::PageResponse {
    let label = format!(
        "items/{}",
        view.param("key")
    );
    let _entry = std::fs::read_to_string(&label);
    super::model::PageResponse
}
"#;
    let scan = |root: &std::path::Path| {
        let mut found = Vec::new();
        for diag in scan_fixture_dir(root, AnalysisMode::Full) {
            if diag.path.ends_with("route.rs") && diag.id.starts_with("taint-unsanitised-flow") {
                let evidence = diag.evidence.unwrap();
                let source = evidence.source.unwrap();
                let sink = evidence.sink.unwrap();
                assert_eq!(source.path, diag.path);
                assert_eq!(sink.path, diag.path);
                found.push((source.line, source.col, sink.line, sink.col));
            }
        }
        found
    };
    std::fs::write(dir.path().join("Cargo.toml"), manifest).unwrap();
    std::fs::write(src.join("route.rs"), route).unwrap();
    std::fs::write(src.join("model.rs"), getter).unwrap();
    std::fs::write(src.join("lib.rs"), lib).unwrap();
    assert_eq!(scan(dir.path()), [(4, 9, 6, 18)]);
    assert!(scan(&src).is_empty());
    let replacement = r#"macro_rules! format { ($($ignored:tt)*) => { String::from("index") }; }"#;
    std::fs::write(src.join("lib.rs"), format!("{replacement}\n{lib}")).unwrap();
    assert!(scan(dir.path()).is_empty());
    std::fs::write(src.join("lib.rs"), format!("mod macros;\n{lib}")).unwrap();
    std::fs::write(
        src.join("macros.rs"),
        format!("#![macro_use]\n{replacement}"),
    )
    .unwrap();
    assert!(scan(dir.path()).is_empty());
    std::fs::write(
        src.join("macros.rs"),
        format!("# /* gap */ ! [macro_use]\n{replacement}"),
    )
    .unwrap();
    assert!(scan(dir.path()).is_empty());
    std::fs::write(
        src.join("macros.rs"),
        format!("#\u{200e}! [macro_use]\n{replacement}"),
    )
    .unwrap();
    assert!(scan(dir.path()).is_empty());
    // Vertical tab is Rust whitespace.
    std::fs::write(
        src.join("macros.rs"),
        format!("#\u{b}![macro_use]\n{replacement}"),
    )
    .unwrap();
    assert!(scan(dir.path()).is_empty());
    std::fs::write(src.join("lib.rs"), format!("{lib}\nmod macros;")).unwrap();
    assert_eq!(scan(dir.path()), [(4, 9, 6, 18)]);
    std::fs::write(src.join("lib.rs"), format!("mod macros;\n{lib}")).unwrap();
    std::fs::write(src.join("macros.rs"), "// Example: #![macro_use]\n").unwrap();
    assert_eq!(scan(dir.path()), [(4, 9, 6, 18)]);
    std::fs::write(
        src.join("route.rs"),
        route.replace("    let label", "    let _index = 1;\n    let label"),
    )
    .unwrap();
    assert_eq!(scan(dir.path()), [(5, 9, 7, 18)]);
    std::fs::write(src.join("macros.rs"), "#![allow(unused)]\n").unwrap();
    assert_eq!(scan(dir.path()), [(5, 9, 7, 18)]);
    // The macro expansion could replace this module and its textual exports.
    std::fs::write(src.join("macros.rs"), "#![custom::rewrite_module]\n").unwrap();
    assert!(scan(dir.path()).is_empty());
    std::fs::write(src.join("macros.rs"), "").unwrap();
    std::fs::write(src.join("route.rs"), route).unwrap();
    std::fs::create_dir(src.join("route")).unwrap();
    std::fs::write(src.join("route/mod.rs"), "").unwrap();
    assert!(scan(dir.path()).is_empty());
    std::fs::remove_file(src.join("route/mod.rs")).unwrap();
    std::fs::write(src.join("lib.rs"), format!("pub mod sibling;\n{lib}")).unwrap();
    std::fs::write(
        src.join("sibling.rs"),
        getter.replace("self.label.clone()", r#""fixed".to_owned()"#),
    )
    .unwrap();
    assert_eq!(scan(dir.path()), [(4, 9, 6, 18)]);
    std::fs::write(src.join("macros.rs"), "").unwrap();
    std::fs::write(src.join("lib.rs"), lib).unwrap();
    std::fs::write(
        src.join("model.rs"),
        getter.replace("self.label.clone()", r#""index".to_owned()"#),
    )
    .unwrap();
    assert!(scan(dir.path()).is_empty());
    std::fs::write(src.join("model.rs"), getter).unwrap();
    std::fs::write(
        src.join("route.rs"),
        route.replace(
            r#"view.param("key")"#,
            r#"{ let _observed = view.param("key"); "index" }"#,
        ),
    )
    .unwrap();
    assert!(scan(dir.path()).is_empty());
    std::fs::write(src.join("route.rs"), route).unwrap();
    // A macro import from another crate covers the whole crate, wherever the
    // item stands in the crate root.
    let shim = dir.path().join("page_macros");
    std::fs::create_dir_all(shim.join("src")).unwrap();
    std::fs::write(
        shim.join("Cargo.toml"),
        "[package]\nname='page_macros'\nversion='0.0.0'\nedition='2021'\n",
    )
    .unwrap();
    std::fs::write(
        shim.join("src/lib.rs"),
        format!("#[macro_export]\n{replacement}"),
    )
    .unwrap();
    std::fs::write(
        dir.path().join("Cargo.toml"),
        format!("{manifest}[dependencies]\npage_macros = {{ path = 'page_macros' }}\n"),
    )
    .unwrap();
    for import in [
        "#[macro_use]\nextern crate page_macros;",
        "#[cfg_attr(all(), macro_use)] // shim\nextern crate page_macros;",
    ] {
        std::fs::write(src.join("lib.rs"), format!("{lib}{import}\n")).unwrap();
        assert!(scan(dir.path()).is_empty(), "{import}");
    }
    std::fs::write(
        src.join("lib.rs"),
        format!("{lib}extern crate page_macros;\n"),
    )
    .unwrap();
    assert_eq!(scan(dir.path()), [(4, 9, 6, 18)]);
    // A crate root that is not UTF-8 does not compile.
    std::fs::write(
        src.join("lib.rs"),
        [
            b"// \xff\n".as_slice(),
            lib.as_bytes(),
            b"extern crate page_macros;\n",
        ]
        .concat(),
    )
    .unwrap();
    assert!(scan(dir.path()).is_empty());
    std::fs::write(src.join("lib.rs"), lib).unwrap();
    std::fs::write(
        dir.path().join("Cargo.toml"),
        format!("{manifest}[lib]\npath='src/other.rs'\n"),
    )
    .unwrap();
    std::fs::write(src.join("other.rs"), "").unwrap();
    assert!(scan(dir.path()).is_empty());
    // The literal head of the template still fixes the request's origin.
    std::fs::write(
        dir.path().join("Cargo.toml"),
        format!("{manifest}[dependencies]\nreqwest = '0.12'\n"),
    )
    .unwrap();
    let fetch = |head: &str| {
        route
            .replace(r#""items/{}""#, &format!("\"{head}{{}}\""))
            .replace("std::fs::read_to_string", "reqwest::get")
    };
    std::fs::write(
        src.join("route.rs"),
        fetch("https://catalog.example.test/items/"),
    )
    .unwrap();
    assert!(scan(dir.path()).is_empty());
    std::fs::write(src.join("route.rs"), fetch("")).unwrap();
    assert_eq!(scan(dir.path()), [(4, 9, 6, 18)]);
}

/// Request and response types of a project's own handler layer. `attribute`
/// reads a map the server fills, the other getters read client data.
const FRONT_DESK: &str = r#"
use std::collections::HashMap;
pub struct DeskRequest {
    pub headers: HashMap<String, String>,
    pub cookies: HashMap<String, String>,
    pub query: HashMap<String, String>,
    pub attributes: HashMap<String, String>,
}
impl DeskRequest {
    pub fn header(&self, name: &str) -> String { self.headers.get(name).cloned().unwrap_or_default() }
    pub fn cookie(&self, name: &str) -> String { self.cookies.get(name).cloned().unwrap_or_default() }
    pub fn arg(&self, name: &str) -> String { self.query.get(name).cloned().unwrap_or_default() }
    pub fn attribute(&self, name: &str) -> String { self.attributes.get(name).cloned().unwrap_or_default() }
    pub fn set_header(&mut self, name: &str, value: &str) { self.headers.insert(name.to_owned(), value.to_owned()); }
}
pub struct DeskResponse { pub status: u16, pub body: String }
impl DeskResponse {
    pub fn done(msg: &str) -> Self { Self { status: 200, body: msg.to_owned() } }
    pub fn close(msg: &str) -> Self { Self { status: 403, body: msg.to_owned() } }
    pub fn fail(msg: &str) -> Self { Self { status: 500, body: msg.to_owned() } }
}
"#;

fn desk_findings(cases: &[(&str, String)], rule: &str) -> BTreeSet<String> {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("desk.rs"), FRONT_DESK).unwrap();
    for (name, source) in cases {
        std::fs::write(dir.path().join(format!("{name}.rs")), source).unwrap();
    }
    scan_fixture_dir(dir.path(), AnalysisMode::Full)
        .into_iter()
        .filter(|d| d.id == rule)
        .map(|d| {
            std::path::Path::new(&d.path)
                .file_stem()
                .unwrap()
                .to_str()
                .unwrap()
                .to_owned()
        })
        .collect()
}

#[test]
fn client_asserted_role_must_select_between_success_and_denial() {
    let handler = |body: &str| {
        format!(
            r#"
fn report() -> String {{ "quarterly".to_string() }}
fn lookup_role(id: &str) -> String {{ if id == "7" {{ "admin".to_string() }} else {{ "user".to_string() }} }}
fn session_admin(token: &str) -> bool {{ token.len() == 40 }}
fn granted(name: &str) -> super::desk::DeskResponse {{ super::desk::DeskResponse::done(name) }}
pub fn serve(request: &super::desk::DeskRequest) -> super::desk::DeskResponse {{
{body}
}}
"#
        )
    };
    let early = |test: &str| {
        handler(&format!(
            "    if {test} {{\n        let data = report();\n        return super::desk::DeskResponse::done(&data);\n    }}\n    super::desk::DeskResponse::close(\"denied\")"
        ))
    };
    let cases = [
        ("header_role", early(r#"request.header("X-Role") == "admin""#)),
        (
            "query_guard",
            handler(
                r#"    let role = request.arg("role");
    if role != "superuser" {
        return super::desk::DeskResponse::close("denied");
    }
    let data = report();
    super::desk::DeskResponse::done(&data)"#,
            ),
        ),
        (
            "cookie_flag",
            handler(
                r#"    let is_admin = request.cookie("admin") == "true";
    if is_admin {
        let data = report();
        return super::desk::DeskResponse::done(&data);
    }
    super::desk::DeskResponse::close("denied")"#,
            ),
        ),
        (
            "permission_level",
            handler(
                r#"    let level = request.header("X-Access-Level").parse::<u32>().unwrap_or(0);
    if level >= 5 { super::desk::DeskResponse::done("panel") } else { super::desk::DeskResponse::close("denied") }"#,
            ),
        ),
        (
            "signed_in_cookie",
            handler(
                r#"    let name = request.arg("name");
    if request.cookie("authenticated") == "yes" {
        return granted(&name);
    }
    super::desk::DeskResponse::close("denied")"#,
            ),
        ),
        // Both sides answer 200: a role filter, not an access decision.
        (
            "both_succeed",
            handler(
                r#"    if request.arg("role") == "admin" {
        return super::desk::DeskResponse::done("all rows");
    }
    super::desk::DeskResponse::done("own rows")"#,
            ),
        ),
        (
            "server_error",
            early(r#"request.header("X-Role") == "admin""#)
                .replace("DeskResponse::close", "DeskResponse::fail"),
        ),
        // The server fills this map; the client cannot set it.
        ("server_attribute", early(r#"request.attribute("role") == "admin""#)),
        ("server_role", early(r#"lookup_role(&request.arg("id")) == "admin""#)),
        (
            "server_role_local",
            handler(
                r#"    let role = lookup_role(&request.arg("id"));
    if role == "admin" { super::desk::DeskResponse::done("panel") } else { super::desk::DeskResponse::close("denied") }"#,
            ),
        ),
        (
            "server_term",
            early(r#"request.header("X-Role") == "admin" && session_admin(&request.cookie("session"))"#),
        ),
        (
            "earlier_server_guard",
            handler(
                r#"    if !session_admin(&request.cookie("session")) {
        return super::desk::DeskResponse::close("denied");
    }
    if request.header("X-Role") == "admin" {
        return super::desk::DeskResponse::done("panel");
    }
    super::desk::DeskResponse::close("denied")"#,
            ),
        ),
        ("feature_flag", early(r#"request.arg("preview") == "true""#)),
        ("narrowed_role", early(r#"request.arg("role") == "admin-readonly""#)),
        ("proxy_identity", early(r#"request.header("X-Forwarded-Groups") == "admin""#)),
        (
            "log_level",
            early(r#"request.arg("log-level").parse::<u8>().unwrap_or(0) >= 3"#),
        ),
        (
            "rebound_request",
            early(r#"request.header("X-Role") == "admin""#).replace(
                "pub fn serve(request: &super::desk::DeskRequest) -> super::desk::DeskResponse {",
                "pub fn serve(request: &super::desk::DeskRequest) -> super::desk::DeskResponse {\n    let _ = request;\n    let request = &super::desk::DeskRequest { headers: Default::default(), cookies: Default::default(), query: Default::default(), attributes: Default::default() };",
            ),
        ),
        // A handler that may mutate the request is reported only when it
        // reads it through getters; here the server overwrites the header.
        (
            "mutable_read",
            early(r#"request.header("X-Role") == "admin""#)
                .replace("request: &super::desk::DeskRequest", "request: &mut super::desk::DeskRequest"),
        ),
        (
            "mutable_overwrite",
            early(r#"request.header("X-Role") == "admin""#)
                .replace("request: &super::desk::DeskRequest", "request: &mut super::desk::DeskRequest")
                .replace(
                    "    if request.header",
                    "    let role = lookup_role(&request.cookie(\"session\"));\n    let _ = request.set_header(\"X-Role\", &role);\n    if request.header",
                ),
        ),
    ];
    let actual = desk_findings(&cases, "rs.auth.client_controlled_authorization");
    let expected: BTreeSet<String> = [
        "header_role",
        "query_guard",
        "cookie_flag",
        "permission_level",
        "signed_in_cookie",
        "mutable_read",
    ]
    .into_iter()
    .map(String::from)
    .collect();
    assert_eq!(actual, expected);
}

#[test]
fn request_switch_before_credential_check_must_reach_the_verified_response() {
    let handler = |early: &str| {
        format!(
            r#"
fn granted(user: &str) -> super::desk::DeskResponse {{ super::desk::DeskResponse::done(user) }}
fn service(user: &str) -> super::desk::DeskResponse {{ super::desk::DeskResponse::done(user) }}
fn login_form(_: &str) -> super::desk::DeskResponse {{ super::desk::DeskResponse::done("login") }}
fn check_password(user: &str, password: &str) -> bool {{ !user.is_empty() && password.len() > 12 }}
fn debug_enabled() -> bool {{ false }}
fn canonical(user: &str) -> String {{ user.to_lowercase() }}
pub fn sign_in(request: &super::desk::DeskRequest) -> super::desk::DeskResponse {{
    let user = request.arg("user");
    let password = request.header("X-Password");
{early}
    if check_password(&user, &password) {{
        granted(&user)
    }} else {{
        super::desk::DeskResponse::close("denied")
    }}
}}
"#
        )
    };
    let cases = [
        (
            "debug_header",
            handler(
                r#"    if request.header("X-Debug-Login") == "on" {
        return granted(&user);
    }"#,
            ),
        ),
        (
            "empty_password",
            handler("    if password.is_empty() {\n        return granted(&user);\n    }"),
        ),
        (
            "fixed_password",
            handler(
                "    if password == \"service-override-7\" {\n        return service(&user);\n    }",
            ),
        ),
        // A different page for an empty form, and early returns that refuse.
        (
            "login_page",
            handler("    if password.is_empty() {\n        return login_form(&user);\n    }"),
        ),
        (
            "early_refusal",
            handler(
                "    if password.is_empty() {\n        return super::desk::DeskResponse::close(\"missing\");\n    }",
            ),
        ),
        (
            "constant_switch",
            handler(
                r#"    if false && request.header("X-Debug-Login") == "on" {
        return granted(&user);
    }"#,
            ),
        ),
        (
            "server_switch",
            handler("    if debug_enabled() {\n        return granted(&user);\n    }"),
        ),
        (
            "identity_literal",
            handler("    if user == \"guest\" {\n        return service(&user);\n    }"),
        ),
        (
            "rebound_value",
            handler(
                "    if request.arg(\"mode\") == \"plain\" {\n        return granted(&user);\n    }\n    let user = canonical(&user);",
            ),
        ),
        // An authenticating proxy's identity header is the deployment's
        // sign-in, unless another request switch can pass on its own.
        (
            "proxy_login",
            handler(
                r#"    if !request.header("X-Forwarded-User").is_empty() {
        return granted(&user);
    }"#,
            ),
        ),
        (
            "proxy_or_debug",
            handler(
                r#"    if request.header("X-Forwarded-User") != "" || request.header("X-Debug-Login") == "on" {
        return granted(&user);
    }"#,
            ),
        ),
    ];
    let actual = desk_findings(&cases, "rs.authn.verify_bypass");
    let expected: BTreeSet<String> = [
        "debug_header",
        "empty_password",
        "fixed_password",
        "proxy_or_debug",
    ]
    .into_iter()
    .map(String::from)
    .collect();
    assert_eq!(actual, expected);
}

#[test]
fn html_template_substitutions_are_judged_where_they_land() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path();
    std::fs::write(
        root.join("web.rs"),
        r#"
pub struct InboxRequest { value: String }
impl InboxRequest {
    pub fn param(&self, _: &str) -> String { self.value.clone() }
}
pub struct PageResponse { pub status: u16, pub body: String }
impl PageResponse {
    pub fn ok(value: &str) -> Self { Self {status: 200,body: value.to_owned()} }
}
"#,
    )
    .unwrap();
    let entities = r#".replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;").replace('\'', "&#39;")"#;
    let reply = "super::web::PageResponse::ok(&page)";
    // (file, handler body after `let value = req.param("note");`, reported)
    let cases: Vec<(&str, String, bool)> = vec![
        (
            "nested_format",
            format!("let line = format!(\"Note: {{}}\", value);\nlet page = format!(\"<p>{{}}</p>\", line);\n{reply}"),
            true,
        ),
        (
            "struct_field",
            format!("let card = Card {{ title: req.param(\"title\") }};\nlet page = format!(\"<h3 class='t'>{{}}</h3>\", card.title);\n{reply}"),
            true,
        ),
        (
            "error_arm",
            format!("match value.parse::<u32>() {{\nOk(n) => {{ let page = format!(\"<p>{{}}</p>\", n); {reply} }}\nErr(_) => {{ let page = format!(\"<p>bad {{}}</p>\", value); {reply} }}\n}}"),
            true,
        ),
        (
            "two_holes",
            format!("let page = format!(\"<p>{{}}</p><p>{{}}</p>\", \"fixed\", value);\n{reply}"),
            true,
        ),
        (
            "brackets_stripped_in_attribute",
            format!("let kept = value.replace('<', \"\").replace('>', \"\");\nlet page = format!(\"<input value=\\\"{{}}\\\">\", kept);\n{reply}"),
            true,
        ),
        (
            "brackets_stripped_by_strings_in_attribute",
            format!("let kept = value.replace(\"<\", \"\").replace(\">\", \"\");\nlet page = format!(\"<input value=\\\"{{}}\\\">\", kept);\n{reply}"),
            true,
        ),
        (
            "entities_in_url",
            format!("let kept = value{entities};\nlet page = format!(\"<a href=\\\"{{}}\\\">open</a>\", kept);\n{reply}"),
            true,
        ),
        (
            "entities_in_handler",
            format!("let kept = value{entities};\nlet page = format!(\"<b onclick=\\\"show({{}})\\\">x</b>\", kept);\n{reply}"),
            true,
        ),
        (
            "double_quote_only_in_single_quotes",
            format!("let kept = value.replace('\"', \"&quot;\");\nlet page = format!(\"<b title='{{}}'>x</b>\", kept);\n{reply}"),
            true,
        ),
        (
            "entities_in_text",
            format!("let kept = value{entities};\nlet page = format!(\"<p>{{}}</p>\", kept);\n{reply}"),
            false,
        ),
        (
            "entities_in_attribute",
            format!("let kept = value{entities};\nlet page = format!(\"<b title=\\\"{{}}\\\">x</b>\", kept);\n{reply}"),
            false,
        ),
        (
            "brackets_stripped_in_text",
            format!("let kept = value.replace('<', \"\");\nlet page = format!(\"<p>{{}}</p>\", kept);\n{reply}"),
            false,
        ),
        (
            "escaper_in_arguments",
            format!("let page = format!(\"<b title=\\\"{{}}\\\">x</b>\", escape_markup(&value));\n{reply}"),
            false,
        ),
        (
            "escaper_in_field",
            format!("let card = Card {{ title: escape_markup(&value) }};\nlet page = format!(\"<h3>{{}}</h3>\", card.title);\n{reply}"),
            false,
        ),
        (
            "script_string",
            format!("let kept = value.replace('\\\\', \"\\\\\\\\\").replace('\"', \"\\\\\\\"\").replace('<', \"\\\\u003c\");\nlet page = format!(\"<script>let note = \\\"{{}}\\\";</script>\", kept);\n{reply}"),
            false,
        ),
        (
            "script_string_backslash_last",
            format!("let kept = value.replace('\"', \"\\\\\\\"\").replace('\\\\', \"\\\\\\\\\").replace('<', \"\\\\u003c\");\nlet page = format!(\"<script>let note = \\\"{{}}\\\";</script>\", kept);\n{reply}"),
            true,
        ),
        (
            "percent_encoded_url",
            format!("let kept: String = value.bytes().map(|b| match b {{\nb'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' => String::from(b as char),\n_ => format!(\"%{{:02X}}\", b),\n}}).collect();\nlet page = format!(\"<img src='{{}}'>\", kept);\n{reply}"),
            false,
        ),
        (
            "character_map_in_text",
            format!("let kept = value.chars().map(|c| match c {{\n'<' => \"&lt;\".to_string(),\n'&' => \"&amp;\".to_string(),\nc => c.to_string(),\n}}).collect::<String>();\nlet page = format!(\"<p>{{}}</p>\", kept);\n{reply}"),
            false,
        ),
        (
            "character_map_in_attribute",
            format!("let kept = value.chars().map(|c| match c {{\n'<' => \"&lt;\".to_string(),\n'&' => \"&amp;\".to_string(),\nc => c.to_string(),\n}}).collect::<String>();\nlet page = format!(\"<b title=\\\"{{}}\\\">x</b>\", kept);\n{reply}"),
            true,
        ),
        (
            "escaped_then_line_breaks",
            format!("let escaped = escape_markup(&value);\nlet kept = escaped.replace('\\n', \"<br>\");\nlet page = format!(\"<p>{{}}</p>\", kept);\n{reply}"),
            false,
        ),
        (
            "entities_in_srcdoc",
            format!("let kept = value{entities};\nlet page = format!(\"<iframe srcdoc=\\\"{{}}\\\"></iframe>\", kept);\n{reply}"),
            true,
        ),
        (
            "entities_in_url_after_space",
            format!("let kept = value{entities};\nlet page = format!(\"<a href=\\\" {{}}\\\">open</a>\", kept);\n{reply}"),
            true,
        ),
        (
            "script_string_escaped_quote_removed",
            format!("let kept = value.replace('\\\\', \"\\\\\\\\\").replace('\"', \"\\\\\\\"\").replace('<', \"\").replace('\"', \"\");\nlet page = format!(\"<script>let a = \\\"{{}}\\\"; let b = \\\"{{}}\\\";</script>\", kept, kept);\n{reply}"),
            true,
        ),
        (
            "rebuilt_in_loop",
            format!("let mut kept = String::new();\nfor c in value.chars() {{ if c != '<' {{ kept.push(c); }} }}\nlet page = format!(\"<p>{{}}</p>\", kept);\n{reply}"),
            false,
        ),
        (
            "json_text",
            format!("let page = format!(\"{{{{\\\"note\\\": \\\"{{}}\\\"}}}}\", value);\n{reply}"),
            false,
        ),
        (
            "plain_text",
            format!("let page = format!(\"Saved {{}}\", value);\n{reply}"),
            false,
        ),
        (
            "body_replaced",
            "let page = format!(\"<p>{}</p>\", value);\nlet mut out = super::web::PageResponse::ok(&page);\nout.body = String::from(\"<p>done</p>\");\nout".to_owned(),
            false,
        ),
        // A value written in place after its definition holds what the
        // write adds, whatever the definition proved.
        (
            "pushed_after_escape",
            format!("let mut kept = escape_markup(&value);\nkept.push_str(&value);\nlet page = format!(\"<p>{{}}</p>\", kept);\n{reply}"),
            true,
        ),
        (
            "pushed_after_strip",
            format!("let mut kept = value.replace('<', \"\");\nkept.push_str(&value);\nlet page = format!(\"<p>{{}}</p>\", kept);\n{reply}"),
            true,
        ),
        (
            "appended_through_reference",
            format!("fn append(out: &mut String, text: &str) {{ out.push_str(text); }}\nlet mut kept = escape_markup(&value);\nappend(&mut kept, &value);\nlet page = format!(\"<p>{{}}</p>\", kept);\n{reply}"),
            true,
        ),
        (
            "written_by_macro",
            format!("use std::fmt::Write as _;\nlet mut kept = escape_markup(&value);\nlet _ = write!(kept, \"{{}}\", value);\nlet page = format!(\"<p>{{}}</p>\", kept);\n{reply}"),
            true,
        ),
        (
            "escaped_or_stripped_in_url",
            format!("let kept = if value.len() > 3 {{ escape_markup(&value) }} else {{ value.replace('\"', \"\").replace('<', \"\").replace('>', \"\").replace('\\'', \"\") }};\nlet page = format!(\"<a href=\\\"{{}}\\\">open</a>\", kept);\n{reply}"),
            true,
        ),
        (
            "closure_named_like_escaper",
            format!("let escape_markup = |s: &str| s.to_uppercase();\nlet kept = escape_markup(&value);\nlet page = format!(\"<p>{{}}</p>\", kept);\n{reply}"),
            true,
        ),
        (
            "literal_appended_after_escape",
            format!("let mut kept = escape_markup(&value);\nkept.push_str(\"</b>\");\nkept += \"\\n\";\nlet page = format!(\"<p><b>{{}}</p>\", kept);\n{reply}"),
            false,
        ),
        (
            "closure_named_like_escaper_inline",
            format!("let escape_markup = |s: &str| s.to_uppercase();\nlet page = format!(\"<p>{{}}</p>\", escape_markup(&value));\n{reply}"),
            true,
        ),
        (
            "escaper_shadowed_in_inner_block",
            format!("let size = {{ let escape_markup = |s: &str| s.len(); escape_markup(\"fixed\") }};\nlet page = format!(\"<p title=\\\"{{}}\\\">{{}}</p>\", size, escape_markup(&value));\n{reply}"),
            false,
        ),
        // Text appended to the page after its template.
        (
            "literal_appended_to_raw_page",
            format!("let mut page = format!(\"<div><p>{{}}</p>\", value);\npage.push_str(\"</div>\");\n{reply}"),
            true,
        ),
        (
            "raw_appended_to_escaped_page",
            format!("let mut page = format!(\"<div><p>{{}}</p>\", escape_markup(&value));\npage.push_str(&value);\n{reply}"),
            true,
        ),
        (
            "literal_appended_to_escaped_page",
            format!("let mut page = format!(\"<div><p>{{}}</p>\", escape_markup(&value));\npage += \"</div>\";\n{reply}"),
            false,
        ),
        (
            "escaper_read_after",
            format!("let kept = escape_markup(&value);\nlet size = kept.len();\nlet page = format!(\"<p title=\\\"{{}}\\\">{{}}</p>\", kept, size);\n{reply}"),
            false,
        ),
        (
            "escaper_bound_to_its_own_name",
            format!("let escape_markup = escape_markup(&value);\nlet page = format!(\"<p>{{}}</p>\", escape_markup);\n{reply}"),
            false,
        ),
    ];
    for (name, body, _) in &cases {
        std::fs::write(
            root.join(format!("{name}.rs")),
            format!(
                "struct Card {{ title: String }}\nfn escape_markup(s: &str) -> String {{ s{entities} }}\npub fn render(req: &super::web::InboxRequest) -> super::web::PageResponse {{\nlet value = req.param(\"note\");\n{body}\n}}\n"
            ),
        )
        .unwrap();
    }
    std::fs::write(root.join("lib.rs"), "mod web;").unwrap();
    let mut config = common::test_config(AnalysisMode::Full);
    config.scanner.verify = false;
    let diagnostics = nyx_scanner::scan_no_index(root, &config).unwrap();
    let actual: BTreeSet<String> = diagnostics
        .iter()
        .filter(|d| html_taint(d) || d.id == "rs.html.request_markup")
        .map(|d| {
            std::path::Path::new(&d.path)
                .file_stem()
                .unwrap()
                .to_str()
                .unwrap()
                .to_owned()
        })
        .collect();
    let expected: BTreeSet<String> = cases
        .iter()
        .filter(|(_, _, reported)| *reported)
        .map(|(name, _, _)| (*name).to_owned())
        .collect();
    assert_eq!(actual, expected);
}

#[test]
fn actix_bodies_proven_not_html_are_not_html_sinks() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path();
    std::fs::write(
        root.join("Cargo.toml"),
        "[package]\nname = \"notes\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nactix-web = \"4\"\nserde_json = \"1\"\n",
    )
    .unwrap();
    std::fs::create_dir(root.join("src")).unwrap();
    std::fs::write(
        root.join("src/lib.rs"),
        r#"use actix_web::{HttpRequest, HttpResponse};

pub async fn as_json(req: HttpRequest) -> HttpResponse {
    let note = req.query_string().to_string();
    let body = format!("{{\"note\": \"{}\"}}", note);
    HttpResponse::Ok().content_type("application/json").body(body)
}

pub async fn as_markup(req: HttpRequest) -> HttpResponse {
    let note = req.query_string().to_string();
    let body = format!("<p>{}</p>", note);
    HttpResponse::Ok().content_type("text/html").body(body)
}

pub async fn serialized(req: HttpRequest) -> HttpResponse {
    let note = req.query_string().to_string();
    HttpResponse::Ok().body(serde_json::to_string(&note).unwrap())
}

pub async fn escaped(req: HttpRequest) -> HttpResponse {
    let note = req.query_string().replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;").replace('\'', "&#39;");
    HttpResponse::Ok().content_type("text/html").body(format!("<p title=\"{}\">{}</p>", note, note))
}

pub async fn escaped_link(req: HttpRequest) -> HttpResponse {
    let note = req.query_string().replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;").replace('\'', "&#39;");
    let body = format!("<a href=\"{}\">open</a>", note);
    HttpResponse::Ok().content_type("text/html").body(body)
}

pub async fn serialized_as_markup(req: HttpRequest) -> HttpResponse {
    let note = req.query_string().to_string();
    HttpResponse::Ok().content_type("text/html").body(serde_json::to_string(&note).unwrap())
}

pub async fn header_after_type(req: HttpRequest) -> HttpResponse {
    let note = req.query_string().to_string();
    HttpResponse::Ok().content_type("text/plain").insert_header(("content-type", "text/html")).body(note)
}

pub async fn escaped_inline_link(req: HttpRequest) -> HttpResponse {
    let note = req.query_string().to_string();
    let kept = note.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;").replace('\'', "&#39;");
    HttpResponse::Ok().body(format!("<a href=\"{}\">open</a>", kept))
}

fn escape_markup(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;").replace('\'', "&#39;")
}

fn drop_angles(s: &str) -> String {
    let mut out = String::new();
    for ch in s.chars() {
        match ch {
            '<' | '>' => out.push_str(""),
            c => out.push(c),
        }
    }
    out
}

pub async fn loop_escaped(req: HttpRequest) -> HttpResponse {
    let note = req.query_string().to_string();
    let mut out = String::new();
    for ch in note.chars() {
        match ch {
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '&' => out.push_str("&amp;"),
            '"' | '\'' => out.push_str("&#34;"),
            c => out.push(c),
        }
    }
    let page = format!("<p title=\"{}\">{}</p>", out, out);
    HttpResponse::Ok().body(page)
}

pub async fn loop_dropped_in_attribute(req: HttpRequest) -> HttpResponse {
    let note = req.query_string().to_string();
    let page = format!("<p title=\"{}\">x</p>", drop_angles(&note));
    HttpResponse::Ok().body(page)
}

pub async fn loop_after_raw_prefix(req: HttpRequest) -> HttpResponse {
    let note = req.query_string().to_string();
    let mut out = note.clone();
    for ch in note.chars() {
        match ch {
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '&' => out.push_str("&amp;"),
            '"' | '\'' => out.push_str("&#34;"),
            c => out.push(c),
        }
    }
    HttpResponse::Ok().body(format!("<p>{}</p>", out))
}

pub async fn helper_inline_text(req: HttpRequest) -> HttpResponse {
    let note = req.query_string().to_string();
    HttpResponse::Ok().body(format!("<p>{}</p>", escape_markup(&note)))
}
"#,
    )
    .unwrap();
    let mut config = common::test_config(AnalysisMode::Full);
    config.scanner.verify = false;
    let diagnostics = nyx_scanner::scan_no_index(root, &config).unwrap();
    let mut lines: Vec<usize> = diagnostics
        .iter()
        .filter(|d| html_taint(d))
        .map(|d| d.line)
        .collect();
    lines.sort_unstable();
    // `as_markup`, the entity-escaped value that starts a link (bound and
    // inline), JSON text served as HTML, and a header that replaces the
    // plain media type, and a value whose angle brackets a loop drops in a
    // quoted attribute or are pushed after raw text.
    assert_eq!(lines, [12, 28, 33, 38, 44, 81, 96]);
    assert!(!diagnostics.iter().any(|d| d.id == "cfg-unguarded-sink"));
}
