//! Python: a slug from python-slugify or Django names one entry of the directory it is
//! joined to, so request text passed through it no longer reaches a file path sink. Options
//! that can keep or insert path characters, and slug functions that do not resolve to the
//! library, keep the flow.

#[allow(dead_code)]
mod common;

use common::test_config;
use nyx_scanner::utils::config::AnalysisMode;
use std::path::Path;

const VIEW: &str = r#"import os

from flask import Flask, jsonify, request
IMPORT

app = Flask(__name__)


@app.route('/pages', methods=('POST',))
def create_page():
    heading = request.form['heading']
    BODY
    return jsonify({'ok': True})
"#;

#[test]
fn slug_of_request_text_is_one_directory_entry() {
    let td = tempfile::tempdir().unwrap();
    let root = td.path().canonicalize().unwrap();
    let library = "from slugify import slugify";
    let open = "with open(os.path.join('/srv/pages', name), 'w') as handle:\n        handle.write('draft')";
    let cases: &[(&str, &str, &str, bool)] = &[
        ("plain", library, "name = slugify(heading)", false),
        (
            "options",
            library,
            "name = slugify(heading, max_length=40, separator='_')",
            false,
        ),
        (
            "nested",
            library,
            "with open(os.path.join('/srv/pages', slugify(heading)), 'w') as handle:\n        handle.write('draft')\n    name = None",
            false,
        ),
        (
            "module",
            "import slugify",
            "name = slugify.slugify(heading)",
            false,
        ),
        (
            "django",
            "from django.utils.text import slugify",
            "name = slugify(heading, allow_unicode=True)",
            false,
        ),
        ("raw", library, "name = heading", true),
        // Request text beside the slug in the same expression keeps its path characters.
        (
            "suffix",
            library,
            "name = slugify(heading) + request.form['ext']",
            true,
        ),
        (
            "fallback",
            library,
            "name = slugify(heading) or request.form['fallback']",
            true,
        ),
        (
            "template",
            library,
            "name = f\"{slugify(heading)}/{request.form['sub']}\"",
            true,
        ),
        (
            "pattern",
            library,
            "name = slugify(heading, regex_pattern=r'[^-a-z0-9./]+')",
            true,
        ),
        (
            "separator",
            library,
            "name = slugify(heading, separator='/')",
            true,
        ),
        (
            "replacements",
            library,
            "name = slugify(heading, replacements=[['|', '/']])",
            true,
        ),
        (
            "splat",
            library,
            "options = {}\n    name = slugify(heading, **options)",
            true,
        ),
        (
            "local",
            "\n\ndef slugify(text):\n    return text.strip().lower()",
            "name = slugify(heading)",
            true,
        ),
        (
            "project",
            "from .text import slugify",
            "name = slugify(heading)",
            true,
        ),
    ];
    std::fs::write(root.join("__init__.py"), "").unwrap();
    std::fs::write(
        root.join("text.py"),
        "def slugify(text):\n    return text.strip().lower()\n",
    )
    .unwrap();
    for (name, import, body, _) in cases {
        let body = if body.contains("open(") {
            body.to_string()
        } else {
            format!("{body}\n    {open}")
        };
        std::fs::write(
            root.join(format!("{name}.py")),
            VIEW.replace("IMPORT", import).replace("BODY", &body),
        )
        .unwrap();
    }
    let diags = nyx_scanner::scan_no_index(&root, &test_config(AnalysisMode::Full)).unwrap();
    for (name, _, _, expected) in cases {
        let reported = diags.iter().any(|d| {
            d.id.starts_with("taint-unsanitised-flow")
                && Path::new(&d.path).file_stem().and_then(|s| s.to_str()) == Some(*name)
        });
        assert_eq!(reported, *expected, "{name}");
    }
}
