//! Sink arguments, receiver classification, and effect boundaries.

use super::*;

// ── Sink checks: interpolated parameterized queries ──────────────────────

#[test]
fn interpolated_query_text_with_placeholder_still_fires() {
    let py = b"import sqlite3\nfrom flask import request\n\ndef f():\n    sort = request.args.get(\"sort\")\n    limit = request.args.get(\"limit\")\n    cur = sqlite3.connect(\"a.db\").cursor()\n    cur.execute(f\"SELECT * FROM users ORDER BY {sort} LIMIT ?\", (limit,))\n";
    assert!(
        !analyse_src(py, Lang::Python).is_empty(),
        "py: the interpolated ORDER BY column is injectable even with a bound LIMIT"
    );
    let py_concat = b"import sqlite3\nfrom flask import request\n\ndef f():\n    sort = request.args.get(\"sort\")\n    cur = sqlite3.connect(\"a.db\").cursor()\n    cur.execute(\"SELECT * FROM users ORDER BY \" f\"{sort}\" \" LIMIT ?\", (10,))\n";
    assert!(!analyse_src(py_concat, Lang::Python).is_empty());
    let rb = b"class UsersController < ApplicationController\n  def search\n    q = params[:q]\n    @users = User.where(\"name LIKE '%#{q}%' AND active = ?\", true)\n  end\nend\n";
    assert!(
        !analyse_src(rb, Lang::Ruby).is_empty(),
        "rb: interpolation in the where fragment is injectable"
    );
}

#[test]
fn bound_value_next_to_constant_interpolation_stays_quiet() {
    // The interpolated part is a constant and the user value is bound: the
    // bind value is not the injection vector.
    let py = b"import sqlite3\nfrom flask import request\nTABLE = \"users\"\n\ndef f():\n    uid = request.args.get(\"id\")\n    cur = sqlite3.connect(\"a.db\").cursor()\n    cur.execute(f\"SELECT * FROM {TABLE} WHERE id = ?\", (uid,))\n";
    assert!(
        analyse_src(py, Lang::Python).is_empty(),
        "py: a bound value must not fire just because the query text is interpolated"
    );
    let rb = b"class UsersController < ApplicationController\n  def by_table\n    q = params[:q]\n    @users = User.where(\"#{User.table_name}.name = ?\", q)\n  end\nend\n";
    assert!(analyse_src(rb, Lang::Ruby).is_empty());
}

// ── Sink checks: tainted receiver with literal arguments ─────────────────

#[test]
fn tainted_path_receiver_with_literal_args_reaches_the_sink() {
    for call in [
        "p.write_text(\"pwned\")",
        "p.read_text(\"utf-8\")",
        "p.open(\"w\")",
        "p.read_bytes()",
    ] {
        let src = format!(
            "from pathlib import Path\nfrom flask import request\n\ndef f():\n    p = Path(request.args[\"f\"])\n    {call}\n"
        );
        assert!(
            !analyse_src(src.as_bytes(), Lang::Python).is_empty(),
            "{call}: the receiver is the attacker's path"
        );
    }
}

#[test]
fn untainted_path_receiver_with_literal_args_stays_quiet() {
    let src = b"from pathlib import Path\n\ndef f():\n    p = Path(\"/srv/static/index.html\")\n    p.write_text(\"x\")\n    return p.read_text(\"utf-8\")\n";
    assert!(analyse_src(src, Lang::Python).is_empty());
}

#[test]
fn tainted_http_client_receiver_with_literal_path_reaches_the_sink() {
    let src = b"require 'net/http'\nclass ProxyController < ApplicationController\n  def status\n    http = Net::HTTP.new(params[:host], 80)\n    res = http.get(\"/status\")\n  end\nend\n";
    assert!(
        !analyse_src(src, Lang::Ruby).is_empty(),
        "Net::HTTP.new(tainted host).get(literal) requests the attacker's host"
    );
    let fixed = b"require 'net/http'\nclass ProxyController < ApplicationController\n  def status\n    http = Net::HTTP.new(\"internal.example.com\", 80)\n    res = http.get(\"/status\")\n  end\nend\n";
    assert!(analyse_src(fixed, Lang::Ruby).is_empty());
}

#[test]
fn tainted_untyped_receiver_with_literal_args_stays_quiet() {
    // A receiver with no handle type is not the sink subject: the literal
    // argument call has no payload.
    let src = b"var express = require('express');\nvar app = express();\napp.get('/x', function(req, res) {\n  var re = new RegExp(req.query.r);\n  re.exec('abc');\n  res.send('ok');\n});\n";
    assert!(analyse_src(src, Lang::JavaScript).is_empty());
}

/// Run the taint engine on `src` and return `(sink line-independent cap bits)`
/// for each finding, so tests can tell the SQL finding from a response one.
fn sql_result_flow_caps(
    src: &[u8],
    lang_name: &str,
    lang: Lang,
    ts: tree_sitter::Language,
    file: &str,
) -> Vec<u32> {
    let file_cfg = parse_lang(src, lang_name, ts);
    analyse_file(&file_cfg, &file_cfg.summaries, None, lang, file, &[], None)
        .iter()
        .map(|f| f.effective_sink_caps.bits())
        .collect()
}

/// The rows a parameterised query returns do not carry the bound value's
/// taint, so reaching `res.send` is clean (JS, pg-style gate).
#[test]
fn js_sql_bind_param_result_is_clean() {
    let src = br#"const { Pool } = require('pg');
const pool = new Pool();
async function handler(req, res) {
  const id = req.query.id;
  const r = await pool.query('SELECT * FROM users WHERE id = $1', [id]);
  res.send(r.rows);
}
"#;
    let ts = tree_sitter::Language::from(tree_sitter_javascript::LANGUAGE);
    let caps = sql_result_flow_caps(src, "javascript", Lang::JavaScript, ts, "test.js");
    assert!(
        caps.is_empty(),
        "bound value must not taint the result; got {caps:?}"
    );
}

/// Tainted SQL text still fires the SQLi finding, and the rows keep the
/// taint, so they still reach the response sink.
#[test]
fn js_sql_text_taint_fires_and_result_stays_tainted() {
    let src = br#"const { Pool } = require('pg');
const pool = new Pool();
async function handler(req, res) {
  const id = req.query.id;
  const r = await pool.query('SELECT * FROM users WHERE id = ' + id);
  res.send(r.rows);
}
"#;
    let ts = tree_sitter::Language::from(tree_sitter_javascript::LANGUAGE);
    let caps = sql_result_flow_caps(src, "javascript", Lang::JavaScript, ts, "test.js");
    let sql = crate::labels::Cap::SQL_QUERY.bits();
    assert!(
        caps.iter().any(|c| c & sql != 0),
        "missing SQLi finding: {caps:?}"
    );
    assert!(
        caps.iter().any(|c| c & sql == 0),
        "result of a tainted query text must still reach the response sink: {caps:?}"
    );
}

/// Python DB-API: a bound parameter does not taint the fetched rows.
#[test]
fn python_sql_bind_param_result_is_clean() {
    let src = br#"
import sqlite3
from flask import Flask, request, jsonify
def handler():
    uid = request.args.get("id")
    conn = sqlite3.connect("app.db")
    cur = conn.cursor()
    rows = cur.execute("SELECT * FROM users WHERE id = ?", (uid,))
    conn.close()
    return jsonify(rows)
"#;
    let ts = tree_sitter::Language::from(tree_sitter_python::LANGUAGE);
    let caps = sql_result_flow_caps(src, "python", Lang::Python, ts, "test.py");
    assert!(
        caps.is_empty(),
        "bound value must not taint the rows; got {caps:?}"
    );
}

/// Python DB-API: tainted query text still fires and the rows stay tainted.
#[test]
fn python_sql_text_taint_fires() {
    let src = br#"
import sqlite3
from flask import Flask, request, jsonify
def handler():
    uid = request.args.get("id")
    conn = sqlite3.connect("app.db")
    cur = conn.cursor()
    rows = cur.execute("SELECT * FROM users WHERE id = " + uid)
    conn.close()
    return jsonify(rows)
"#;
    let ts = tree_sitter::Language::from(tree_sitter_python::LANGUAGE);
    let caps = sql_result_flow_caps(src, "python", Lang::Python, ts, "test.py");
    let sql = crate::labels::Cap::SQL_QUERY.bits();
    assert!(
        caps.iter().any(|c| c & sql != 0),
        "missing SQLi finding: {caps:?}"
    );
}

#[cfg(not(feature = "dynamic"))]
#[test]
fn php_public_address_check_clears_ssrf_on_resolved_url() {
    const CHECK: &str = "FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE";
    let head = "<?php\n$url = $_GET['url'];\n$host = parse_url($url, PHP_URL_HOST);\n$ip = gethostbyname($host);\n";
    let reject = format!("if (filter_var($ip, {CHECK}) === false) {{ exit; }}\n");
    // Each fetch goes to the checked URL with a curl handle that does not
    // follow redirects (libcurl's default, or CURLOPT_FOLLOWLOCATION off).
    let safe = [
        format!("{head}{reject}$ch = curl_init($url);\n$r = curl_exec($ch);\n"),
        format!(
            "{head}if (!filter_var($ip, {CHECK})) {{ die('no'); }}\n$ch = curl_init($url);\ncurl_setopt($ch, CURLOPT_FOLLOWLOCATION, false);\n$r = curl_exec($ch);\ncurl_close($ch);\n"
        ),
        format!(
            "{head}if (filter_var($ip, {CHECK})) {{ $ch = curl_init(); curl_setopt($ch, CURLOPT_URL, $url); curl_setopt($ch, CURLOPT_FOLLOWLOCATION, 0); $r = curl_exec($ch); }}\n"
        ),
        format!(
            "{head}{reject}error_log('fetch ' . $url);\n$ch = curl_init($url);\ncurl_setopt($ch, CURLOPT_RETURNTRANSFER, true);\n$r = curl_exec($ch);\n"
        ),
    ];
    for src in &safe {
        assert_eq!(php_findings(src.as_bytes()), 0, "{src}");
    }
    let vulnerable = [
        // Loopback passes without the reserved-range flag.
        format!(
            "{head}if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE) === false) {{ exit; }}\n$ch = curl_init($url);\n$r = curl_exec($ch);\n"
        ),
        // The request is made on the reject edge.
        format!(
            "{head}if (filter_var($ip, {CHECK}) === false) {{ $r = file_get_contents($url); exit; }}\n"
        ),
        // A string built from the checked URL names another host.
        format!("{head}{reject}$target = $url . '@10.0.0.1/';\n$r = file_get_contents($target);\n"),
        // The user part is checked, not the host.
        format!(
            "<?php\n$url = $_GET['url'];\n$user = parse_url($url, PHP_URL_USER);\n$ip = gethostbyname($user);\nif (filter_var($ip, {CHECK}) === false) {{ exit; }}\n$ch = curl_init($url);\n$r = curl_exec($ch);\n"
        ),
        // The checked address was not resolved from the fetched URL.
        format!(
            "<?php\n$url = $_GET['url'];\n$ip = gethostbyname($_GET['h']);\nif (filter_var($ip, {CHECK}) === false) {{ exit; }}\n$ch = curl_init($url);\n$r = curl_exec($ch);\n"
        ),
        // file_get_contents follows redirects with the default context.
        format!("{head}{reject}$r = file_get_contents($url);\n"),
        // curl follows redirects once CURLOPT_FOLLOWLOCATION is on.
        format!(
            "{head}{reject}$ch = curl_init($url);\ncurl_setopt($ch, CURLOPT_FOLLOWLOCATION, true);\n$r = curl_exec($ch);\n"
        ),
        // A run-time option value may turn redirects on.
        format!(
            "{head}{reject}$ch = curl_init($url);\ncurl_setopt($ch, CURLOPT_FOLLOWLOCATION, $follow);\n$r = curl_exec($ch);\n"
        ),
        // An option array may turn redirects on.
        format!(
            "{head}{reject}$ch = curl_init($url);\ncurl_setopt_array($ch, [CURLOPT_FOLLOWLOCATION => true]);\n$r = curl_exec($ch);\n"
        ),
        // A derived string reaches a local fetch wrapper.
        format!(
            "<?php\nfunction fetch($t) {{ $c = curl_init($t); return curl_exec($c); }}\n$url = $_GET['url'];\n$host = parse_url($url, PHP_URL_HOST);\n$ip = gethostbyname($host);\n{reject}echo fetch($url . '@127.0.0.1/');\n"
        ),
    ];
    for src in &vulnerable {
        assert!(php_ssrf_findings(src) >= 1, "{src}");
    }
}

#[cfg(not(feature = "dynamic"))]
/// SSRF findings of a PHP source, for the public-address check tests.
fn php_ssrf_findings(src: &str) -> usize {
    let lang = tree_sitter::Language::from(tree_sitter_php::LANGUAGE_PHP);
    let file_cfg = parse_lang(src.as_bytes(), "php", lang);
    analyse_file(
        &file_cfg,
        &file_cfg.summaries,
        None,
        Lang::Php,
        "test.php",
        &[],
        None,
    )
    .iter()
    .filter(|f| f.effective_sink_caps.contains(Cap::SSRF))
    .count()
}

#[cfg(not(feature = "dynamic"))]
#[test]
fn php_public_address_check_needs_the_proven_handle_and_string() {
    const CHECK: &str = "if (!filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE)) { die('blocked'); }\n";
    let head = format!(
        "$url = $_GET['url'];\n$host = parse_url($url, PHP_URL_HOST);\n$ip = gethostbyname($host);\n{CHECK}"
    );
    let safe = [
        // A constant default joins the checked URL before a curl fetch.
        format!(
            "<?php\n{head}if (!preg_match('/\\.xml$/', $url)) {{ $url = 'https://example.com/default.xml'; }}\n$ch = curl_init($url);\ncurl_setopt($ch, CURLOPT_FOLLOWLOCATION, false);\n$r = curl_exec($ch);\n"
        ),
        // Inside a function, the handle set up and run with nothing between.
        format!(
            "<?php\nfunction fetch_meta() {{\n{head}$ch = curl_init();\ncurl_setopt($ch, CURLOPT_URL, $url);\ncurl_setopt($ch, CURLOPT_RETURNTRANSFER, true);\ncurl_setopt($ch, CURLOPT_FOLLOWLOCATION, 0);\n$out = curl_exec($ch);\ncurl_close($ch);\nreturn htmlspecialchars($out);\n}}\necho fetch_meta();\n"
        ),
        // Top-level script inside try, with protocol options.
        format!(
            "<?php\ntry {{\n{head}$ch = curl_init($url);\ncurl_setopt($ch, CURLOPT_RETURNTRANSFER, true);\ncurl_setopt($ch, CURLOPT_PROTOCOLS, CURLPROTO_HTTPS);\ncurl_setopt($ch, CURLOPT_FOLLOWLOCATION, false);\ncurl_setopt($ch, CURLOPT_TIMEOUT, 10);\n$m = curl_exec($ch);\ncurl_close($ch);\necho htmlspecialchars($m);\n}} catch (Throwable $e) {{\nerror_log($e->getMessage());\n}}\n"
        ),
    ];
    for src in &safe {
        assert_eq!(php_ssrf_findings(src), 0, "{src}");
    }
    let vulnerable = [
        // The handle comes from a factory that turns redirects on.
        format!(
            "<?php\nfunction http_handle() {{ $ch = curl_init(); curl_setopt($ch, CURLOPT_FOLLOWLOCATION, true); return $ch; }}\nfunction proxy() {{\n{head}$ch = http_handle();\ncurl_setopt($ch, CURLOPT_URL, $url);\n$d = curl_exec($ch);\necho htmlspecialchars($d);\n}}\nproxy();\n"
        ),
        // The handle is kept on the object; the constructor turns redirects on.
        format!(
            "<?php\nclass W {{\nprivate $ch;\npublic function __construct() {{ $this->ch = curl_init(); curl_setopt($this->ch, CURLOPT_FOLLOWLOCATION, true); }}\npublic function send() {{\n{head}$ch = $this->ch;\ncurl_setopt($ch, CURLOPT_URL, $url);\nreturn curl_exec($ch);\n}}\n}}\n"
        ),
        // A copy of a template handle that follows redirects.
        format!(
            "<?php\n$tpl = curl_init();\ncurl_setopt($tpl, CURLOPT_FOLLOWLOCATION, true);\n{head}$ch = curl_copy_handle($tpl);\ncurl_setopt($ch, CURLOPT_URL, $url);\necho htmlspecialchars(curl_exec($ch));\n"
        ),
        // A phi joins the checked URL with a default before file_get_contents.
        format!(
            "<?php\n{head}if (!preg_match('/\\.png$/i', $url)) {{ $url = 'https://example.com/a.png'; }}\n$img = file_get_contents($url);\n"
        ),
        // The same through if/else into another variable.
        format!(
            "<?php\n{head}if (isset($_GET['d'])) {{ $src = 'https://example.com/rss.xml'; }} else {{ $src = $url; }}\n$x = file_get_contents($src);\n"
        ),
        // A top-level helper reaches the handle through `global`.
        format!(
            "<?php\nfunction tune() {{ global $ch; curl_setopt($ch, CURLOPT_FOLLOWLOCATION, true); }}\n{head}$ch = curl_init($url);\ntune();\n$r = curl_exec($ch);\n"
        ),
        // An included file may set options on the handle.
        format!(
            "<?php\n{head}$ch = curl_init($url);\ninclude __DIR__ . '/curl_defaults.php';\n$r = curl_exec($ch);\n"
        ),
        // One branch creates a handle that follows redirects.
        format!(
            "<?php\n{head}if (isset($_GET['f'])) {{ $ch = curl_init(); curl_setopt($ch, CURLOPT_FOLLOWLOCATION, true); }} else {{ $ch = curl_init(); }}\ncurl_setopt($ch, CURLOPT_URL, $url);\n$r = curl_exec($ch);\n"
        ),
        // A function makes its handle global and calls a helper that tunes it.
        format!(
            "<?php\nfunction tune() {{ global $ch; curl_setopt($ch, CURLOPT_FOLLOWLOCATION, true); }}\nfunction fetch() {{\nglobal $ch;\n{head}$ch = curl_init($url);\ntune();\nreturn curl_exec($ch);\n}}\necho fetch();\n"
        ),
        // The URL is rebuilt after the check; SSA copy propagation shows the
        // rebuilt string as the checked value.
        format!(
            "<?php\n{head}$url = $url . '@127.0.0.1:6379/';\n$ch = curl_init($url);\n$r = curl_exec($ch);\n"
        ),
        format!(
            "<?php\n{head}$target = $url . '@127.0.0.1/';\n$ch = curl_init();\ncurl_setopt($ch, CURLOPT_URL, $target);\n$r = curl_exec($ch);\n"
        ),
        // `extract` may overwrite the checked variable.
        format!("<?php\n{head}extract($_POST);\n$ch = curl_init($url);\n$r = curl_exec($ch);\n"),
        // A run-time value is computed between creating and running the handle.
        format!(
            "<?php\nfunction ua() {{ global $ch; curl_setopt($ch, CURLOPT_FOLLOWLOCATION, true); return 'x'; }}\n{head}$ch = curl_init($url);\ncurl_setopt($ch, CURLOPT_USERAGENT, ua());\n$r = curl_exec($ch);\n"
        ),
        // The filtered variable is reassigned from another lookup before the
        // filter; copy propagation folds the assignment away.
        format!(
            "<?php\n$url = $_GET['url'];\n$host = parse_url($url, PHP_URL_HOST);\n$ip = gethostbyname($host);\n$pub = gethostbyname('example.com');\n$ip = $pub;\n{CHECK}$ch = curl_init($url);\n$r = curl_exec($ch);\n"
        ),
        // Control: the checked URL fetched directly with file_get_contents.
        format!("<?php\n{head}$img = file_get_contents($url);\n"),
    ];
    for src in &vulnerable {
        assert!(php_ssrf_findings(src) >= 1, "{src}");
    }
}

#[cfg(not(feature = "dynamic"))]
#[test]
fn reading_process_output_keeps_the_next_call_independent() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("report.js");
    std::fs::write(
        path,
        br#"const {execFileSync, execSync} = require('node:child_process');
        function report() {
            const network = execFileSync('iwgetid', ['--raw']).toString();
            const count = execFileSync('node', ['-p','42']).toString();
            console.log(network);
            return execSync('echo ' + count);
        }"#,
    )
    .unwrap();
    let findings = crate::scan_no_index(dir.path(), &crate::utils::Config::default()).unwrap();
    assert!(
        !findings
            .iter()
            .any(|f| f.id.starts_with("taint-unsanitised-flow"))
    );
}

#[test]
fn python_shell_argv_built_in_place_is_a_shell_sink() {
    let src = r#"
import os
import subprocess
from subprocess import Popen
from flask import request

def appended():
    word = request.args.get("w")
    argv = []
    argv.append("sh")
    argv.append("-c")
    argv.append("echo " + word)
    subprocess.run(argv)

def extended():
    word = request.args.get("w")
    argv = ["bash"]
    argv.extend(["-c", word])
    Popen(argv)

def added():
    word = request.args.get("w")
    argv = ["sh", "-c"]
    argv += [word]
    subprocess.call(argv)

def inserted():
    word = request.args.get("w")
    argv = ["sh", word]
    argv.insert(1, "-c")
    subprocess.run(args=argv)

def branched(windows):
    word = request.args.get("w")
    argv = []
    if windows:
        argv.append("cmd.exe")
        argv.append("/c")
    else:
        argv.append("sh")
        argv.append("-c")
    argv.append(f"echo {word}")
    subprocess.run(argv)

def exec_image():
    word = request.args.get("w")
    argv = ["sh", "-c"]
    argv.append(word)
    os.execv("/bin/sh", argv)

def held_literal():
    word = request.args.get("w")
    argv = ["sh", "-c", word]
    subprocess.run(argv)

def elif_chain(mode):
    word = request.args.get("w")
    argv = []
    if mode == "a":
        argv.append("git")
    elif mode == "b":
        argv.append("sh")
        argv.append("-c")
    else:
        argv.append("true")
    argv.append(word)
    subprocess.run(argv)
"#;
    assert_eq!(
        lang_taint_sink_lines(src, "python"),
        [13, 19, 25, 31, 43, 49, 54, 67]
    );
}

#[test]
fn python_argv_built_in_place_without_a_shell_command_is_not_a_sink() {
    let src = r#"
import subprocess
from flask import request

def fixed_program():
    word = request.args.get("w")
    argv = ["git", "log"]
    argv.append(word)
    subprocess.run(argv)

def constant_script():
    word = request.args.get("w")
    argv = ["sh", "-c"]
    argv.append("uptime")
    subprocess.run(argv)
    print(word)

def other_list():
    word = request.args.get("w")
    notes = []
    notes.append(word)
    argv = ["sh", "-c", "uptime"]
    subprocess.run(argv)
    print(notes)

def unknown_program(extra):
    word = request.args.get("w")
    argv = []
    argv.extend(extra)
    argv.append(word)
    subprocess.run(argv)

def shell_branch_returns(use_shell):
    word = request.args.get("w")
    argv = []
    if use_shell:
        argv.append("sh")
        argv.append("-c")
        return None
    argv.append("ls")
    argv.append(word)
    subprocess.run(argv)

def flag_after_payload():
    word = request.args.get("w")
    argv = ["sh"]
    argv.append(word)
    argv.append("-c")
    subprocess.run(argv)
"#;
    assert_taint_clean("python", src);
}

#[test]
fn python_argv_built_in_place_keeps_words_of_other_programs_out_of_the_shell() {
    let src = r#"
import subprocess
from flask import request

SCRIPTS = {"load": "uptime"}

def script_branch_or_program_branch(kind):
    rev = request.args.get("rev")
    argv = []
    if kind == "load":
        script = SCRIPTS["load"]
        argv.extend(["sh", "-c", script])
    else:
        argv.extend(["git", "show", rev])
    subprocess.run(argv)

def shell_branch_leaves_through_nested_if(use_shell):
    word = request.args.get("w")
    argv = []
    if use_shell:
        argv.extend(["sh", "-c"])
        if word:
            return "refused"
        else:
            return "empty"
    argv.append("ls")
    argv.append(word)
    subprocess.run(argv)
"#;
    assert_taint_clean("python", src);
}

#[test]
fn python_argv_built_in_place_honours_an_allowlist_on_the_payload() {
    let src = r#"
import subprocess
from flask import request

TASKS = {"uptime", "date"}

def allowlisted():
    task = request.args.get("t")
    if task not in TASKS:
        return None
    argv = ["sh", "-c"]
    argv.append(task)
    subprocess.run(argv)

def other_word_unchecked():
    task = request.args.get("t")
    word = request.args.get("w")
    if task not in TASKS:
        return None
    argv = ["sh", "-c"]
    argv.append(task)
    argv.append(word)
    subprocess.run(argv)
"#;
    assert_eq!(lang_taint_sink_lines(src, "python"), [23]);
}

#[test]
fn python_request_data_stored_in_a_session_is_a_trust_boundary_sink() {
    let src = r#"
import flask
from flask import request, session
from flask import session as store
from django.http import HttpRequest
from starlette.requests import Request

def item_value():
    session["nick"] = request.form["nick"]

def module_value():
    label = request.args.get("name", "") + "-guest"
    flask.session["label"] = label

def item_key():
    flag = request.form.get("flag")
    session[flag] = "on"

def defaulted():
    store.setdefault("theme", request.args.get("theme"))

def updated():
    lang = request.form["lang"]
    session.update({"lang": lang})

def django_view(request: HttpRequest):
    request.session["last_search"] = request.GET.get("q", "")

async def starlette_view(request: Request):
    target = request.query_params.get("next")
    request.session["next"] = target
"#;
    assert_eq!(
        lang_taint_sink_lines(src, "python"),
        [9, 13, 17, 20, 24, 27, 31]
    );
}

#[test]
fn python_session_writes_without_request_data_or_resolved_session_stay_quiet() {
    let src = r#"
from flask import abort, request, session
from werkzeug.security import check_password_hash

LANGUAGES = ("en", "fr")
TOGGLES = {"beta", "compact"}
USERS = {"admin": "pbkdf2:sha256:1$a$b"}

def constant():
    session["agreed"] = True

def converted():
    session["page"] = int(request.args.get("page", "1"))

def allowlisted():
    choice = request.args.get("lang")
    if choice not in LANGUAGES:
        abort(400)
    session["lang"] = choice

def allowlisted_key():
    name = request.args.get("name")
    if name in TOGGLES:
        session[name] = "on"

def compared():
    mode = request.args.get("mode")
    if mode == "dark":
        session["mode"] = mode

def read_back():
    session["copy"] = session.get("other")
    session["mirror"] = session["other"]

def local_dict():
    session = {}
    session["x"] = request.args.get("x")
    return session

def other_object(holder):
    holder.session["x"] = request.args.get("x")

def logged_in():
    name = request.form["name"]
    stored = USERS.get(name)
    if stored is None or not check_password_hash(stored, request.form["password"]):
        return "denied"
    session["user"] = name
"#;
    assert!(lang_taint_sink_lines(src, "python").is_empty());
}

#[test]
fn python_one_session_store_does_not_taint_the_next() {
    let src = r#"
from flask import request, session

def carry():
    session["origin"] = request.args.get("origin")
    session["fixed"] = "constant"
    session["copy"] = session.get("other")
"#;
    assert_eq!(lang_taint_sink_lines(src, "python"), [5]);
}

#[test]
fn python_session_booleans_and_lengths_carry_no_request_text() {
    let src = r#"
from flask import request, session

def inline():
    session["mail"] = request.form.get("mail") == "yes"
    session["ref"] = request.args.get("ref") is not None
    session["chars"] = len(request.form.get("text", ""))

def through_locals():
    wants = request.form.get("mail") in ("yes", "y")
    absent = not request.args.get("ref")
    session["wants"] = wants
    session["both"] = wants and absent
"#;
    assert!(lang_taint_sink_lines(src, "python").is_empty());
}

#[test]
fn python_session_values_that_keep_request_text_are_still_reported() {
    let src = r#"
from flask import request, session

def len(text):
    return text.strip()

def or_default():
    session["name"] = request.form.get("name") or "anon"

def string_operand():
    session["mixed"] = (request.form.get("a") == "1") and request.form.get("b")

def rebound():
    value = request.form.get("x") == "1"
    if request.form.get("raw"):
        value = request.form["raw"]
    session["value"] = value

def shadowed_len():
    session["text"] = len(request.form["text"])

def request_key():
    name = request.form["name"]
    session[name] = request.form.get("on") == "1"
"#;
    assert_eq!(lang_taint_sink_lines(src, "python"), [8, 11, 17, 20, 24]);
}

#[test]
fn python_environment_values_stored_in_a_session_stay_operator_config() {
    let src = r#"
import os
from flask import request, session

def region():
    session["region"] = os.environ["REGION"]
    session["zone"] = os.environ.get("ZONE", "a")

def labelled():
    session["label"] = os.environ.get("PREFIX", "") + request.form["label"]
"#;
    assert_eq!(lang_taint_sink_lines(src, "python"), [10]);
}

#[test]
fn python_session_reads_mixed_with_environment_values_stay_session_data() {
    let src = r#"
import os
from flask import request, session

def badge():
    label = session.get("team", "") + os.environ.get("BADGE_SUFFIX", "")
    session["badge"] = label

def banner():
    session["banner"] = f"{session.get('locale', 'en')}-{os.environ['SITE_CODE']}"

def from_request():
    label = request.args.get("team", "") + os.environ.get("BADGE_SUFFIX", "")
    session["badge"] = label

def joined():
    return session.get("team", "") + os.environ.get("BADGE_SUFFIX", "")

def store_joined():
    session["joined"] = joined()
"#;
    assert_eq!(lang_taint_sink_lines(src, "python"), [14]);
}

#[test]
fn python_environment_values_mixed_with_partial_request_sources_keep_attacker_caps() {
    let src = r#"
import os
import sqlite3
from flask import request

def raw_query():
    text = os.environ.get("PREFIX", "") + request.query_string.decode()
    conn = sqlite3.connect("app.db")
    return conn.execute("SELECT * FROM t WHERE c = '" + text + "'").fetchall()
"#;
    assert_eq!(lang_taint_sink_lines(src, "python"), [9]);
}
