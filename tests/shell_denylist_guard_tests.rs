//! A rejection of shell metacharacters guards a shell command only when the
//! rejected characters cover command separators, substitutions and
//! redirections (`; | & newline`, `` ` `` and `$`, `>` and `<`).  A partial
//! list leaves `$(..)`, a backtick or a newline open.  Conditions written as
//! a `||` chain are split, so the characters add up along the path.  A value
//! the shell runs as its whole command or script stays dangerous with any
//! denylist, because a single command contains no metacharacter.

mod common;

use common::scan_fixture_dir;
use nyx_scanner::labels::Cap;
use nyx_scanner::utils::config::AnalysisMode;

/// Scan `source` as `filename` and check every line that ends in a
/// `<comment> report` or `<comment> clean` marker against the shell
/// findings reported on that line.
fn assert_shell_findings(filename: &str, comment: &str, source: &str) {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join(filename), source).unwrap();
    let results = scan_fixture_dir(dir.path(), AnalysisMode::Full);
    let mut marked = 0;
    for (index, text) in source.lines().enumerate() {
        let Some((_, marker)) = text.rsplit_once(comment) else {
            continue;
        };
        let expected = match marker.trim() {
            "report" => true,
            "clean" => false,
            _ => continue,
        };
        marked += 1;
        let line = index + 1;
        let shell = results.iter().any(|diag| {
            diag.line == line
                && (diag.id.starts_with("taint-") || diag.id == "cfg-unguarded-sink")
                && diag
                    .evidence
                    .as_ref()
                    .is_some_and(|evidence| evidence.sink_caps & Cap::SHELL_ESCAPE.bits() != 0)
        });
        assert_eq!(shell, expected, "{filename} line {line}\n{results:#?}");
    }
    assert!(marked > 0, "{filename} has no markers");
}

#[test]
fn rust_command_needs_the_full_metacharacter_set() {
    assert_shell_findings(
        "lookup.rs",
        "// ",
        r#"
use actix_web::HttpRequest;
use std::process::Command;

pub fn partial(req: HttpRequest) {
    let host = req.query_string().to_string();
    if host.contains(';') || host.contains('&') || host.contains('|') {
        return;
    }
    Command::new("sh").arg("-c").arg(format!("nslookup {}", host)).output().unwrap(); // report
}

pub fn without_redirection(req: HttpRequest) {
    let host = req.query_string().to_string();
    if host.contains(';') || host.contains('&') || host.contains('|') || host.contains('$')
        || host.contains('`') || host.contains('\n')
    {
        return;
    }
    Command::new("sh").arg("-c").arg(format!("nslookup {}", host)).output().unwrap(); // report
}

pub fn complete(req: HttpRequest) {
    let host = req.query_string().to_string();
    if host.contains(';') || host.contains('&') || host.contains('|') || host.contains('$')
        || host.contains('`') || host.contains('\n') || host.contains('>') || host.contains('<')
    {
        return;
    }
    Command::new("sh").arg("-c").arg(format!("nslookup {}", host)).output().unwrap(); // clean
}

pub fn split_over_statements(req: HttpRequest) {
    let host = req.query_string().to_string();
    if host.contains(';') || host.contains('&') || host.contains('|') || host.contains('$') {
        return;
    }
    if host.contains('`') || host.contains('\n') || host.contains('>') || host.contains('<') {
        return;
    }
    Command::new("sh").arg("-c").arg(format!("nslookup {}", host)).output().unwrap(); // clean
}

pub fn one_branch_only(req: HttpRequest, strict: bool) {
    let host = req.query_string().to_string();
    if strict {
        if host.contains(';') || host.contains('&') || host.contains('|') || host.contains('$')
            || host.contains('`') || host.contains('\n') || host.contains('>') || host.contains('<')
        {
            return;
        }
    }
    Command::new("sh").arg("-c").arg(format!("nslookup {}", host)).output().unwrap(); // report
}

pub fn whole_script(req: HttpRequest) {
    let script = req.query_string().to_string();
    if script.contains(';') || script.contains('&') || script.contains('|') || script.contains('$')
        || script.contains('`') || script.contains('\n') || script.contains('>') || script.contains('<')
    {
        return;
    }
    Command::new("sh").arg("-c").arg(&script).output().unwrap(); // report
}
"#,
    );
}

#[test]
fn python_shell_needs_the_full_metacharacter_set() {
    assert_shell_findings(
        "lookup.py",
        "# ",
        r#"
import os
from flask import Flask, request

app = Flask(__name__)


@app.route("/partial")
def partial():
    host = request.args.get("host", "")
    if ";" in host or "|" in host or "&" in host:
        return "bad"
    os.system("nslookup " + host)  # report
    return "ok"


@app.route("/complete")
def complete():
    host = request.args.get("host", "")
    if ";" in host or "|" in host or "&" in host or "$" in host or "`" in host or ">" in host or "<" in host or "\n" in host:
        return "bad"
    os.system("nslookup " + host)  # clean
    return "ok"


@app.route("/whole")
def whole():
    command = request.args.get("command", "")
    if ";" in command or "|" in command or "&" in command or "$" in command or "`" in command or ">" in command or "<" in command or "\n" in command:
        return "bad"
    os.system(command)  # report
    return "ok"
"#,
    );
}

#[test]
fn javascript_exec_needs_the_full_metacharacter_set() {
    assert_shell_findings(
        "lookup.js",
        "// ",
        r#"
const { exec } = require('child_process');
const app = require('express')();

app.get('/partial', (req, res) => {
    const host = String(req.query.host);
    if (host.includes(';') || host.includes('|') || host.includes('&')) return res.end();
    exec('nslookup ' + host); // report
    res.end();
});

app.get('/complete', (req, res) => {
    const host = String(req.query.host);
    if (host.includes(';') || host.includes('|') || host.includes('&') || host.includes('$')
        || host.includes('`') || host.includes('>') || host.includes('<') || host.includes('\n')) {
        return res.end();
    }
    exec('nslookup ' + host); // clean
    res.end();
});

app.get('/whole', (req, res) => {
    const command = String(req.query.command);
    if (command.includes(';') || command.includes('|') || command.includes('&') || command.includes('$')
        || command.includes('`') || command.includes('>') || command.includes('<') || command.includes('\n')) {
        return res.end();
    }
    exec(command); // report
    res.end();
});
"#,
    );
}

#[test]
fn ruby_system_needs_the_full_metacharacter_set() {
    assert_shell_findings(
        "lookup_controller.rb",
        "# ",
        r#"
class LookupController < ApplicationController
  def partial
    host = params[:host]
    if host.include?(";") || host.include?("|") || host.include?("&")
      return
    end
    system("nslookup #{host}") # report
  end

  def complete
    host = params[:host]
    if host.include?(";") || host.include?("|") || host.include?("&") || host.include?("$") || host.include?("`") || host.include?(">") || host.include?("<") || host.include?("\n")
      return
    end
    system("nslookup #{host}") # clean
  end
end
"#,
    );
}

#[test]
fn java_process_builder_needs_the_full_metacharacter_set() {
    assert_shell_findings(
        "Lookup.java",
        "// ",
        r#"
import java.io.IOException;
import javax.servlet.http.HttpServletRequest;

public class Lookup {
    void partial(HttpServletRequest request) throws IOException {
        String host = request.getParameter("host");
        if (host.contains(";") || host.contains("|") || host.contains("&")) {
            return;
        }
        new ProcessBuilder("sh", "-c", "nslookup " + host).start(); // report
    }

    void complete(HttpServletRequest request) throws IOException {
        String host = request.getParameter("host");
        if (host.contains(";") || host.contains("|") || host.contains("&") || host.contains("$")
                || host.contains("`") || host.contains(">") || host.contains("<") || host.contains("\n")) {
            return;
        }
        new ProcessBuilder("sh", "-c", "nslookup " + host).start(); // clean
    }
}
"#,
    );
}

#[test]
fn php_partial_regex_class_does_not_guard_system() {
    assert_shell_findings(
        "lookup.php",
        "// ",
        r#"<?php
$host = $_GET['host'];
if (preg_match('/[;&|]/', $host)) {
    exit(1);
}
system("nslookup " . $host); // report
"#,
    );
}
