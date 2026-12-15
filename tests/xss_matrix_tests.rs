//! Static HTML output checks across the supported source grammars.

mod common;

use common::scan_fixture_dir;
use nyx_scanner::commands::scan::Diag;
use nyx_scanner::labels::Cap;
use nyx_scanner::utils::config::AnalysisMode;
use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::path::Path;

const EXPECTED: &str = "expected HTML finding";

fn is_html_finding(diag: &Diag) -> bool {
    // The EJS structural rule has no taint evidence.
    diag.evidence
        .as_ref()
        .is_some_and(|evidence| evidence.sink_caps & Cap::HTML_ESCAPE.bits() != 0)
        || diag.id == "js.xss.ejs_unescaped"
}

fn assert_html_lines(file: &str, source: &str, supporting_files: &[(&str, &str)]) {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join(file), source).unwrap();
    for (name, contents) in supporting_files {
        std::fs::write(dir.path().join(name), contents).unwrap();
    }

    let expected: BTreeSet<_> = source
        .lines()
        .enumerate()
        .filter_map(|(index, line)| line.contains(EXPECTED).then_some(index + 1))
        .collect();
    assert!(!expected.is_empty(), "{file} has no positive HTML control");

    let findings = scan_fixture_dir(dir.path(), AnalysisMode::Full);
    let actual: BTreeSet<_> = findings
        .iter()
        .filter(|diag| {
            Path::new(&diag.path).file_name() == Some(OsStr::new(file)) && is_html_finding(diag)
        })
        .map(|diag| diag.line)
        .collect();
    assert_eq!(actual, expected, "{file}: {findings:#?}");

    let report = nyx_scanner::output::build_findings_json(&findings, &[], None);
    let reported: BTreeSet<_> = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|finding| {
            finding["path"]
                .as_str()
                .is_some_and(|path| std::path::Path::new(path).ends_with(file))
                && finding["cwes"] == serde_json::json!([79])
        })
        .map(|finding| finding["line"].as_u64().unwrap() as usize)
        .collect();
    assert_eq!(reported, expected, "{file} CWE-79 report");
}

#[test]
fn javascript_distinguishes_html_from_dom_text() {
    assert_html_lines(
        "preview.js",
        r#"
const escapeHtml = require('escape-html');

function preview() {
    const message = location.hash;
    document.getElementById('raw').innerHTML = '<p>' + message + '</p>'; // expected HTML finding
    document.getElementById('escaped').innerHTML = '<p>' + escapeHtml(message) + '</p>';
    document.getElementById('text').textContent = message;
}
"#,
        &[],
    );
}

#[test]
fn typescript_distinguishes_nest_html_from_plain_text() {
    assert_html_lines(
        "preview.ts",
        r#"
import { Controller, Get, Header, Query } from '@nestjs/common';
import escapeHtml from 'escape-html';

@Controller()
class Preview {
    @Get('/preview')
    @Header('Content-Type', 'text/html')
    preview(@Query('message') message: string) {
        return '<p>' + message + '</p>'; // expected HTML finding
    }

    @Get('/escaped')
    @Header('Content-Type', 'text/html')
    escaped(@Query('message') message: string) {
        const label = escapeHtml(message);
        return '<p>' + label + '</p>';
    }

    @Get('/text')
    @Header('Content-Type', 'text/plain')
    text(@Query('message') message: string) {
        return message;
    }
}
"#,
        &[],
    );
}

#[test]
fn tsx_distinguishes_raw_markup_from_escaped_children() {
    assert_html_lines(
        "preview.tsx",
        r#"
import React from 'react';
import escapeHtml from 'escape-html';

export function Preview() {
    const message = location.hash;
    return <p dangerouslySetInnerHTML={{ __html: message }} />; // expected HTML finding
}

export function EscapedPreview() {
    const message = location.hash;
    const label = escapeHtml(message);
    return <p dangerouslySetInnerHTML={{ __html: label }} />;
}

export function TextPreview() {
    const message = location.hash;
    return <p>{message}</p>;
}
"#,
        &[],
    );
}

#[test]
fn python_distinguishes_flask_html_from_plain_text() {
    assert_html_lines(
        "preview.py",
        r#"
from flask import Flask, request
from markupsafe import escape

app = Flask(__name__)

@app.get('/preview')
def preview():
    message = request.args.get('message', '')
    return f'<p>{message}</p>'  # expected HTML finding

@app.get('/escaped')
def escaped():
    message = escape(request.args.get('message', ''))
    return f'<p>{message}</p>'

@app.get('/text')
def text():
    message = request.args.get('message', '')
    return message, 200, {'Content-Type': 'text/plain; charset=utf-8'}
"#,
        &[],
    );
}

#[test]
fn java_distinguishes_spring_html_from_plain_text() {
    assert_html_lines(
        "Preview.java",
        r#"
import static org.apache.commons.text.StringEscapeUtils.escapeHtml4;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class Preview {
    @GetMapping(value = "/preview", produces = "text/html")
    public String preview(@RequestParam("message") String message) {
        return "<p>" + message + "</p>"; // expected HTML finding
    }

    @GetMapping(value = "/escaped", produces = "text/html")
    public String escaped(@RequestParam("message") String message) {
        return "<p>" + escapeHtml4(message) + "</p>";
    }

    @GetMapping(value = "/text", produces = "text/plain")
    public String text(@RequestParam("message") String message) {
        return message;
    }
}
"#,
        &[],
    );
}

#[test]
fn go_distinguishes_html_responses_from_plain_text() {
    assert_html_lines(
        "preview.go",
        r#"
package preview

import (
    "html"
    "net/http"
)

func preview(w http.ResponseWriter, r *http.Request) {
    message := r.URL.Query().Get("message")
    w.Header().Set("Content-Type", "text/html; charset=utf-8")
    w.Write([]byte("<p>" + message + "</p>")) // expected HTML finding
}

func escaped(w http.ResponseWriter, r *http.Request) {
    message := r.URL.Query().Get("message")
    w.Header().Set("Content-Type", "text/html; charset=utf-8")
    w.Write([]byte("<p>" + html.EscapeString(message) + "</p>"))
}

func text(w http.ResponseWriter, r *http.Request) {
    message := r.URL.Query().Get("message")
    w.Header().Set("Content-Type", "text/plain; charset=utf-8")
    w.Write([]byte(message))
}
"#,
        &[],
    );
}

#[test]
fn php_distinguishes_echo_from_escaped_echo_and_logging() {
    assert_html_lines(
        "preview.php",
        r#"
<?php
function preview() {
    $message = $_GET['message'];
    echo '<p>' . $message . '</p>'; // expected HTML finding
}

function escaped() {
    $message = htmlspecialchars($_GET['message'], ENT_QUOTES, 'UTF-8');
    echo '<p>' . $message . '</p>';
}

function log_message() {
    error_log($_GET['message']);
}
"#,
        &[],
    );
}

#[test]
fn ruby_distinguishes_raw_html_from_escaped_html_and_text() {
    assert_html_lines(
        "preview.rb",
        r#"
require 'cgi'

def preview(params)
  message = params[:message]
  raw("<p>#{message}</p>") # expected HTML finding
end

def escaped(params)
  message = CGI.escapeHTML(params[:message])
  raw("<p>#{message}</p>")
end

def text(params)
  message = params[:message]
  puts(message)
  print(message)
end
"#,
        &[],
    );
}

#[test]
fn rust_distinguishes_axum_html_from_plain_text() {
    assert_html_lines(
        "preview.rs",
        r#"
use axum::extract::Path;
use axum::response::Html;

pub async fn preview(Path(message): Path<String>) -> Html<String> {
    Html(format!("<p>{}</p>", message)) // expected HTML finding
}

pub async fn escaped(Path(message): Path<String>) -> Html<String> {
    let label = html_escape::encode_safe(&message);
    Html(format!("<p>{}</p>", label))
}

pub async fn text(Path(message): Path<String>) -> String {
    message
}
"#,
        &[(
            "Cargo.toml",
            r#"
[package]
name = "preview"
version = "0.0.0"
edition = "2021"

[dependencies]
axum = "0.7"
html-escape = "0.2"
"#,
        )],
    );
}

// Exercise the modeled Mongoose body slot and keep response headers,
// status, plain text, and already escaped body data outside the finding.
const NATIVE_PREVIEW: &str = r#"
#include "mongoose.h"
#include <stdlib.h>

const char *sanitize_html(const char *message);

void preview(struct mg_connection *connection) {
    const char *message = getenv("QUERY_STRING");
    if (!message) return;
    mg_http_reply(connection, 200, "Content-Type: text/html\r\n", "%s", message); // expected HTML finding
    const char *escaped = sanitize_html(message);
    mg_http_reply(connection, 200, "Content-Type: text/html\r\n", "%s", escaped);
    mg_http_reply(connection, 200, "Content-Type: text/plain\r\n", "%s", message);
    mg_http_reply(connection, atoi(message), "Content-Type: text/html\r\n", "%s", "Hello");
    mg_http_reply(connection, 200, message, "%s", "Hello");
    mg_http_reply(connection, 200, "Content-Type: text/html\r\n", "%s", "Hello", message);
}
"#;

#[test]
fn c_distinguishes_html_reply_from_escaped_html_and_text() {
    assert_html_lines("preview.c", NATIVE_PREVIEW, &[]);
}

#[test]
fn cpp_distinguishes_html_reply_from_escaped_html_and_text() {
    assert_html_lines("preview.cpp", NATIVE_PREVIEW, &[]);
}

#[test]
fn ejs_distinguishes_raw_interpolation_from_escaped_interpolation() {
    assert_html_lines(
        "preview.ejs",
        r#"<p><%- message %></p><%# expected HTML finding %>
<p><%= message %></p>
"#,
        &[],
    );
}
