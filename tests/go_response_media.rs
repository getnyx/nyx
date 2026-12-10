//! Go response writes after a literal non-HTML `Content-Type`.
//!
//! A line ending in `// report` must carry an HTML finding
//! (`taint-unsanitised-flow` or `cfg-unguarded-sink` with the HTML cap);
//! every other line must carry none.

mod common;

use common::test_config;
use nyx_scanner::{scan_no_index, utils::config::AnalysisMode};

const HTML_ESCAPE: u32 = 2;

fn html_lines(file: &str, code: &str) -> Vec<usize> {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join(file), code).unwrap();
    let mut cfg = test_config(AnalysisMode::Full);
    cfg.scanner.verify = false;
    let mut lines: Vec<_> = scan_no_index(dir.path(), &cfg)
        .unwrap()
        .into_iter()
        .filter(|f| f.id.starts_with("taint-unsanitised-flow") || f.id == "cfg-unguarded-sink")
        .filter(|f| {
            f.evidence
                .as_ref()
                .is_some_and(|e| e.sink_caps & HTML_ESCAPE != 0)
        })
        .map(|f| f.line)
        .collect();
    lines.sort_unstable();
    lines.dedup();
    lines
}

fn marked(code: &str) -> Vec<usize> {
    code.lines()
        .enumerate()
        .filter(|(_, line)| line.trim_end().ends_with("// report"))
        .map(|(i, _)| i + 1)
        .collect()
}

#[test]
fn literal_non_html_type_set_before_commit_clears_the_html_sink() {
    let code = r#"package notes

import (
	"fmt"
	"io"
	"net/http"
)

func PlainEcho(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Write([]byte(r.FormValue("note")))
}

func JSONReply(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/problem+json")
	fmt.Fprintf(w, "{\"detail\": %q}", r.FormValue("detail"))
}

func CSVRow(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("content-type", "Text/CSV")
	io.WriteString(w, r.FormValue("row"))
}

func EitherDownload(w http.ResponseWriter, r *http.Request) {
	if r.FormValue("raw") != "" {
		w.Header().Set("Content-Type", "application/octet-stream")
	} else {
		w.Header().Set("Content-Type", "text/plain")
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Add("Vary", "Accept")
	w.WriteHeader(http.StatusOK)
	w.WriteString(r.FormValue("body"))
}

func Repeat(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain")
	body, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, "unreadable", http.StatusBadRequest)
		return
	}
	for i := 0; i < 2; i++ {
		w.Write(body)
	}
}

func ErrorThenMore(w http.ResponseWriter, r *http.Request) {
	http.Error(w, "gone", http.StatusGone)
	fmt.Fprintln(w, r.FormValue("why"))
}

func NoType(w http.ResponseWriter, r *http.Request) {
	w.Write([]byte(r.FormValue("note"))) // report
}

func HTMLType(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Write([]byte(r.FormValue("note"))) // report
}

func SVGType(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "image/svg+xml")
	w.Write([]byte(r.FormValue("note"))) // report
}

func XMLType(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/xml")
	io.WriteString(w, r.FormValue("note")) // report
}

func StreamType(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/event-stream")
	fmt.Fprintf(w, "data: %s\n\n", r.FormValue("note")) // report
}

func NamedType(w http.ResponseWriter, r *http.Request) {
	kind := "text/plain"
	w.Header().Set("Content-Type", kind)
	w.Write([]byte(r.FormValue("note"))) // report
}

func OneArm(w http.ResponseWriter, r *http.Request) {
	if r.FormValue("plain") != "" {
		w.Header().Set("Content-Type", "text/plain")
	}
	w.Write([]byte(r.FormValue("note"))) // report
}

func SwitchWithoutDefault(w http.ResponseWriter, r *http.Request) {
	switch r.FormValue("format") {
	case "text":
		w.Header().Set("Content-Type", "text/plain")
	case "json":
		w.Header().Set("Content-Type", "application/json")
	}
	w.Write([]byte(r.FormValue("note"))) // report
}

func HeaderAfterCommit(w http.ResponseWriter, r *http.Request) {
	w.WriteHeader(http.StatusAccepted)
	w.Header().Set("Content-Type", "text/plain")
	w.Write([]byte(r.FormValue("note"))) // report
}

func HeaderAfterWrite(w http.ResponseWriter, r *http.Request) {
	for _, line := range r.Form["line"] {
		w.Write([]byte(line)) // report
		w.Header().Set("Content-Type", "text/plain")
	}
}

func Replaced(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain")
	w.Header().Set("Content-Type", "text/html")
	w.Write([]byte(r.FormValue("note"))) // report
}

func Removed(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain")
	w.Header().Del("Content-Type")
	w.Write([]byte(r.FormValue("note"))) // report
}

func SecondValue(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain")
	w.Header().Add("Content-Type", "text/html")
	w.Write([]byte(r.FormValue("note"))) // report
}

func DynamicKey(w http.ResponseWriter, r *http.Request) {
	key := "Content-Type"
	w.Header().Set("Content-Type", "text/html")
	w.Header().Set(key, "text/plain")
	w.Write([]byte(r.FormValue("note"))) // report
}

func MapWrite(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain")
	w.Header()["Content-Type"] = []string{"text/html"}
	w.Write([]byte(r.FormValue("note"))) // report
}

func retype(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "text/html")
}

func Helper(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain")
	retype(w)
	w.Write([]byte(r.FormValue("note"))) // report
}

func Captured(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain")
	reset := func() { w.Header().Set("Content-Type", "text/html") }
	reset()
	w.Write([]byte(r.FormValue("note"))) // report
}

func Copied(w http.ResponseWriter, r *http.Request) {
	out := w
	out.Header().Set("Content-Type", "text/html")
	w.Header().Set("Content-Type", "text/plain")
	w.Write([]byte(r.FormValue("note"))) // report
}

func decorate(w http.ResponseWriter, s string) string {
	w.Header().Set("Content-Type", "text/html")
	return s
}

func InnerCall(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain")
	fmt.Fprintf(w, "%s", decorate(w, r.FormValue("note"))) // report
}

func plainNote(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain")
	w.Write([]byte(r.FormValue("note"))) // report
}

func AfterCommit(w http.ResponseWriter, r *http.Request) {
	w.Write([]byte("<p>"))
	plainNote(w, r)
}
"#;
    assert_eq!(html_lines("notes.go", code), marked(code));
}

#[test]
fn closure_handler_arms_and_shadowed_writers() {
    let code = r#"package notes

import (
	"io"
	"net/http"
	"net/http/httptest"
)

func startServer() *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/style.css":
			w.Header().Set("Content-Type", "text/css")
			w.Write([]byte("p {}"))
			return
		case "/memo":
			w.Header().Set("Content-Type", "text/plain")
			if r.Method == http.MethodPut {
				memo, err := io.ReadAll(r.Body)
				if err != nil {
					http.Error(w, "cannot read memo", http.StatusInternalServerError)
					return
				}
				w.Write(memo)
				return
			}
			http.Error(w, "unsupported", http.StatusMethodNotAllowed)
			return
		}
		http.Error(w, "missing", http.StatusNotFound)
	}))
}

func startShadowed() *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		{
			w := httptest.NewRecorder()
			w.Header().Set("Content-Type", "text/plain")
		}
		w.Write([]byte(r.FormValue("memo"))) // report
	}))
}
"#;
    assert_eq!(html_lines("server_test.go", code), marked(code));
}

#[test]
fn writes_nested_in_a_proven_write_keep_reporting() {
    let code = r#"package notes

import (
	"fmt"
	"net/http"
	"strings"
)

type mirror struct{ out http.ResponseWriter }

func copyTo(out http.ResponseWriter, s string) int {
	out.Write([]byte(s))
	return len(s)
}

func (m *mirror) Inline(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain")
	fmt.Fprintln(w, m.out.Write([]byte(r.FormValue("note")))) // report
}

func (m *mirror) Helper(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain")
	fmt.Fprintln(w, copyTo(m.out, r.FormValue("note"))) // report
}

type notes struct{}

func (n *notes) Get(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain")
	q := r.URL.Query()
	fmt.Fprintf(w, "%s %s", q.Get("note"), strings.ToUpper(r.FormValue("x")))
	w.Write([]byte(r.URL.Query().Get("tail")))
}
"#;
    assert_eq!(html_lines("mirror.go", code), marked(code));
}

#[test]
fn header_map_handles_follow_the_same_rules() {
    let code = r#"package notes

import (
	"io"
	"net/http"
)

func HandlePlain(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("Content-Type", "text/plain; charset=utf-8")
	h.Set("X-Content-Type-Options", "nosniff")
	body, err := io.ReadAll(r.Body)
	if err != nil {
		return
	}
	w.Write(body)
}

func HandleHTML(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("Content-Type", "text/html")
	w.Write([]byte(r.FormValue("note"))) // report
}

func HandleAfterCommit(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	w.WriteHeader(http.StatusOK)
	h.Set("Content-Type", "text/plain")
	w.Write([]byte(r.FormValue("note"))) // report
}

func HandleRemoved(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("Content-Type", "text/plain")
	h.Del("Content-Type")
	w.Write([]byte(r.FormValue("note"))) // report
}

func HandleIndexed(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("Content-Type", "text/plain")
	h["Content-Type"] = []string{"text/html"}
	w.Write([]byte(r.FormValue("note"))) // report
}

func rewrite(h http.Header) {
	h.Set("Content-Type", "text/html")
}

func HandlePassed(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("Content-Type", "text/plain")
	rewrite(h)
	w.Write([]byte(r.FormValue("note"))) // report
}

func HandleShadowed(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("Content-Type", "text/html")
	if r.FormValue("plain") != "" {
		h := http.Header{}
		h.Set("Content-Type", "text/plain")
	}
	w.Write([]byte(r.FormValue("note"))) // report
}

func HandleOtherScope(w http.ResponseWriter, r *http.Request) {
	if r.FormValue("plain") != "" {
		h := w.Header()
		h.Set("Content-Type", "text/plain")
	}
	w.Write([]byte(r.FormValue("note"))) // report
}
"#;
    assert_eq!(html_lines("handles.go", code), marked(code));
}

#[test]
fn same_name_handles_in_sibling_scopes_are_separate_variables() {
    let code = r#"package notes

import (
	"io"
	"net/http"
)

func HandleBothPlain(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		h := w.Header()
		h.Set("Content-Type", "text/plain")
	} else {
		h := w.Header()
		h.Set("Content-Type", "application/json")
	}
	body, err := io.ReadAll(r.Body)
	if err != nil {
		return
	}
	w.Write(body)
}

func HandleOneHTML(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		h := w.Header()
		h.Set("Content-Type", "text/plain")
	} else {
		h := w.Header()
		h.Set("Content-Type", "text/html")
	}
	w.Write([]byte(r.FormValue("note"))) // report
}

func HandleLoopInit(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain")
	for h := w.Header(); ; {
		h.Set("Content-Type", "text/html")
		break
	}
	w.Write([]byte(r.FormValue("note"))) // report
}
"#;
    assert_eq!(html_lines("siblings.go", code), marked(code));
}
