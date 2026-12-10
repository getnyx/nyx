use super::*;

fn go_file(src: &str) -> FileCfg {
    parse_to_file_cfg(
        src.as_bytes(),
        "go",
        Language::from(tree_sitter_go::LANGUAGE),
    )
}

/// For every named body, whether each body write is marked as a non-HTML
/// response write, in node order.
fn marks(file: &FileCfg) -> Vec<(String, Vec<bool>)> {
    file.function_bodies()
        .iter()
        .filter_map(|body| {
            let name = body.meta.name.clone()?;
            let flags = body
                .graph
                .node_weights()
                .filter(|n| {
                    // A request read inside the write can take the callee slot.
                    matches!(
                        n.call.outer_callee.as_deref().or(n.call.callee.as_deref()),
                        Some("w.Write" | "fmt.Fprintf" | "io.WriteString")
                    )
                })
                .map(|n| n.non_html_response_write)
                .collect();
            Some((name, flags))
        })
        .collect()
}

#[test]
fn header_set_lowers_to_one_call_with_unquoted_literals() {
    let file = go_file(
        r#"package p
import "net/http"
func H(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain")
	w.Write([]byte(r.FormValue("q")))
}
"#,
    );
    let graph = &file.bodies[1].graph;
    let set = graph
        .node_weights()
        .find(|n| n.call.callee.as_deref() == Some("w.Header().Set"))
        .expect("one node for the header write");
    assert_eq!(set.call.receiver.as_deref(), Some("w.Header"));
    assert_eq!(
        set.call.arg_string_literals,
        vec![
            Some("Content-Type".to_string()),
            Some("text/plain".to_string())
        ]
    );
    assert!(!set.non_html_response_write);
    let write = graph
        .node_weights()
        .find(|n| n.call.callee.as_deref() == Some("w.Write"))
        .expect("one node for the body write");
    assert_eq!(write.call.receiver.as_deref(), Some("w"));
    assert!(has_sink(write, Cap::HTML_ESCAPE));
    assert!(write.non_html_response_write);
}

#[test]
fn writes_are_marked_only_after_a_type_every_path_keeps() {
    let file = go_file(
        r#"package p
import (
	"fmt"
	web "net/http"
	"io"
)
func Plain(w web.ResponseWriter, r *web.Request) {
	w.Header().Set("Content-Type", "text/plain")
	w.Write([]byte(r.FormValue("a")))
	fmt.Fprintf(w, "%s", r.FormValue("b"))
}
func Arms(w web.ResponseWriter, r *web.Request) {
	if r.FormValue("j") != "" {
		w.Header().Set("Content-Type", "application/json")
	} else {
		w.Header().Set("Content-Type", "text/csv")
	}
	_, err := io.WriteString(w, r.FormValue("a"))
	if err != nil {
		web.Error(w, "write", web.StatusInternalServerError)
	}
}
func Loop(w web.ResponseWriter, r *web.Request) {
	for _, v := range r.Form["v"] {
		w.Write([]byte(v))
		w.Header().Set("Content-Type", "text/plain")
	}
}
func Late(w web.ResponseWriter, r *web.Request) {
	w.WriteHeader(200)
	w.Header().Set("Content-Type", "text/plain")
	w.Write([]byte(r.FormValue("a")))
}
func Escaped(w web.ResponseWriter, r *web.Request) {
	w.Header().Set("Content-Type", "text/plain")
	h := w.Header()
	h.Set("X-Mode", "a")
	w.Write([]byte(r.FormValue("a")))
}
func Deferred(w web.ResponseWriter, r *web.Request) {
	defer w.Header().Set("Content-Type", "text/html")
	w.Header().Set("Content-Type", "text/plain")
	w.Write([]byte(r.FormValue("a")))
}
func NoRequest(w web.ResponseWriter, text string) {
	w.Header().Set("Content-Type", "text/plain")
	w.Write([]byte(text))
}
func Jump(w web.ResponseWriter, r *web.Request) {
	w.Header().Set("Content-Type", "text/plain")
	if r.FormValue("a") == "" {
		goto out
	}
	w.Write([]byte(r.FormValue("a")))
out:
	w.Write([]byte(r.FormValue("b")))
}
"#,
    );
    assert_eq!(
        marks(&file),
        vec![
            ("Plain".to_string(), vec![true, true]),
            ("Arms".to_string(), vec![true]),
            ("Loop".to_string(), vec![false]),
            ("Late".to_string(), vec![false]),
            ("Escaped".to_string(), vec![false]),
            ("Deferred".to_string(), vec![false]),
            ("NoRequest".to_string(), vec![false]),
            ("Jump".to_string(), vec![false, false]),
        ]
    );
}

#[test]
fn functions_the_file_calls_directly_are_not_proven() {
    let src = r#"package p
import "net/http"
type site struct{}
func Called(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain")
	w.Write([]byte(r.FormValue("a")))
}
func (s *site) Method(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain")
	w.Write([]byte(r.FormValue("b")))
}
func Registered(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain")
	w.Write([]byte(r.FormValue("c")))
}
func Routes(mux *http.ServeMux, s *site) {
	mux.HandleFunc("/r", Registered)
	mux.HandleFunc("/l", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		w.Write([]byte(r.FormValue("d")))
	})
	mux.HandleFunc("/c", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("<p>"))
		Called(w, r)
		s.Method(w, r)
	})
	var bound = func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		w.Write([]byte(r.FormValue("e")))
	}
	mux.HandleFunc("/b", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		bound(w, r)
	})
}
"#;
    let file = go_file(src);
    // Only `Registered` and the `/l` literal reach net/http uncommitted
    // as far as the file shows; the others are called after a commit.
    let mut proven: Vec<String> = file
        .function_bodies()
        .iter()
        .flat_map(|b| b.graph.node_weights())
        .filter(|n| n.non_html_response_write)
        .map(|n| src[n.ast.span.0..n.ast.span.1].to_string())
        .collect();
    proven.sort();
    assert_eq!(
        proven,
        [
            r#"w.Write([]byte(r.FormValue("c")))"#,
            r#"w.Write([]byte(r.FormValue("d")))"#
        ]
    );
}

#[test]
fn media_types_that_can_render_markup_are_not_proven() {
    let non_html = crate::cfg::helpers::non_html_media_type;
    for value in [
        "text/plain",
        "Text/Plain; charset=utf-8",
        "application/json",
        "application/problem+json",
        "text/csv",
        "application/octet-stream",
    ] {
        assert!(non_html(value), "{value}");
    }
    for value in [
        "",
        "text/html",
        "application/xhtml+xml",
        "image/svg+xml",
        "text/xml",
        "application/xml",
        "text/event-stream",
        "application/{x}+json",
    ] {
        assert!(!non_html(value), "{value}");
    }
}
