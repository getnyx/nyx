package main

import (
	"fmt"
	"net/http"
)

// Only one branch declares a plain-text response; on the other the body is
// sniffed and rendered as HTML.
func greetMaybePlain(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	if r.URL.Query().Get("format") == "text" {
		w.Header().Set("Content-Type", "text/plain")
	}
	fmt.Fprintf(w, "<p>Hello %s</p>", name)
}
