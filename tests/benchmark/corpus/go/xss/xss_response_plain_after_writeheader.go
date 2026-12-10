package main

import (
	"net/http"
)

// WriteHeader sends the headers first, so the later text/plain type is
// ignored and net/http sniffs the body as HTML.
func greetLate(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	w.WriteHeader(http.StatusOK)
	w.Header().Set("Content-Type", "text/plain")
	w.Write([]byte("<p>Hello " + name + "</p>"))
}
