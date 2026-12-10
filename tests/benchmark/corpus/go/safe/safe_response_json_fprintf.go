package main

import (
	"fmt"
	"net/http"
)

// A JSON response is not rendered as HTML, so formatting a request value
// into it is not reflected XSS.
func lookupItem(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")
	w.Header().Set("Content-Type", "application/json")
	fmt.Fprintf(w, "{\"id\": %q}", id)
}
