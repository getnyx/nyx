package main

import (
	"io"
	"net/http"
)

// The handler declares a plain-text response before it echoes the request
// body, so a browser shows the echo as text and never renders it as HTML.
func echoNote(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	note, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, "cannot read note", http.StatusBadRequest)
		return
	}
	w.Write(note)
}
