package main

import (
	"net/http"
	"os"
	"path/filepath"
)

func shortName(name string) string {
	if len(name) > 40 {
		goto keep
	}
	return filepath.Base(name)
keep:
	return name
}

// Vulnerable: a long name jumps to the return of the raw value, a path the
// helper's summary does not show.
func readNote(w http.ResponseWriter, r *http.Request) {
	name := shortName(r.FormValue("note"))
	data, err := os.ReadFile("/srv/notes/" + name)
	if err != nil {
		return
	}
	w.Write(data)
}
