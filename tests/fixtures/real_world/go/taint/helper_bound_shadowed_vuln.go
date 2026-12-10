package main

import (
	"net/http"
	"os"
	"path/filepath"
)

func docName(s string) string {
	return filepath.Base(s)
}

// Vulnerable: a local function value named like the sanitizing helper
// returns its argument unchanged.
func openDoc(w http.ResponseWriter, r *http.Request) {
	docName := func(s string) string { return s }
	name := docName(r.FormValue("doc"))
	f, err := os.Open("/srv/docs/" + name)
	if err != nil {
		return
	}
	defer f.Close()
}
