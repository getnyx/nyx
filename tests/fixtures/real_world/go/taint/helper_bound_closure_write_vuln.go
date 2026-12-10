package main

import (
	"net/http"
	"os"
	"path/filepath"
)

func docName(s string) string {
	return filepath.Base(s)
}

// Vulnerable: a function literal replaces the helper's value with the raw
// request value before the file is opened.
func openDoc(w http.ResponseWriter, r *http.Request) {
	name := docName(r.FormValue("doc"))
	useRaw := func() { name = r.FormValue("raw") }
	useRaw()
	f, err := os.Open("/srv/docs/" + name)
	if err != nil {
		return
	}
	defer f.Close()
}
