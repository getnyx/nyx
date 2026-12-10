package main

import (
	"net/http"
	"os"
	"path/filepath"
)

func docName(s string) string {
	return filepath.Base(s)
}

func overwrite(dst *string, v string) {
	*dst = v
}

// Vulnerable: the binding's address goes to a function that stores the raw
// request value in it.
func openDoc(w http.ResponseWriter, r *http.Request) {
	name := docName(r.FormValue("doc"))
	overwrite(&name, r.FormValue("raw"))
	f, err := os.Open("/srv/docs/" + name)
	if err != nil {
		return
	}
	defer f.Close()
}
