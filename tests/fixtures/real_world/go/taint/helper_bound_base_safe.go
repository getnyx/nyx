package main

import (
	"net/http"
	"os"
	"path/filepath"
)

func docName(s string) string {
	return filepath.Base(s)
}

// Safe: the helper keeps only the last element of the request value.
func openDoc(w http.ResponseWriter, r *http.Request) {
	name := docName(r.FormValue("doc"))
	f, err := os.Open("/srv/docs/" + name)
	if err != nil {
		return
	}
	defer f.Close()
}
