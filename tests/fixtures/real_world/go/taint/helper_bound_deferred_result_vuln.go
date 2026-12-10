package main

import (
	"net/http"
	"os"
	"path/filepath"
)

func storedSuffix(name string) (suffix string) {
	defer func() {
		if suffix == "" {
			suffix = name
		}
	}()
	return filepath.Ext(name)
}

// Vulnerable: the deferred closure replaces the empty extension with the raw
// upload name after the return, which the helper's summary does not show.
func saveUpload(w http.ResponseWriter, r *http.Request) {
	suffix := storedSuffix(r.FormValue("file"))
	f, err := os.Create("/srv/uploads/item" + suffix)
	if err != nil {
		return
	}
	defer f.Close()
}
