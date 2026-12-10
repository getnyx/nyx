package main

import (
	"net/http"
	"os"
	"path/filepath"
)

// Safe: `filepath.Ext` keeps one dot and no separator, so the value appended
// to a fixed path can never hold a `..` component.
func dropVariant(w http.ResponseWriter, r *http.Request) {
	os.Remove("/srv/reports/summary" + filepath.Ext(r.URL.Query().Get("name")))
}
