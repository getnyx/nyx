package main

import (
	"net/http"
	"os"
	"path"
)

// Safe: `path.Ext` keeps one dot and no `/`.  A Windows `\` may survive it,
// but with a single dot the value can never hold a `..` component.
func dropVariant(w http.ResponseWriter, r *http.Request) {
	os.Remove("/srv/reports/summary" + path.Ext(r.URL.Query().Get("name")))
}
