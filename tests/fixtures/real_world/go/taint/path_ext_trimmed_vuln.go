package main

import (
	"net/http"
	"os"
	"path"
	"strings"
)

// Vulnerable: `path.Ext` stops at `/` only.  On Windows the request value
// `a.\Windows\win.ini` gives `.\Windows\win.ini`, and without its dot that
// is a rooted path.
func dropByKind(w http.ResponseWriter, r *http.Request) {
	kind := strings.TrimPrefix(path.Ext(r.FormValue("name")), ".")
	os.Remove(kind)
}
