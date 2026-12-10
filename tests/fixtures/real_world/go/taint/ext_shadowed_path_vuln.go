package main

import (
	"net/http"
	"os"
	"path"
)

type suffixer struct{}

func (suffixer) Ext(s string) string { return s }

// Vulnerable: the local `path` hides the package, and its `Ext` returns the
// whole request value.
func readSuffixed(w http.ResponseWriter, r *http.Request) {
	path := suffixer{}
	tail := path.Ext(r.FormValue("name"))
	os.Remove("/srv/reports/summary" + tail)
}

var _ = path.Join
