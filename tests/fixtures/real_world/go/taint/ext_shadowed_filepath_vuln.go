package main

import (
	"net/http"
	"os"
	"path/filepath"
)

type suffixer struct{}

func (suffixer) Ext(s string) string { return s }

// Vulnerable: the local `filepath` hides the package, and its `Ext` returns
// the whole request value.
func readSuffixed(w http.ResponseWriter, r *http.Request) {
	filepath := suffixer{}
	tail := filepath.Ext(r.FormValue("name"))
	os.Remove("/srv/reports/summary" + tail)
}

var _ = filepath.Join
