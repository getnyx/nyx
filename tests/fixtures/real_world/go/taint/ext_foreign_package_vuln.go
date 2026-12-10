package main

import (
	"net/http"
	"os"

	filepath "example.com/acme/names"
)

// Vulnerable: `filepath` names a package outside the standard library, so
// its `Ext` proves nothing about the text it returns.
func readNamed(w http.ResponseWriter, r *http.Request) {
	tail := filepath.Ext(r.FormValue("name"))
	os.Remove("/srv/reports/summary" + tail)
}
