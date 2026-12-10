package main

import (
	"database/sql"
	"fmt"
	"net/http"
	"os/exec"
	"path/filepath"
)

// Vulnerable: the client still picks the extension's text, so it stays
// tainted for every sink that is not a file path.
func describeKind(w http.ResponseWriter, r *http.Request, db *sql.DB) {
	ext := filepath.Ext(r.FormValue("name"))
	fmt.Fprintf(w, "<p>kind %s</p>", ext)
	db.Query("SELECT id FROM docs WHERE kind = '" + ext + "'")
	exec.Command("sh", "-c", "convert in"+ext+" out.png").Run()
}
