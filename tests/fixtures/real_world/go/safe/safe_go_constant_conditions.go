package reports

import (
	"database/sql"
	"net/http"
	"os"
)

var db *sql.DB

// A debug switch compiled in as true always picks the bundled template.
func templateHandler(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("template")
	if true {
		name = "default.tmpl"
	}
	data, _ := os.ReadFile("/srv/templates/" + name)
	w.Write(data)
}

// The length of two fixed keys is a constant, so the fixed status wins.
func statusHandler(w http.ResponseWriter, r *http.Request) {
	status := r.URL.Query().Get("status")
	if len("open")+len("done") > 3 {
		status = "open"
	}
	rows, _ := db.Query("SELECT id FROM tickets WHERE status = '" + status + "'")
	defer rows.Close()
}

// A local declared once from a constant and never written keeps its value.
func ownerHandler(w http.ResponseWriter, r *http.Request) {
	owner := r.URL.Query().Get("owner")
	minimum := len("reporting")
	if minimum > 5 {
		owner = "system"
	}
	rows, _ := db.Query("SELECT id FROM reports WHERE owner = '" + owner + "'")
	defer rows.Close()
}

// A boolean local that nothing writes is the constant it was given.
func archiveHandler(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Query().Get("path")
	readOnly := true
	if readOnly {
		path = "archive/index.json"
	}
	data, _ := os.ReadFile(path)
	w.Write(data)
}
