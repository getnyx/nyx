package reports

import (
	"database/sql"
	"fmt"
	"net/http"
	"os"
	"strconv"
)

var db *sql.DB

// A false switch never replaces the request value.
func disabledDefault(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("template")
	if false {
		name = "default.tmpl"
	}
	data, _ := os.ReadFile("/srv/templates/" + name)
	w.Write(data)
}

// A local named true is whatever the request says.
func shadowedTrue(w http.ResponseWriter, r *http.Request) {
	true := r.URL.Query().Get("fixed") == "1"
	name := r.URL.Query().Get("template")
	if true {
		name = "default.tmpl"
	}
	data, _ := os.ReadFile("/srv/templates/" + name)
	w.Write(data)
}

// A local len is not the builtin.
func shadowedLen(w http.ResponseWriter, r *http.Request) {
	len := func(s string) int { return 0 }
	name := r.URL.Query().Get("template")
	if len("default") > 3 {
		name = "default.tmpl"
	}
	data, _ := os.ReadFile("/srv/templates/" + name)
	w.Write(data)
}

// The bound is written from the request on one path.
func reassignedBound(w http.ResponseWriter, r *http.Request) {
	owner := r.URL.Query().Get("owner")
	minimum := 10
	if n, err := strconv.Atoi(r.URL.Query().Get("n")); err == nil {
		minimum = n
	}
	if minimum > 5 {
		owner = "system"
	}
	rows, _ := db.Query("SELECT id FROM reports WHERE owner = '" + owner + "'")
	defer rows.Close()
}

// The bound is written through its address.
func addressedBound(w http.ResponseWriter, r *http.Request) {
	owner := r.URL.Query().Get("owner")
	minimum := 10
	fmt.Sscan(r.URL.Query().Get("n"), &minimum)
	if minimum > 5 {
		owner = "system"
	}
	rows, _ := db.Query("SELECT id FROM reports WHERE owner = '" + owner + "'")
	defer rows.Close()
}

// A closure writes the bound before the check.
func closureBound(w http.ResponseWriter, r *http.Request) {
	owner := r.URL.Query().Get("owner")
	minimum := 10
	lower := func() { minimum = 1 }
	lower()
	if minimum > 5 {
		owner = "system"
	}
	rows, _ := db.Query("SELECT id FROM reports WHERE owner = '" + owner + "'")
	defer rows.Close()
}

// 010 is octal eight, so the replacement never runs.
func octalBound(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("template")
	if 010 > 9 {
		name = "default.tmpl"
	}
	data, _ := os.ReadFile("/srv/templates/" + name)
	w.Write(data)
}

// The fixed key is too short for the replacement to run.
func shortKey(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("template")
	if len("ab") > 5 {
		name = "default.tmpl"
	}
	data, _ := os.ReadFile("/srv/templates/" + name)
	w.Write(data)
}

// 1 << 63 is a positive constant in Go, so the replacement never runs.
func shiftedBound(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("template")
	const limit = 1 << 63
	if limit < 0 {
		name = "default.tmpl"
	}
	data, _ := os.ReadFile("/srv/templates/" + name)
	w.Write(data)
}
