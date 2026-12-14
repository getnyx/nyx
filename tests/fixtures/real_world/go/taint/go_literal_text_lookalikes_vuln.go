package reports

import (
	"database/sql"
	"fmt"
	"net/http"
	"strings"
)

var db *sql.DB

// Request text formatted into the query.
func formattedId(w http.ResponseWriter, r *http.Request) {
	id := fmt.Sprintf("%s", r.URL.Query().Get("id"))
	rows, _ := db.Query("SELECT * FROM accounts WHERE id = " + id)
	defer rows.Close()
}

// Request text replaced into the query text.
func requestTable(w http.ResponseWriter, r *http.Request) {
	table := r.URL.Query().Get("table")
	query := strings.Replace("SELECT name FROM {table} WHERE id = ?", "{table}", table, 1)
	rows, _ := db.Query(query, 1)
	defer rows.Close()
}

// A local named strings is not the standard package.
func localStrings(w http.ResponseWriter, r *http.Request) {
	strings := suffixer{r.URL.Query().Get("suffix")}
	where := strings.Replace("deleted = 0", "0", "1", 1)
	rows, _ := db.Query("SELECT id FROM accounts WHERE " + where)
	defer rows.Close()
}

type suffixer struct{ with string }

func (s suffixer) Replace(text, _, _ string, _ int) string { return text + s.with }

// Request text repeated into the query.
func repeated(w http.ResponseWriter, r *http.Request) {
	part := strings.Repeat(r.URL.Query().Get("p"), 2)
	rows, _ := db.Query("SELECT id FROM accounts WHERE tag = '" + part + "'")
	defer rows.Close()
}

// %v of a variable runs its String method on request text.
func verbV(w http.ResponseWriter, r *http.Request) {
	var label tag = "x"
	label = tag(r.URL.Query().Get("label"))
	text := fmt.Sprintf("%v", label)
	rows, _ := db.Query("SELECT id FROM accounts WHERE label = '" + text + "'")
	defer rows.Close()
}

type tag string
