package reports

import (
	"database/sql"
	"fmt"
	"net/http"
	"strings"
)

var db *sql.DB

// The request id is replaced by text formatted from constants.
func fixedId(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")
	id = fmt.Sprintf("%d", 42)
	rows, _ := db.Query("SELECT * FROM accounts WHERE id = " + id)
	defer rows.Close()
}

// A fixed table name replaced into fixed text; the id is a bind value.
func tableLookup(w http.ResponseWriter, r *http.Request) {
	table := "accounts"
	id := r.URL.Query().Get("id")
	query := strings.Replace("SELECT name FROM {table} WHERE id = ?", "{table}", table, 1)
	var name string
	db.QueryRow(query, id).Scan(&name)
	w.Write([]byte(name))
}

// Case and space trimming of a literal is still a literal.
func sortedList(w http.ResponseWriter, r *http.Request) {
	order := strings.ToUpper(" desc ")
	rows, _ := db.Query("SELECT id FROM accounts ORDER BY id " + strings.TrimSpace(order))
	defer rows.Close()
}
