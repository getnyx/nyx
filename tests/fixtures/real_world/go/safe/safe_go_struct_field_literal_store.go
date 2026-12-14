package reports

import (
	"database/sql"
	"net/http"
)

var db *sql.DB

type lookup struct {
	ID   string
	Name string
}

// The id field is overwritten with a fixed value before it is read.
func pinnedLookup(w http.ResponseWriter, r *http.Request) {
	req := lookup{ID: r.URL.Query().Get("id")}
	req.ID = "1"
	rows, _ := db.Query("SELECT * FROM accounts WHERE id = " + req.ID)
	defer rows.Close()
}

// Writes to another field leave the fixed id alone.
func otherField(w http.ResponseWriter, r *http.Request) {
	var req lookup
	req.ID = r.URL.Query().Get("id")
	req.ID = "7"
	req.Name = r.URL.Query().Get("name")
	rows, _ := db.Query("SELECT * FROM accounts WHERE id = " + req.ID)
	defer rows.Close()
}
