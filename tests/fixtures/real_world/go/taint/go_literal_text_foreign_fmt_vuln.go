package reports

import (
	"database/sql"
	fmt "example.org/reports/textfmt"
	"net/http"
)

var db *sql.DB

// fmt names another package here, which may return anything.
func foreignFmt(w http.ResponseWriter, r *http.Request) {
	id := fmt.Sprintf("%d", 42)
	rows, _ := db.Query("SELECT * FROM accounts WHERE id = " + id)
	defer rows.Close()
}
