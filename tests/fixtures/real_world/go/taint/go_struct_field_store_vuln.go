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

func (l *lookup) set(v string) { l.ID = v }

type inner struct{ ID string }

type outer struct{ *inner }

// No fixed value is stored.
func unpinned(w http.ResponseWriter, r *http.Request) {
	req := lookup{ID: r.URL.Query().Get("id")}
	rows, _ := db.Query("SELECT * FROM accounts WHERE id = " + req.ID)
	defer rows.Close()
}

// A pointer writes the field after the fixed store.
func throughPointer(w http.ResponseWriter, r *http.Request) {
	req := lookup{}
	p := &req
	req.ID = "1"
	p.ID = r.URL.Query().Get("id")
	rows, _ := db.Query("SELECT * FROM accounts WHERE id = " + req.ID)
	defer rows.Close()
}

// A closure writes the field after the fixed store.
func throughClosure(w http.ResponseWriter, r *http.Request) {
	req := lookup{}
	refill := func() { req.ID = r.URL.Query().Get("id") }
	req.ID = "1"
	refill()
	rows, _ := db.Query("SELECT * FROM accounts WHERE id = " + req.ID)
	defer rows.Close()
}

// A pointer method writes the field after the fixed store.
func throughMethod(w http.ResponseWriter, r *http.Request) {
	req := lookup{}
	req.ID = "1"
	req.set(r.URL.Query().Get("id"))
	rows, _ := db.Query("SELECT * FROM accounts WHERE id = " + req.ID)
	defer rows.Close()
}

// The fixed store happens on one path only.
func onePath(w http.ResponseWriter, r *http.Request) {
	req := lookup{ID: r.URL.Query().Get("id")}
	if r.Method == "GET" {
		req.ID = "1"
	}
	rows, _ := db.Query("SELECT * FROM accounts WHERE id = " + req.ID)
	defer rows.Close()
}

// The second iteration reads the request value.
func laterIteration(w http.ResponseWriter, r *http.Request) {
	req := lookup{}
	req.ID = "1"
	for i := 0; i < 2; i++ {
		rows, _ := db.Query("SELECT * FROM accounts WHERE id = " + req.ID)
		rows.Close()
		req.ID = r.URL.Query().Get("id")
	}
}

// A promoted field lives behind a pointer another name shares.
func promoted(w http.ResponseWriter, r *http.Request) {
	o := outer{&inner{}}
	shared := o.inner
	o.ID = "1"
	shared.ID = r.URL.Query().Get("id")
	rows, _ := db.Query("SELECT * FROM accounts WHERE id = " + o.ID)
	defer rows.Close()
}
