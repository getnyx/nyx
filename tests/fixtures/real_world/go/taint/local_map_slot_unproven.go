package main

import (
	"database/sql"
	"net/http"
	"os/exec"
)

var db *sql.DB

func sameKey(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	opts := make(map[string]string)
	opts["owner"] = name
	owner := opts["owner"]
	rows, _ := db.Query("SELECT id FROM accounts WHERE owner = '" + owner + "'")
	defer rows.Close()
}

func throughAlias(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	opts := make(map[string]string)
	other := opts
	other["owner"] = name
	owner := opts["owner"]
	rows, _ := db.Query("SELECT id FROM accounts WHERE owner = '" + owner + "'")
	defer rows.Close()
}

func inBranch(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	opts := make(map[string]string)
	if len(name) > 2 {
		opts["owner"] = name
	}
	owner := opts["owner"]
	rows, _ := db.Query("SELECT id FROM accounts WHERE owner = '" + owner + "'")
	defer rows.Close()
}

func fromRange(w http.ResponseWriter, r *http.Request) {
	opts := make(map[string]string)
	for k, vs := range r.URL.Query() {
		opts[k] = vs[0]
	}
	owner := opts["owner"]
	rows, _ := db.Query("SELECT id FROM accounts WHERE owner = '" + owner + "'")
	defer rows.Close()
}

func inClosure(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	opts := make(map[string]string)
	set := func() { opts["owner"] = name }
	set()
	owner := opts["owner"]
	rows, _ := db.Query("SELECT id FROM accounts WHERE owner = '" + owner + "'")
	defer rows.Close()
}

func requestKey(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	slot := r.URL.Query().Get("slot")
	opts := make(map[string]string)
	opts[slot] = name
	owner := opts["owner"]
	rows, _ := db.Query("SELECT id FROM accounts WHERE owner = '" + owner + "'")
	defer rows.Close()
}

func chosenWithInput(w http.ResponseWriter, r *http.Request) {
	action := r.URL.Query().Get("action")
	programs := map[string]string{"disk": "df"}
	programs["custom"] = r.URL.Query().Get("prog")
	prog := programs[action]
	out, _ := exec.Command(prog).Output()
	w.Write(out)
}

func main() {
	http.HandleFunc("/same", sameKey)
	http.HandleFunc("/alias", throughAlias)
	http.HandleFunc("/branch", inBranch)
	http.HandleFunc("/range", fromRange)
	http.HandleFunc("/closure", inClosure)
	http.HandleFunc("/key", requestKey)
	http.HandleFunc("/choice", chosenWithInput)
	http.ListenAndServe(":8080", nil)
}
