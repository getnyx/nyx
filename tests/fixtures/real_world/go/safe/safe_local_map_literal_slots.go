package main

import (
	"database/sql"
	"fmt"
	"net/http"
	"os"
	"os/exec"
)

var db *sql.DB

func unsetKey(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	opts := make(map[string]string)
	opts["given"] = name
	owner := opts["owner"]
	rows, _ := db.Query("SELECT id FROM accounts WHERE owner = '" + owner + "'")
	defer rows.Close()
}

func literalSlot(w http.ResponseWriter, r *http.Request) {
	tool := r.FormValue("tool")
	jobs := map[string]string{"requested": tool, "builtin": "date"}
	run := jobs["builtin"]
	out, _ := exec.Command("sh", "-c", run).Output()
	w.Write(out)
}

func overwrittenSlot(w http.ResponseWriter, r *http.Request) {
	doc := r.URL.Query().Get("doc")
	paths := make(map[string]string)
	paths["file"] = doc
	paths["file"] = "index.txt"
	file := paths["file"]
	data, _ := os.ReadFile("/srv/docs/" + file)
	w.Write(data)
}

func chosenProgram(w http.ResponseWriter, r *http.Request) {
	action := r.URL.Query().Get("action")
	programs := map[string]string{"disk": "df", "clock": "uptime"}
	programs["who"] = "whoami"
	prog := programs[action]
	out, _ := exec.Command(prog).Output()
	w.Write(out)
}

func chosenColumn(w http.ResponseWriter, r *http.Request) {
	order := r.URL.Query().Get("order")
	columns := map[string]string{"name": "full_name", "age": "birth_year"}
	column := columns[order]
	rows, _ := db.Query("SELECT id FROM accounts ORDER BY " + column)
	defer rows.Close()
}

func chosenFormattedOrder(w http.ResponseWriter, r *http.Request) {
	dir := r.URL.Query().Get("dir")
	orders := map[string]string{"up": "ASC", "down": "DESC"}
	order := orders[dir]
	query := fmt.Sprintf("SELECT id FROM accounts ORDER BY id %s", order)
	rows, _ := db.Query(query)
	defer rows.Close()
}

func main() {
	http.HandleFunc("/unset", unsetKey)
	http.HandleFunc("/slot", literalSlot)
	http.HandleFunc("/overwritten", overwrittenSlot)
	http.HandleFunc("/program", chosenProgram)
	http.HandleFunc("/column", chosenColumn)
	http.HandleFunc("/order", chosenFormattedOrder)
	http.ListenAndServe(":8080", nil)
}
