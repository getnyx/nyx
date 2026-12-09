package audit

import (
	"log"
	"net/http"
	"strings"
)

func nestedReplace(r *http.Request) {
	note := strings.ReplaceAll(strings.ReplaceAll(r.FormValue("note"), "\r", ""), "\n", " ")
	log.Println(note)
}

func sequentialReplace(r *http.Request) {
	note := strings.ReplaceAll(r.FormValue("note"), "\n", "")
	note = strings.ReplaceAll(note, "\r", "")
	log.Println(note)
}

func partialReplace(r *http.Request) {
	note := strings.ReplaceAll(r.FormValue("note"), "\r", "")
	log.Println(note) // record
}

func interruptedReplace(r *http.Request) {
	note := strings.ReplaceAll(r.FormValue("note"), "\r", "")
	note = r.FormValue("other")
	note = strings.ReplaceAll(note, "\n", "")
	log.Println(note) // record
}

func reintroducedBreak(r *http.Request) {
	note := strings.ReplaceAll(strings.ReplaceAll(r.FormValue("note"), "\r", "\n"), "\n", "\r")
	log.Println(note) // record
}

func mappedRunes(r *http.Request) {
	note := strings.Map(func(c rune) rune {
		if c == '\r' || c == '\n' {
			return '_'
		}
		return c
	}, r.FormValue("note"))
	log.Println(note)
}
