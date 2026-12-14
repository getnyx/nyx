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

func reassignedReplace(r *http.Request) {
	note := r.FormValue("note")
	note = strings.ReplaceAll(note, "\r", "")
	// line feeds next
	note = strings.ReplaceAll(note, "\n", " ")
	log.Println(note)
}

func appendedBetweenReplace(r *http.Request) {
	note := r.FormValue("note")
	note = strings.ReplaceAll(note, "\r", "")
	note += r.FormValue("more")
	note = strings.ReplaceAll(note, "\n", " ")
	log.Println(note) // record
}

var lineBreaks = strings.NewReplacer("\r", `\r`, "\n", `\n`)

var feedsOnly = strings.NewReplacer("\n", " ")

func replacerValues(r *http.Request) {
	note := r.FormValue("note")
	log.Println(lineBreaks.Replace(note))
	local := strings.NewReplacer("\r\n", " ", "\r", " ", "\n", " ")
	log.Println(local.Replace(note))
	log.Println(feedsOnly.Replace(note)) // record
	log.Println(strings.NewReplacer("\r", "", "\n", "\r").Replace(note)) // record
}

var swappedBreaks = strings.NewReplacer("\r", "", "\n", "")

func swapReplacer() {
	swappedBreaks = strings.NewReplacer("\t", " ")
}

func swappedReplacer(r *http.Request) {
	log.Println(swappedBreaks.Replace(r.FormValue("note"))) // record
}
