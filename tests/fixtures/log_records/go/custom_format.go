package audit

import (
	"fmt"
	"log"
	"net/http"
)

type rawLabel string

func (v rawLabel) Format(state fmt.State, verb rune) {
	state.Write([]byte(v))
}

func customFormat(r *http.Request) {
	value := rawLabel(r.FormValue("label"))
	log.Printf("label=%q", value) // record
	log.Printf("label type=%T", value)
}

func quotedParameter(text string) {
	log.Printf("text=%q", text)
}

func forwardText(r *http.Request) {
	quotedParameter(r.FormValue("text"))
}
