package audit

import (
	"log"
	"net/http"
)

func requireMode(r *http.Request) error {
	if r.FormValue("mode") == "" {
		log.Fatal("mode must be given")
		return nil
	}
	return nil
}

func requireLevel(r *http.Request) bool {
	if r.FormValue("level") == "" {
		log.Fatal("level must be given")
		return false
	}
	return true
}
