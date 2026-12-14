package audit

import (
	"log"
	"net/http"
)

func direct(r *http.Request) {
	log.Println("label:", r.FormValue("label")) // record
	log.Println("fixed label")
}
