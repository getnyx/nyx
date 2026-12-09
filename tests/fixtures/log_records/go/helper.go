package audit

import (
	"log"
	"net/http"
)

func auditEntry(entry string) {
	log.Println("entry: " + entry)
}

func helperRecord(r *http.Request) {
	auditEntry(r.FormValue("entry")) // record
}

func goroutineRecord(r *http.Request) {
	entry := r.FormValue("entry")
	done := make(chan struct{})
	go func() {
		log.Println("entry=" + entry) // record
		close(done)
	}()
	<-done
}
