package audit

import (
	"log"
	"net/http"
)

func formatted(r *http.Request) {
	visitor := r.URL.Query().Get("visitor")
	log.Printf("visitor=%s", visitor) // record
	log.Printf("visitor=%q", visitor)
	log.Printf("visitor=%x", visitor)
	log.Printf("visitor type=%T", visitor)
	log.Printf("old=%q new=%s", visitor, visitor) // record
	log.Printf("%[1]q and %[1]v", visitor)      // record
	log.Printf("unused", visitor)               // record
}

func formatFromRequest(r *http.Request) {
	log.Printf(r.FormValue("pattern"))          // record
	log.Printf("pattern=" + r.FormValue("pattern")) // record
}

func requestFields(r *http.Request) {
	log.Printf("%s %q %q", r.Method, r.URL.Path, r.Host)
	log.Printf("path=%s", r.URL.Path) // record
}
