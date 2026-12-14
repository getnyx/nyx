package audit

import (
	"log"
	"net/http"
	"os"
)

// An outgoing request builder with its own lowercase fields.
type outbound struct {
	url   string
	files map[string]string
	req   *http.Request
}

func (r *outbound) send() {
	log.Printf("sending to %s", r.url)
	for _, name := range r.files {
		fh, err := os.Open(name)
		if err != nil {
			log.Fatal(err)
		}
		_ = fh.Close()
	}
}
