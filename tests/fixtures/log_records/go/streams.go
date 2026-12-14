package audit

import (
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
)

func streamRecord(w http.ResponseWriter, r *http.Request) {
	agent := r.Header.Get("User-Agent")
	fmt.Fprintln(os.Stderr, "agent:", agent) // record
	os.Stderr.WriteString("agent: " + agent + "\n") // record
	io.WriteString(os.Stdout, agent) // record
	fmt.Fprintf(log.Writer(), "agent=%s\n", agent) // record
	fmt.Fprintf(log.Writer(), "agent=%q\n", agent)
	fmt.Fprintln(w, "ok")
}

func consoleOutput() {
	fmt.Fprintln(os.Stdout, os.Args[1])
}
