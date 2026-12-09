package audit

import (
	"io"
	"log"
	"net/http"
	"os"
)

var auditLog = log.New(os.Stderr, "audit ", log.LstdFlags)

var quietLog = log.New(io.Discard, "", 0)

func packageLogger(r *http.Request) {
	auditLog.Printf("comment=%s", r.FormValue("comment")) // record
	quietLog.Printf("comment=%s", r.FormValue("comment"))
}

func localLogger(r *http.Request) {
	out := log.New(os.Stdout, "", 0)
	out.Println(r.FormValue("topic")) // record
	log.Default().Print(r.FormValue("topic")) // record
}

func parameterLogger(l *log.Logger, r *http.Request) {
	l.Fatalf("topic=%v", r.FormValue("topic")) // record
}

func discardedLogger(r *http.Request) {
	out := log.New(io.Discard, "", 0)
	out.Print(r.FormValue("topic"))
}

func redirectedLogger(r *http.Request) {
	out := log.New(io.Discard, "", 0)
	out.SetOutput(os.Stderr)
	out.Print(r.FormValue("topic")) // record
}
