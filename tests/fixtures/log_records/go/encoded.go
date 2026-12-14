package audit

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"strconv"
)

func encodedValues(r *http.Request) {
	term := r.FormValue("term")
	log.Println(strconv.Quote(term))
	quoted := strconv.Quote(term)
	log.Println(quoted)
	log.Println(url.QueryEscape(term))
	log.Println(hex.EncodeToString([]byte(term)))
	digest := sha256.Sum256([]byte(term))
	log.Printf("digest=%x", digest)
	message := fmt.Sprintf("term=%q", term)
	log.Println(message)
	raw := fmt.Sprintf("term=%s", term)
	log.Println(raw) // record
}

func numericValues(r *http.Request) {
	count, err := strconv.Atoi(r.FormValue("count"))
	if err != nil {
		return
	}
	log.Printf("count=%d", count)
}

func countedValues(r *http.Request) {
	fields := len(r.URL.Query())
	log.Printf("fields=%d", fields)
	log.Printf("term length=%d", len(r.FormValue("term")))
}

func shadowedLength(r *http.Request) {
	len := func(v string) string { return v }
	log.Printf("term=%v", len(r.FormValue("term"))) // record
}
