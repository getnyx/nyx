package main

import (
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"time"
)

func storedKind(name string) string {
	return filepath.Ext(name)
}

// Safe: a helper returns only the extension, and its result next to a
// generated id is the only client text in the stored name.
func storeAttachment(w http.ResponseWriter, r *http.Request) {
	src, err := os.Open("/srv/incoming/latest")
	if err != nil {
		return
	}
	defer src.Close()
	id := strconv.FormatInt(time.Now().UnixNano(), 10)
	kind := storedKind(r.FormValue("name"))
	dst, err := os.Create("/srv/attachments/" + id + kind)
	if err != nil {
		return
	}
	defer dst.Close()
	io.Copy(dst, src)
}
