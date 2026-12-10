package main

import (
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"time"
)

// Safe: the extension is bound on its own, then appended to a generated
// name.
func storeAttachment(w http.ResponseWriter, r *http.Request) {
	src, hdr, err := r.FormFile("attachment")
	if err != nil {
		return
	}
	defer src.Close()
	ext := filepath.Ext(hdr.Filename)
	dest := "/srv/attachments/" + strconv.FormatInt(time.Now().UnixNano(), 10) + ext
	dst, err := os.Create(dest)
	if err != nil {
		return
	}
	defer dst.Close()
	io.Copy(dst, src)
}
