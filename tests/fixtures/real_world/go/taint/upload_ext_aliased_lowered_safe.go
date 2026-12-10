package main

import (
	"io"
	"net/http"
	"os"
	fp "path/filepath"
	"strconv"
	"strings"
	"time"
)

// Safe: the extension, read through an aliased import and lowercased, is
// the only client text in the stored name.
func storeScan(w http.ResponseWriter, r *http.Request) {
	src, hdr, err := r.FormFile("scan")
	if err != nil {
		return
	}
	defer src.Close()
	ext := strings.ToLower(fp.Ext(hdr.Filename))
	dest := "/srv/scans/" + strconv.FormatInt(time.Now().UnixNano(), 10) + ext
	dst, err := os.OpenFile(dest, os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	defer dst.Close()
	io.Copy(dst, src)
}
