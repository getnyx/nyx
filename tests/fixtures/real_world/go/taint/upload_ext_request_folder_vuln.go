package main

import (
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"time"
)

// Vulnerable: the stored name is safe, but the folder comes from the form.
func fileInto(w http.ResponseWriter, r *http.Request) {
	src, hdr, err := r.FormFile("doc")
	if err != nil {
		return
	}
	defer src.Close()
	name := strconv.FormatInt(time.Now().UnixNano(), 10) + filepath.Ext(hdr.Filename)
	dst, err := os.Create(filepath.Join("/srv/docs", r.FormValue("folder"), name))
	if err != nil {
		return
	}
	defer dst.Close()
	io.Copy(dst, src)
}
