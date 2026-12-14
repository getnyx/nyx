package main

import (
	"io"
	"net/http"
	"os"
	"path/filepath"
)

// Vulnerable: the raw file name sits next to its extension in the path.
func keepOriginal(w http.ResponseWriter, r *http.Request) {
	src, hdr, err := r.FormFile("doc")
	if err != nil {
		return
	}
	defer src.Close()
	dst, err := os.Create("/srv/docs/" + hdr.Filename + filepath.Ext(hdr.Filename))
	if err != nil {
		return
	}
	defer dst.Close()
	io.Copy(dst, src)
}
