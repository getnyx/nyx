package main

import (
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
)

var allowedKinds = map[string]bool{".txt": true, ".csv": true}

// Vulnerable: the extension only decides whether to accept the file; the
// client's whole file name reaches the path.
func importSheet(w http.ResponseWriter, r *http.Request) {
	src, hdr, err := r.FormFile("sheet")
	if err != nil {
		return
	}
	defer src.Close()
	if !allowedKinds[strings.ToLower(filepath.Ext(hdr.Filename))] {
		return
	}
	dst, err := os.Create(filepath.Join("/srv/sheets", hdr.Filename))
	if err != nil {
		return
	}
	defer dst.Close()
	io.Copy(dst, src)
}
