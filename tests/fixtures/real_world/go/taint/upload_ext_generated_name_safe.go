package main

import (
	"crypto/rand"
	"encoding/hex"
	"io"
	"net/http"
	"os"
	"path/filepath"
)

// Safe: the stored name is random text plus the extension of the client's
// file name.  The extension holds one dot, at its start, and no separator,
// so it cannot leave the upload directory.
func saveUpload(w http.ResponseWriter, r *http.Request) {
	src, hdr, err := r.FormFile("doc")
	if err != nil {
		return
	}
	defer src.Close()
	id := make([]byte, 16)
	rand.Read(id)
	name := hex.EncodeToString(id) + filepath.Ext(hdr.Filename)
	dst, err := os.Create(filepath.Join("/srv/docs", name))
	if err != nil {
		return
	}
	defer dst.Close()
	io.Copy(dst, src)
}
