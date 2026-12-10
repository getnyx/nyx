package links

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"net/http"
)

// Signs the return links this service hands out.  Only this file reads it.
var returnLinkKey = []byte("return-link-signing-key-v1")

// Follow redirects to a return link the service signed earlier.
func Follow(w http.ResponseWriter, r *http.Request) {
	next := r.URL.Query().Get("next")
	sig := r.URL.Query().Get("sig")
	mac := hmac.New(sha256.New, returnLinkKey)
	mac.Write([]byte(next))
	want := hex.EncodeToString(mac.Sum(nil))
	if !hmac.Equal([]byte(sig), []byte(want)) {
		http.Error(w, "bad signature", http.StatusForbidden)
		return
	}
	http.Redirect(w, r, next, http.StatusFound)
}

// Thumbnail fetches an image URL the service signed earlier.
func Thumbnail(w http.ResponseWriter, r *http.Request) {
	src := r.FormValue("src")
	got, err := base64.RawURLEncoding.DecodeString(r.FormValue("sig"))
	if err != nil {
		return
	}
	mac := hmac.New(sha256.New, []byte("thumbnail-signing-key-v1"))
	mac.Write([]byte(src))
	if subtle.ConstantTimeCompare(got, mac.Sum(nil)) != 1 {
		http.Error(w, "bad signature", http.StatusForbidden)
		return
	}
	resp, err := http.Get(src)
	if err != nil {
		return
	}
	resp.Body.Close()
}
