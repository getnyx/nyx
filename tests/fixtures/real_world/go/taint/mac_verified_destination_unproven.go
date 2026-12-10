package links

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/url"
	"os"
)

// The key comes from the environment and nothing rejects an empty one, so
// anyone can compute the code when the variable is unset.
func FollowEnvKey(w http.ResponseWriter, r *http.Request) {
	next := r.URL.Query().Get("next")
	sig := r.URL.Query().Get("sig")
	mac := hmac.New(sha256.New, []byte(os.Getenv("RETURN_LINK_KEY")))
	mac.Write([]byte(next))
	want := hex.EncodeToString(mac.Sum(nil))
	if !hmac.Equal([]byte(sig), []byte(want)) {
		return
	}
	http.Redirect(w, r, next, http.StatusFound)
}

// The code covers the link and its expiry together, not the link alone.
func FollowComposite(w http.ResponseWriter, r *http.Request) {
	next := r.URL.Query().Get("next")
	exp := r.URL.Query().Get("exp")
	sig := r.URL.Query().Get("sig")
	mac := hmac.New(sha256.New, []byte("return-link-signing-key-v1"))
	mac.Write([]byte(next + exp))
	want := hex.EncodeToString(mac.Sum(nil))
	if !hmac.Equal([]byte(sig), []byte(want)) {
		return
	}
	http.Redirect(w, r, next, http.StatusFound)
}

// The signed text is decoded after the check, so the destination is not
// the value the code covers.
func FetchDecoded(w http.ResponseWriter, r *http.Request) {
	src := r.FormValue("src")
	sig := r.FormValue("sig")
	mac := hmac.New(sha256.New, []byte("thumbnail-signing-key-v1"))
	mac.Write([]byte(src))
	want := hex.EncodeToString(mac.Sum(nil))
	if !hmac.Equal([]byte(sig), []byte(want)) {
		return
	}
	dest, err := url.QueryUnescape(src)
	if err != nil {
		return
	}
	resp, err := http.Get(dest)
	if err == nil {
		resp.Body.Close()
	}
}

// The key is taken from the request.
func FollowRequestKey(w http.ResponseWriter, r *http.Request) {
	next := r.URL.Query().Get("next")
	sig := r.URL.Query().Get("sig")
	mac := hmac.New(sha256.New, []byte(r.Header.Get("X-Link-Key")))
	mac.Write([]byte(next))
	want := hex.EncodeToString(mac.Sum(nil))
	if !hmac.Equal([]byte(sig), []byte(want)) {
		return
	}
	http.Redirect(w, r, next, http.StatusFound)
}
