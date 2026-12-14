package proxy

import (
	"net/http"
	"net/url"
	"slices"
	"strings"
)

// Hosts the proxy may fetch from.  The map is never written after its
// declaration, so a parsed host found in it is one of these names.
var upstreams = map[string]bool{
	"api.example.com": true,
	"cdn.example.com": true,
}

var returnHosts = []string{"app.example.com", "www.example.com"}

func Fetch(w http.ResponseWriter, r *http.Request) {
	raw := r.URL.Query().Get("url")
	u, err := url.Parse(raw)
	if err != nil {
		http.Error(w, "bad url", http.StatusBadRequest)
		return
	}
	if u.Scheme != "https" || !upstreams[u.Hostname()] {
		http.Error(w, "host not allowed", http.StatusForbidden)
		return
	}
	resp, err := http.Get(u.String())
	if err != nil {
		return
	}
	defer resp.Body.Close()
}

func Return(w http.ResponseWriter, r *http.Request) {
	next := r.FormValue("next")
	target, err := url.Parse(next)
	if err != nil {
		return
	}
	if slices.Contains(returnHosts, target.Hostname()) {
		http.Redirect(w, r, next, http.StatusFound)
		return
	}
	if strings.EqualFold(target.Hostname(), "login.example.com") {
		http.Redirect(w, r, target.String(), http.StatusFound)
	}
}

func Mirror(w http.ResponseWriter, r *http.Request) {
	raw := r.URL.Query().Get("src")
	u, err := url.Parse(raw)
	if err != nil || !upstreams[u.Host] {
		return
	}
	req, err := http.NewRequest(http.MethodGet, raw, nil)
	if err != nil {
		return
	}
	resp, err := http.DefaultClient.Do(req)
	if err == nil {
		resp.Body.Close()
	}
}
