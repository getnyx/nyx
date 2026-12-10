package proxy

import (
	"net/http"
	"net/url"
	"strings"
)

// Written by Register, so a listed host may be any name a caller added.
var upstreams = map[string]bool{
	"api.example.com": true,
}

func Register(r *http.Request) {
	upstreams[r.FormValue("host")] = true
}

func Fetch(w http.ResponseWriter, r *http.Request) {
	raw := r.URL.Query().Get("url")
	u, err := url.Parse(raw)
	if err != nil || !upstreams[u.Hostname()] {
		return
	}
	resp, err := http.Get(raw)
	if err == nil {
		resp.Body.Close()
	}
}

func Suffix(w http.ResponseWriter, r *http.Request) {
	raw := r.URL.Query().Get("url")
	u, err := url.Parse(raw)
	if err != nil || !strings.HasSuffix(u.Hostname(), ".example.com") {
		return
	}
	resp, err := http.Get(raw)
	if err == nil {
		resp.Body.Close()
	}
}

func Rebuilt(w http.ResponseWriter, r *http.Request) {
	next := r.FormValue("next")
	u, err := url.Parse(next)
	if err != nil || u.Hostname() != "app.example.com" {
		return
	}
	http.Redirect(w, r, "https:"+u.Path, http.StatusFound)
}
