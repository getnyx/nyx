package probes

import "net/http"

func cross(r *http.Request) {
	k := r.Header.Get("slot")
	theme := r.FormValue("theme")
	s, _ := browserStore.Get(r, "s")
	s.Values[k] = "value"     // request-selected key
	s.Values["theme"] = theme // untrusted session value
	doc, _ := catalog.Get(r, "s")
	doc.Values[k] = "value"
	doc.Values["theme"] = theme
	{
		browserStore := localStore{}
		view, _ := browserStore.Get(r, "s")
		view.Values[k] = "value"
		view.Values["theme"] = theme
	}
}
