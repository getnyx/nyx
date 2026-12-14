package main

import (
	"net/http"
	"os"
	"path/filepath"
)

type shelf struct{ dir string }

func (s shelf) docPath(name string) string {
	return s.dir + "/" + filepath.Base(name)
}

// Vulnerable: the method cleans its argument but returns the request's
// folder from its receiver in front of it.
func openDoc(w http.ResponseWriter, r *http.Request) {
	s := shelf{dir: r.FormValue("dir")}
	name := s.docPath(r.FormValue("doc"))
	f, err := os.Open("/srv/docs/" + name)
	if err != nil {
		return
	}
	defer f.Close()
}
