package audit

import (
	"bytes"
	"html/template"
	"log"
	"net/http"
)

var page = template.Must(template.New("page").Parse("<p>{{.Title}}</p>"))

func renderPage(r *http.Request) {
	data := struct{ Title string }{r.FormValue("title")}
	var out bytes.Buffer
	if err := page.Execute(&out, data); err != nil {
		log.Printf("render failed: %v", err)
	}
	err := page.ExecuteTemplate(&out, "page", data)
	log.Println(err)
}
