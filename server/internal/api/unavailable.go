package api

import (
	"log"
	"net/http"

	"hyperdrop/server/internal/store"
)

var unavailableTmpl = page("unavailable", "unavailable.html")

type unavailableData struct {
	ID    string
	Title string
}

// renderUnavailable answers every public route of a linked share whose
// source cannot be read: the share exists, the folder behind it does not,
// which is the owner's to fix and the visitor's to be told about.
func (h *handler) renderUnavailable(w http.ResponseWriter, sh store.Share) {
	d := unavailableData{ID: sh.ID, Title: sh.Name}
	if d.Title == "" {
		d.Title = "Files"
	}
	noIndex(w)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := unavailableTmpl.Execute(w, d); err != nil {
		log.Printf("unavailable page %s: %v", sh.ID, err)
	}
}
