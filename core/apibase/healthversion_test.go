package apibase

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

// A server's version is printed in a terminal and compared as text, so no
// control or format character of it survives the read.
func TestHealthKeepsNoControlCharacterOfTheServersVersion(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status": "ok", "version": "1.14.1\x1b]0;title\a\x1b[2J\u202e",
		})
	}))
	t.Cleanup(srv.Close)
	c, err := New(srv.URL, "")
	if err != nil {
		t.Fatal(err)
	}
	h, err := c.Health(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if want := "1.14.1]0;title[2J"; h.Version != want {
		t.Fatalf("version %q, want %q", h.Version, want)
	}
}

func TestHealthKeepsAnOrdinaryVersionAsSent(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"status": "ok", "version": "1.14.1"})
	}))
	t.Cleanup(srv.Close)
	c, err := New(srv.URL, "")
	if err != nil {
		t.Fatal(err)
	}
	h, err := c.Health(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if h.Version != "1.14.1" {
		t.Fatalf("version %q, want 1.14.1", h.Version)
	}
}
