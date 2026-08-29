package ddns

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestUpdateSendsTheTokenAsABearerAndReadsTheAnswer(t *testing.T) {
	var gotAuth, gotPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		gotPath = r.URL.Path
		w.Header().Set("content-type", "application/json")
		_, _ = w.Write([]byte(`{"ip":"203.0.113.7","changed":true,"state":"active","expiresAt":99}`))
	}))
	defer srv.Close()

	c := &Client{BaseURL: srv.URL}
	got, err := c.Update(context.Background(), "tok-123")
	if err != nil {
		t.Fatalf("Update: %v", err)
	}
	if gotAuth != "Bearer tok-123" {
		t.Fatalf("Authorization %q", gotAuth)
	}
	if gotPath != "/v1/update" {
		t.Fatalf("path %q", gotPath)
	}
	if got.IP != "203.0.113.7" || !got.Changed || got.State != "active" || got.ExpiresAt != 99 {
		t.Fatalf("result %+v", got)
	}
}

// The body carries no address. What the service writes is the source address
// of the connection, so sending one would be misleading at best.
func TestUpdateSendsNoAddress(t *testing.T) {
	var body []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ = readAllForTest(r)
		_, _ = w.Write([]byte(`{"ip":"203.0.113.7"}`))
	}))
	defer srv.Close()
	if _, err := (&Client{BaseURL: srv.URL}).Update(context.Background(), "t"); err != nil {
		t.Fatal(err)
	}
	if len(body) != 0 {
		t.Fatalf("sent a body: %q", body)
	}
}

func TestUpdateNamesTheTwoRefusalsThatMeanSomething(t *testing.T) {
	for _, tc := range []struct {
		status int
		want   error
	}{
		{http.StatusUnauthorized, ErrUnknownToken},
		{http.StatusGone, ErrReleased},
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(tc.status)
			_, _ = w.Write([]byte(`{"error":"no"}`))
		}))
		_, err := (&Client{BaseURL: srv.URL}).Update(context.Background(), "t")
		if !errors.Is(err, tc.want) {
			t.Errorf("status %d gave %v, want %v", tc.status, err, tc.want)
		}
		srv.Close()
	}
}

func TestUpdateReportsAnyOtherFailureWithItsStatus(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()
	_, err := (&Client{BaseURL: srv.URL}).Update(context.Background(), "t")
	if err == nil {
		t.Fatal("a 500 was not an error")
	}
	if errors.Is(err, ErrUnknownToken) || errors.Is(err, ErrReleased) {
		t.Fatalf("a 500 was classified as a token problem: %v", err)
	}
}

func readAllForTest(r *http.Request) ([]byte, error) {
	defer r.Body.Close()
	buf := make([]byte, 4096)
	n, _ := r.Body.Read(buf)
	return buf[:n], nil
}
