package main

import (
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

// The self-check turns "starts but never serves" into a nonzero exit, which
// is what lets the updater's rollback see a broken new binary. It must pass
// once the health route answers, even when the first probes fail.
func TestWaitServingSucceedsOnceHealthAnswers(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) < 3 {
			http.Error(w, "warming up", http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	if !waitServing(srv.URL, 5*time.Second, 10*time.Millisecond) {
		t.Fatal("a serving health route must pass the self-check")
	}
}

func TestWaitServingFailsWhenNothingAnswers(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "wedged", http.StatusInternalServerError)
	}))
	defer srv.Close()
	if waitServing(srv.URL, 300*time.Millisecond, 50*time.Millisecond) {
		t.Fatal("a route that never answers 200 must fail the self-check")
	}
}
