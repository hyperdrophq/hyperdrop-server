package apibase

import (
	"compress/gzip"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// AnswerCut names an answer whose body could not be read to its end, on either
// protocol and under a content coding, with the read's own error and text. A
// refusal, an answer that is not JSON, a request that got no answer and the
// caller's cancel are none.
func TestAnswerCut(t *testing.T) {
	half := func(w http.ResponseWriter) {
		w.Write([]byte(`{"status":`))
		w.(http.Flusher).Flush()
		panic(http.ErrAbortHandler)
	}
	for name, tc := range map[string]struct {
		http2  bool
		answer http.HandlerFunc
		cut    bool
	}{
		"HTTP/1.1": {false, func(w http.ResponseWriter, r *http.Request) { half(w) }, true},
		"HTTP/2":   {true, func(w http.ResponseWriter, r *http.Request) { half(w) }, true},
		"HTTP/2, compressed": {true, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Encoding", "gzip")
			gz := gzip.NewWriter(w)
			gz.Write([]byte(`{"status":`))
			gz.Flush()
			w.(http.Flusher).Flush()
			panic(http.ErrAbortHandler)
		}, true},
		"refused":   {true, func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(403) }, false},
		"not JSON":  {true, func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("<html>")) }, false},
		"no answer": {true, func(w http.ResponseWriter, r *http.Request) { panic(http.ErrAbortHandler) }, false},
	} {
		srv := httptest.NewUnstartedServer(tc.answer)
		srv.EnableHTTP2 = tc.http2
		srv.StartTLS()
		c, err := New(srv.URL, "t")
		if err != nil {
			t.Fatal(err)
		}
		c.HTTP = srv.Client()
		var out struct{}
		err = c.Do(context.Background(), "GET", "api/x", true, nil, &out)
		if err == nil || AnswerCut(err) != tc.cut {
			t.Errorf("%s: AnswerCut(%v) = %v, want %v", name, err, AnswerCut(err), tc.cut)
		}
		var marked answerCut
		if errors.As(err, &marked) && marked.Error() != marked.err.Error() {
			t.Errorf("%s: the mark changed the text to %q", name, marked.Error())
		}
		srv.Close()
	}
}

// A body abandoned by its caller or by the call's own deadline answers the
// context's error itself.
func TestACancelledBodyIsNoCutAnswer(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{`))
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	defer srv.Close()
	c, err := New(srv.URL, "t")
	if err != nil {
		t.Fatal(err)
	}
	var out struct{}
	if err := c.DoTimeout(context.Background(), 50*time.Millisecond, "GET", "api/x", true, nil, &out); err != context.DeadlineExceeded {
		t.Fatalf("err = %#v", err)
	}
}
