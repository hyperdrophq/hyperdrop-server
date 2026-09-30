package api

import (
	"bytes"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// captureLog routes the standard logger into a buffer for the test's life.
func captureLog(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	prev := log.Writer()
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(prev) })
	return &buf
}

func TestRefusedResponsesAreLoggedByRoutePatternNeverByPath(t *testing.T) {
	buf := captureLog(t)
	h := newTestAPI(t)
	id := createInbox(t, h, `{"name":"drops","receive":true,"password":"pw"}`)
	// No unlock cookie: the anonymous PUT is refused, and the refusal must
	// not name the file the stranger tried to send.
	req := httptest.NewRequest("PUT", "/receive/"+id+"/files/secret-name.pdf", strings.NewReader("x"))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code < 400 {
		t.Fatalf("expected a refusal without the cookie, got %d", rec.Code)
	}
	out := buf.String()
	if strings.Contains(out, "secret-name") {
		t.Fatalf("the log holds the relpath: %s", out)
	}
	if !strings.Contains(out, "route=PUT /receive/{id}/files/{name}") {
		t.Fatalf("the log lacks the route pattern: %s", out)
	}
	if !strings.Contains(out, "share="+id) {
		t.Fatalf("the log lacks the share id: %s", out)
	}
	if !strings.Contains(out, "status="+itoa(rec.Code)) {
		t.Fatalf("the log lacks the status: %s", out)
	}
}

func TestSuccessfulResponsesAreNotLogged(t *testing.T) {
	buf := captureLog(t)
	h := newTestAPI(t)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/api/health", nil))
	if rec.Code != 200 {
		t.Fatal(rec.Code)
	}
	if buf.Len() != 0 {
		t.Fatalf("logged a 200: %s", buf.String())
	}
}

func TestARefusalCarriesItsErrorCode(t *testing.T) {
	buf := captureLog(t)
	h := newTestAPI(t)
	rec := doReq(t, h, "GET", "/api/shares/"+strings.Repeat("a", 32), testToken, "")
	if rec.Code != 404 {
		t.Fatal(rec.Code)
	}
	if !strings.Contains(buf.String(), "code=not-found") {
		t.Fatalf("no code in %s", buf.String())
	}
}

func TestAPanicAnswers500AndIsLogged(t *testing.T) {
	buf := captureLog(t)
	h := recoverPanics(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { panic("boom") }))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/x", nil))
	if rec.Code != 500 {
		t.Fatal(rec.Code)
	}
	if !strings.Contains(buf.String(), "panic: boom") {
		t.Fatalf("panic not logged: %s", buf.String())
	}
}

