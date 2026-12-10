package api

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"hyperdrop/server/internal/forward"
)

// releaseCounter is a names service that records the token of every
// disconnect and answers each with status.
type releaseCounter struct {
	mu     sync.Mutex
	status int
	tokens []string
}

func (c *releaseCounter) serve(t *testing.T) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c.mu.Lock()
		defer c.mu.Unlock()
		if r.Method == http.MethodDelete && r.URL.Path == "/v1/name" {
			c.tokens = append(c.tokens, strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "))
		}
		w.WriteHeader(c.status)
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

func (c *releaseCounter) released() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]string(nil), c.tokens...)
}

type forwardsDoc struct {
	Domain     string `json:"domain"`
	CertStatus map[string]struct {
		State string `json:"state"`
	} `json:"certStatus"`
	Forwards []struct {
		Domain      string `json:"domain"`
		Kind        string `json:"kind"`
		Since       int64  `json:"since"`
		State       string `json:"state"`
		Detail      string `json:"detail"`
		Certificate *struct {
			State     string `json:"state"`
			LastError string `json:"lastError"`
		} `json:"certificate"`
	} `json:"forwards"`
}

func TestDomainListsTheOldAddress(t *testing.T) {
	r := newOldAddressRig(t, testBackend(t))
	r.move(t, oldApp)
	rec := doReq(t, r.h, "GET", "/api/domain", testToken, "")
	if strings.Contains(rec.Body.String(), "forwards") {
		t.Fatalf("a server that never moved lists forwards: %s", rec.Body)
	}
	r.move(t, guardApp)
	r.dom.RecordCertEvent("cert_obtained", map[string]any{"identifier": guardApp})
	r.dom.RecordCertEvent("cert_obtained", map[string]any{"identifier": oldApp})
	r.dom.RecordCertEvent("cert_failed", map[string]any{"identifier": oldApp, "error": "no valid A records"})
	if _, err := r.fwd.Change(oldApp, func(e *forward.Entry) { e.State, e.Detail = forward.StateWaiting, "its records moved" }); err != nil {
		t.Fatal(err)
	}
	var doc forwardsDoc
	rec = doReq(t, r.h, "GET", "/api/domain", testToken, "")
	unmarshal(t, rec, &doc)
	if doc.Domain != guardApp || len(doc.Forwards) != 1 {
		t.Fatalf("document = %s", rec.Body)
	}
	f := doc.Forwards[0]
	if f.Domain != oldApp || f.Kind != "own" || f.Since == 0 || f.State != "waiting" || f.Detail != "its records moved" ||
		f.Certificate == nil || f.Certificate.State != "issued" || f.Certificate.LastError != "no valid A records" {
		t.Fatalf("forward = %+v in %s", f, rec.Body)
	}
	if _, listed := doc.CertStatus[oldApp]; listed || doc.CertStatus[guardApp].State != "issued" {
		t.Fatalf("certStatus = %+v, want the current domain's alone", doc.CertStatus)
	}
}

func TestAnOldFreeNamesTokenIsNeverListed(t *testing.T) {
	r := newOldAddressRig(t, testBackend(t))
	r.move(t, guardApp)
	if err := r.fwd.Put(forward.Entry{Domain: "alice.hyperdrop.link", Kind: forward.KindFree, Name: "alice", Token: "tok-secret-alice", LastIP: "203.0.113.9"}); err != nil {
		t.Fatal(err)
	}
	rec := doReq(t, r.h, "GET", "/api/domain", testToken, "")
	body := rec.Body.String()
	if !strings.Contains(body, `"domain":"alice.hyperdrop.link"`) || !strings.Contains(body, `"kind":"free"`) {
		t.Fatalf("document = %s", body)
	}
	if strings.Contains(body, "tok-secret-alice") || strings.Contains(body, "token") {
		t.Fatalf("the document carries the machine token: %s", body)
	}
}

func TestAnOldOwnDomainsRecipeIsNeverListed(t *testing.T) {
	r := newOldAddressRig(t, testBackend(t))
	r.move(t, guardApp)
	recipe := []byte(`{"mode":"custom","domain":"old.example.com","secrets":{"token":"provider-secret"},"requests":[{"method":"PUT","url":"https://dns.example.net/{{.token}}"}]}`)
	if err := r.fwd.Put(forward.Entry{Domain: "old.example.com", Kind: forward.KindOwn, Recipe: recipe, LastProbe: "203.0.113.9"}); err != nil {
		t.Fatal(err)
	}
	rec := doReq(t, r.h, "GET", "/api/domain", testToken, "")
	body := rec.Body.String()
	if !strings.Contains(body, `"domain":"old.example.com"`) || !strings.Contains(body, `"kind":"own"`) {
		t.Fatalf("document = %s", body)
	}
	for _, leak := range []string{"provider-secret", "recipe", "dns.example.net", "203.0.113.9"} {
		if strings.Contains(body, leak) {
			t.Fatalf("the document carries the kept recipe (%s): %s", leak, body)
		}
	}
}

func TestEndingAForwardIsAnAdminsCall(t *testing.T) {
	b := testBackend(t)
	r := newOldAddressRig(t, b)
	r.move(t, oldApp, guardApp)
	user := seedUser(t, b.DB, "alice")
	path := "/api/domain/forwards/" + oldApp
	if rec := doReq(t, r.h, "DELETE", path, "", ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("no token = %d, want 401", rec.Code)
	}
	if rec := doReq(t, r.h, "DELETE", path, user, ""); rec.Code != http.StatusForbidden {
		t.Fatalf("a user = %d, want 403", rec.Code)
	}
	if !r.fwd.Forwards(oldApp, guardApp) {
		t.Fatal("a refused call ended the forward")
	}
}

func TestEndingAnOwnDomainsForward(t *testing.T) {
	changes := 0
	dep := Deployment{AddressChange: func(change func() bool) {
		changes++
		if change() {
			t.Error("ending a forward reported itself as an accepted address change, which drops a change waiting on DSM")
		}
	}}
	r := newOldAddressRigWith(t, testBackend(t), "http://127.0.0.1:1", dep)
	var ended []string
	r.upd.ForwardEnded = func(d string) { ended = append(ended, d) }
	r.move(t, oldApp, guardApp)

	for _, name := range []string{"other.example.com", guardApp, "not a domain", "files." + oldApp} {
		rec := doReq(t, r.h, "DELETE", "/api/domain/forwards/"+strings.ReplaceAll(name, " ", "%20"), testToken, "")
		if rec.Code != http.StatusNotFound || errCode(t, rec.Body.String()) != "not-forwarding" {
			t.Errorf("DELETE %q = %d %s, want 404 not-forwarding", name, rec.Code, rec.Body)
		}
	}
	rec := doReq(t, r.h, "DELETE", "/api/domain/forwards/OLD.Example.com", testToken, "")
	if rec.Code != 200 {
		t.Fatalf("DELETE = %d %s", rec.Code, rec.Body)
	}
	var doc forwardsDoc
	unmarshal(t, rec, &doc)
	if doc.Domain != guardApp || len(doc.Forwards) != 0 {
		t.Fatalf("answer = %s, want the domain document with no forwards", rec.Body)
	}
	if len(ended) != 1 || ended[0] != oldApp || len(r.fwd.Entries()) != 0 {
		t.Fatalf("ended %v, entries %v", ended, r.fwd.Entries())
	}
	if changes == 0 {
		t.Fatal("the call did not run in order with the address changes")
	}
	// The old host is a foreign host again, and a second call finds nothing.
	if _, ok := ForwardedHost(r.fwd, guardApp, oldApp); ok {
		t.Fatal("the old address still forwards")
	}
	if rec := doReq(t, r.h, "DELETE", "/api/domain/forwards/"+oldApp, testToken, ""); rec.Code != http.StatusNotFound {
		t.Fatalf("a second DELETE = %d, want 404", rec.Code)
	}
}

func TestEndingAFreeNamesForwardDisconnectsItFirst(t *testing.T) {
	names := &releaseCounter{status: http.StatusBadGateway}
	r := newOldAddressRigWith(t, testBackend(t), names.serve(t), Deployment{})
	r.move(t, guardApp)
	free := forward.Entry{Domain: "alice.hyperdrop.link", Kind: forward.KindFree, Name: "alice", Token: "tok-alice"}
	if err := r.fwd.Put(free); err != nil {
		t.Fatal(err)
	}
	path := "/api/domain/forwards/alice.hyperdrop.link"

	// The names service does not answer: the name still forwards.
	rec := doReq(t, r.h, "DELETE", path, testToken, "")
	if rec.Code != http.StatusBadGateway || errCode(t, rec.Body.String()) != "names-unreachable" {
		t.Fatalf("DELETE with the names service down = %d %s", rec.Code, rec.Body)
	}
	if _, ok := r.fwd.Get("alice.hyperdrop.link"); !ok {
		t.Fatal("the entry was removed although the name was not disconnected")
	}

	names.mu.Lock()
	names.status = http.StatusOK
	names.mu.Unlock()
	if rec := doReq(t, r.h, "DELETE", path, testToken, ""); rec.Code != 200 {
		t.Fatalf("DELETE = %d %s", rec.Code, rec.Body)
	}
	if got := names.released(); len(got) != 2 || got[1] != "tok-alice" {
		t.Fatalf("disconnects = %v", got)
	}
	if len(r.fwd.Entries()) != 0 || len(r.fwd.Releasing()) != 0 {
		t.Fatalf("entries %v, releasing %v", r.fwd.Entries(), r.fwd.Releasing())
	}

	// A connection the registry already forgot counts as disconnected.
	names.mu.Lock()
	names.status = http.StatusUnauthorized
	names.mu.Unlock()
	_ = r.fwd.Put(free)
	if rec := doReq(t, r.h, "DELETE", path, testToken, ""); rec.Code != 200 || len(r.fwd.Entries()) != 0 {
		t.Fatalf("DELETE after the registry forgot the token = %d %s", rec.Code, rec.Body)
	}
}

// A forwards file that does not take the write is this server's own
// failure, never the names service's: an old own domain involves no names
// service at all, and for a free name the disconnect already succeeded.
func TestEndingAForwardThatCannotBeWrittenIsNotANamesFailure(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("a read-only directory does not stop root")
	}
	names := &releaseCounter{status: http.StatusOK}
	r := newOldAddressRigWith(t, testBackend(t), names.serve(t), Deployment{})
	r.move(t, oldApp, guardApp)
	dir := filepath.Dir(r.dom.Path)
	readOnly := func(on bool) {
		mode := os.FileMode(0o700)
		if on {
			mode = 0o500
		}
		if err := os.Chmod(dir, mode); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() { readOnly(false) })
	refused := func(what, domain string) {
		t.Helper()
		readOnly(true)
		rec := doReq(t, r.h, "DELETE", "/api/domain/forwards/"+domain, testToken, "")
		readOnly(false)
		if rec.Code != http.StatusInternalServerError || errCode(t, rec.Body.String()) != "" ||
			!strings.Contains(rec.Body.String(), "internal error (ref ") || strings.Contains(rec.Body.String(), "names") {
			t.Fatalf("%s = %d %s, want the uncoded 500 every storage failure answers", what, rec.Code, rec.Body)
		}
		if _, ok := r.fwd.Get(domain); !ok {
			t.Fatalf("%s: the entry is gone although the file was not written", what)
		}
	}
	refused("an own domain", oldApp)
	if got := names.released(); len(got) != 0 {
		t.Fatalf("an own domain reached the names service: %v", got)
	}
	if rec := doReq(t, r.h, "DELETE", "/api/domain/forwards/"+oldApp, testToken, ""); rec.Code != 200 {
		t.Fatalf("with the file writable again = %d %s", rec.Code, rec.Body)
	}

	if err := r.fwd.Put(forward.Entry{Domain: "alice.hyperdrop.link", Kind: forward.KindFree, Name: "alice", Token: "tok-alice"}); err != nil {
		t.Fatal(err)
	}
	refused("a free name already disconnected", "alice.hyperdrop.link")
	if got := names.released(); len(got) != 1 || got[0] != "tok-alice" {
		t.Fatalf("disconnects = %v", got)
	}
}
