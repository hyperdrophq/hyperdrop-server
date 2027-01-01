package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync/atomic"
	"testing"

	"hyperdrop/server/internal/api"
	"hyperdrop/server/internal/ddns"
	"hyperdrop/server/internal/domain"
	"hyperdrop/server/internal/forward"
)

// A server stopped while its free name was being replaced has the working
// name parked in the forwards file and no name in the slot. The next boot,
// whose environment still names it, puts it back with its own token: it asks
// for no new approval, and visitors keep their redirect.
func TestABootAfterAnInterruptedReplacementKeepsTheWorkingName(t *testing.T) {
	var claims atomic.Int32
	names := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/claim" {
			claims.Add(1)
		}
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	t.Cleanup(names.Close)
	dir := t.TempDir()
	db, store := openTestVolume(t, dir)
	t.Cleanup(func() { _ = db.Close() })
	dom, err := domain.Load(filepath.Join(dir, "domain"), "203.0.113.7")
	if err != nil {
		t.Fatal(err)
	}
	if err := dom.Adopt("alice.hyperdrop.link"); err != nil {
		t.Fatal(err)
	}
	fwd, err := forward.Load(filepath.Join(dir, "forwards"))
	if err != nil {
		t.Fatal(err)
	}
	if err := fwd.Put(forward.Entry{Domain: "alice.hyperdrop.link", Kind: forward.KindFree, State: forward.StateForwarding, Name: "alice", Token: "tok-alice", LastUpdate: 5}); err != nil {
		t.Fatal(err)
	}

	vol := api.Backend{DB: db, FS: store}
	addr := openAddressing(context.Background(), bootConfig{DataDir: dir, DDNSName: "alice", Domain: "alice.hyperdrop.link", PublicIP: "203.0.113.7", NamesURL: names.URL}, vol, newStatusWriter(""))
	if st := addr.dstore.Snapshot(); st.Name != "alice" || st.Token != "tok-alice" || st.Pending {
		t.Errorf("the slot holds %+v, want alice with her own token", st)
	}
	if n := claims.Load(); n != 0 {
		t.Errorf("the boot claimed a name it already holds %d times", n)
	}
	if got := addr.updater.NameStatus("alice.hyperdrop.link"); got != ddns.NameServes {
		t.Errorf("status = %q", got)
	}
	mux := api.NewServer(vol, version, addr.dom, addr.updater, api.Deployment{DataDir: dir})
	t.Cleanup(mux.Drain)
	for port, h := range map[string]http.Handler{"443": mux, "80": redirectToHTTPS(addr.dom, addr.forwards, "", mux.ServeAddressPending)} {
		r := httptest.NewRequest("GET", "/share/abc", nil)
		r.Host = "203.0.113.7"
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != http.StatusTemporaryRedirect || w.Header().Get("Location") != "https://alice.hyperdrop.link/share/abc" {
			t.Errorf("port %s: status %d, Location %q", port, w.Code, w.Header().Get("Location"))
		}
	}
}
