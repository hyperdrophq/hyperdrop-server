package api

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	"hyperdrop/server/internal/forward"
)

// FuzzOriginRouterOnAnyHost feeds the origin router a Host header, a path, a
// method and an Authorization header an outsider chose, on a server whose
// old address is old.example.com. Whatever they are:
//
//   - a path pinned to an origin is passed to the mux only on that origin,
//     the one exception being /download/ on the old address's file origin
//     for a request the router's caller vouches for (here, any bearer; the
//     server asks for an account's token);
//   - a redirect names one of the two current origins and nothing else, so
//     neither the Host header nor the path chooses where a visitor is sent;
//   - a redirect from a host that is not a current origin is temporary and
//     not stored.
func FuzzOriginRouterOnAnyHost(f *testing.F) {
	fwd, err := forward.Load(filepath.Join(f.TempDir(), "forwards"))
	if err != nil {
		f.Fatal(err)
	}
	if err := fwd.Put(forward.Entry{Domain: oldApp, Kind: forward.KindOwn}); err != nil {
		f.Fatal(err)
	}
	served := false
	router := originRouter(
		func() Origins { return OriginsFor(guardApp) },
		func(r *http.Request) bool {
			app, ok := ForwardedHost(fwd, guardApp, r.Host)
			return ok && !app && strings.HasPrefix(r.URL.Path, "/download/") && strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ")
		},
		nil,
		http.HandlerFunc(func(http.ResponseWriter, *http.Request) { served = true }))

	for _, seed := range []struct {
		method, host, path, auth string
	}{
		{"GET", oldApp, "/share/Qx7mK2pR9v", ""},
		{"GET", oldFile, "/download/Qx7mK2pR9v/slug", "Bearer hd_u_x"},
		{"GET", oldFile + ":443", "/download/Qx7mK2pR9v/slug", "bearer x"},
		{"GET", oldApp, "/download/Qx7mK2pR9v/slug", "Bearer x"},
		{"GET", "files." + oldFile, "/view/a/b", "Bearer x"},
		{"HEAD", "OLD.example.com.", "/f/3mJr7AoUXx2Wqd4p8bPZtK", ""},
		{"POST", oldApp, "/unlock/Qx7mK2pR9v", ""},
		{"GET", "evil.example", "//evil.example/share/x", ""},
		{"GET", guardApp + "@evil.example", "/share/x", ""},
		{"GET", "[::1]:443", "/zip/x?y=//evil.example", ""},
		{"GET", guardApp, "/view/a/b", ""},
		{"GET", guardFile, "/share/a", ""},
		{"GET", "", "/", "Basic x"},
		{"GET", oldApp, "/api/health", ""},
		{"GET", oldFile, "/download/../share/x", "Bearer x"},
	} {
		f.Add(seed.method, seed.host, seed.path, seed.auth)
	}
	f.Fuzz(func(t *testing.T, method, host, path, auth string) {
		r := &http.Request{Method: method, Host: host, URL: &url.URL{Path: path}, Header: http.Header{}}
		if auth != "" {
			r.Header.Set("Authorization", auth)
		}
		served = false
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, r)

		name := hostOnly(host)
		pinnedToFile := isPayloadPath(path) || isAccessPath(path)
		pinned := pinnedToFile || isPagePath(path)
		onItsOrigin := (pinnedToFile && name == guardFile) || (pinned && !pinnedToFile && name == guardApp)
		if served && pinned && !onItsOrigin {
			carveOut := strings.TrimSuffix(name, ".") == oldFile && strings.HasPrefix(path, "/download/") &&
				strings.HasPrefix(auth, "Bearer ")
			if !carveOut {
				t.Fatalf("%s %q %q (Authorization %q) reached the mux off its origin", method, host, path, auth)
			}
		}
		loc := rec.Header().Get("Location")
		if loc == "" {
			return
		}
		want := "https://" + guardApp
		if pinnedToFile {
			want = "https://" + guardFile
		}
		if !pinned || !strings.HasPrefix(loc, want+"/") {
			t.Fatalf("%s %q %q redirects to %q, want only %s/…", method, host, path, loc, want)
		}
		current := name == guardApp || name == guardFile
		switch {
		case current && rec.Code != http.StatusPermanentRedirect:
			t.Fatalf("between the current origins: %d", rec.Code)
		case !current && (rec.Code != http.StatusTemporaryRedirect || rec.Header().Get("Cache-Control") != "no-store"):
			t.Fatalf("from %q: %d, Cache-Control %q; want 307 and no-store", host, rec.Code, rec.Header().Get("Cache-Control"))
		}
	})
}
