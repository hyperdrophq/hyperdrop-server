package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"hyperdrop/server/internal/ddns"
	"hyperdrop/server/internal/domain"
	"hyperdrop/server/internal/forward"
)

// The old address of the servers these tests build. The current domain is
// guardApp.
const (
	oldApp  = "old.example.com"
	oldFile = "files.old.example.com"
)

// oldAddressRig is a handler whose domain manager, updater and forwards
// file are wired as boot wires them. It starts with no domain, so a test can
// build its shares on one host before the origins split.
type oldAddressRig struct {
	h   http.Handler
	dom *domain.Manager
	upd *ddns.Updater
	fwd *forward.Store
	// ddnsPath is the updater's state file.
	ddnsPath string
}

func newOldAddressRig(t *testing.T, b Backend) *oldAddressRig {
	t.Helper()
	return newOldAddressRigWith(t, b, "http://127.0.0.1:1", Deployment{})
}

// newOldAddressRigWith is newOldAddressRig over the names service at
// namesURL and the deployment dep.
func newOldAddressRigWith(t *testing.T, b Backend, namesURL string, dep Deployment) *oldAddressRig {
	t.Helper()
	dir := t.TempDir()
	dom, err := domain.Load(filepath.Join(dir, "domain"), "203.0.113.7")
	if err != nil {
		t.Fatal(err)
	}
	store, err := ddns.Load(filepath.Join(dir, "ddns"))
	if err != nil {
		t.Fatal(err)
	}
	fwd, err := forward.Load(filepath.Join(dir, "forwards"))
	if err != nil {
		t.Fatal(err)
	}
	upd := ddns.NewUpdater(store, &ddns.Client{BaseURL: namesURL}, func(context.Context) (string, bool) { return "", false })
	upd.Domain = dom.Current
	upd.Forwards = fwd
	dom.Leaving = upd.Leaving
	dom.Moved = func(_, to string) { upd.Left(to) }
	return &oldAddressRig{h: newHandler(b, "2.0.0", dom, upd, dep).routes(), dom: dom, upd: upd, fwd: fwd, ddnsPath: filepath.Join(dir, "ddns")}
}

// move adopts each domain in turn, so the one before the last is the old
// address.
func (r *oldAddressRig) move(t *testing.T, domains ...string) {
	t.Helper()
	for _, d := range domains {
		if err := r.dom.Adopt(d); err != nil {
			t.Fatalf("Adopt(%q): %v", d, err)
		}
	}
}

// withOldAddress is a server on guardApp whose old address is oldApp.
func withOldAddress(t *testing.T) *oldAddressRig {
	t.Helper()
	r := newOldAddressRig(t, testBackend(t))
	r.move(t, oldApp, guardApp)
	return r
}

func reqBearer(t *testing.T, h http.Handler, method, host, path, token string) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequest(method, path, nil)
	r.Host = host
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	return rec
}

// wantForward asserts rec is the old address's redirect: temporary, never
// stored, to exactly want, and setting no cookie.
func wantForward(t *testing.T, what string, rec *httptest.ResponseRecorder, want string) {
	t.Helper()
	if rec.Code != http.StatusTemporaryRedirect {
		t.Errorf("%s = %d, want 307", what, rec.Code)
		return
	}
	if got := rec.Header().Get("Location"); got != want {
		t.Errorf("%s: Location %q, want %q", what, got, want)
	}
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("%s: Cache-Control %q, want no-store", what, got)
	}
	if got := rec.Header().Values("Set-Cookie"); len(got) != 0 {
		t.Errorf("%s sets a cookie on the old host: %v", what, got)
	}
}

func TestTheOldAddressForwardsPagesAndPayloads(t *testing.T) {
	r := withOldAddress(t)
	id := createShare(t, r.h, "mine")
	slug := uploadGetSlug(t, r.h, id, "a.txt", "data")
	const app, file = "https://" + guardApp, "https://" + guardFile

	for _, method := range []string{"GET", "HEAD"} {
		for _, c := range []struct{ host, path, want string }{
			{oldApp, "/share/" + id + "?x=1&y=%2F", app + "/share/" + id + "?x=1&y=%2F"},
			{oldFile, "/share/" + id, app + "/share/" + id},
			{oldApp, "/", app + "/"},
			{oldApp, "/join", app + "/join"},
			{oldApp, "/app", app + "/app"},
			{oldApp + ":443", "/receive/" + id, app + "/receive/" + id},
			{"OLD.Example.com", "/unlock/" + id, app + "/unlock/" + id},
			{oldApp, "/view/" + id + "/" + slug, file + "/view/" + id + "/" + slug},
			{oldFile, "/view/" + id + "/" + slug, file + "/view/" + id + "/" + slug},
			{oldFile, "/download/" + id + "/" + slug, file + "/download/" + id + "/" + slug},
			{oldApp, "/zip/" + id, file + "/zip/" + id},
			{oldFile, "/site/" + id + "/index.html", file + "/site/" + id + "/index.html"},
			{oldFile, "/thumb/" + id + "/" + slug, file + "/thumb/" + id + "/" + slug},
			{oldApp, "/access/" + id, file + "/access/" + id},
		} {
			wantForward(t, method+" "+c.host+c.path, req(t, r.h, method, c.host, c.path), c.want)
		}
	}
	// A path that looks like another host stays a path under a fixed host:
	// no redirect from the old address names a host the request chose.
	for _, path := range []string{"//evil.example/share/x", "/share//evil.example", "/view/%2F%2Fevil.example/x"} {
		loc := req(t, r.h, "GET", oldApp, path).Header().Get("Location")
		if strings.HasPrefix(loc, "//") || (strings.Contains(loc, "://") &&
			!strings.HasPrefix(loc, app+"/") && !strings.HasPrefix(loc, file+"/")) {
			t.Errorf("GET %s%s redirects to %q", oldApp, path, loc)
		}
	}
}

func TestOtherMethodsOnTheOldAddressAreNotFound(t *testing.T) {
	r := withOldAddress(t)
	id := createShare(t, r.h, "mine")
	for _, c := range []struct{ method, host, path string }{
		{"POST", oldApp, "/unlock/" + id},
		{"PUT", oldApp, "/receive/" + id + "/files/a.txt"},
		{"POST", oldFile, "/f/3mJr7AoUXx2Wqd4p8bPZtK/unlock"},
		{"DELETE", oldFile, "/download/" + id + "/x"},
	} {
		if rec := req(t, r.h, c.method, c.host, c.path); rec.Code != http.StatusNotFound || rec.Header().Get("Location") != "" {
			t.Errorf("%s %s%s = %d (Location %q), want 404", c.method, c.host, c.path, rec.Code, rec.Header().Get("Location"))
		}
	}
}

// A client whose registry entry still names the old address fetches its own
// download from the old file origin with its token, and is served there.
// Nothing else is: not the old app host, not another payload route, and not
// a request without the header.
func TestTheOldFileOriginServesABearerDownloadInPlace(t *testing.T) {
	r := withOldAddress(t)
	id := createShare(t, r.h, "mine")
	slug := uploadGetSlug(t, r.h, id, "a.txt", "the bytes")
	path := "/download/" + id + "/" + slug

	rec := reqBearer(t, r.h, "GET", oldFile, path, testToken)
	if rec.Code != 200 || rec.Body.String() != "the bytes" {
		t.Fatalf("bearer download on the old file origin = %d %q, want the file", rec.Code, rec.Body)
	}
	if got := rec.Header().Values("Set-Cookie"); len(got) != 0 {
		t.Errorf("the download set a cookie on the old host: %v", got)
	}
	if !strings.HasPrefix(rec.Header().Get("Content-Disposition"), "attachment") {
		t.Errorf("Content-Disposition %q: the old host must never render a file", rec.Header().Get("Content-Disposition"))
	}
	const file = "https://" + guardFile
	wantForward(t, "no bearer", req(t, r.h, "GET", oldFile, path), file+path)
	wantForward(t, "bearer on the old app host", reqBearer(t, r.h, "GET", oldApp, path, testToken), file+path)
	view := "/view/" + id + "/" + slug
	wantForward(t, "bearer view", reqBearer(t, r.h, "GET", oldFile, view, testToken), file+view)
	zip := "/zip/" + id
	wantForward(t, "bearer zip", reqBearer(t, r.h, "GET", oldFile, zip, testToken), file+zip)
	// A bearer that is no account's token is no credential.
	wantForward(t, "a junk bearer", reqBearer(t, r.h, "GET", oldFile, path, "hd_u_"+strings.Repeat("x", 59)), file+path)
	wantForward(t, "an empty bearer", reqBearer(t, r.h, "GET", oldFile, path, " "), file+path)
	// A host that is not the old address gets no such service.
	wantForward(t, "bearer on a foreign host", reqBearer(t, r.h, "GET", "files.evil.example", path, testToken), file+path)
}

// The API answers in place on the old address: a client still on it reads
// the new domain from health, which is how it follows the move.
func TestTheOldAddressServesTheAPI(t *testing.T) {
	r := withOldAddress(t)
	id := createShare(t, r.h, "mine")
	for _, host := range []string{oldApp, oldFile} {
		rec := req(t, r.h, "GET", host, "/api/health")
		var health struct {
			Domain string `json:"domain"`
		}
		unmarshal(t, rec, &health)
		if rec.Code != 200 || health.Domain != guardApp {
			t.Errorf("health on %s = %d, domain %q; want 200 naming %s", host, rec.Code, health.Domain, guardApp)
		}
		if rec := reqBearer(t, r.h, "GET", host, "/api/shares/"+id, testToken); rec.Code != 200 {
			t.Errorf("an authenticated read on %s = %d", host, rec.Code)
		}
		for _, path := range []string{"/share/" + id + "/status", "/card.png", "/.well-known/hyperdrop-names", "/favicon.ico"} {
			if rec := req(t, r.h, "GET", host, path); rec.Header().Get("Location") != "" {
				t.Errorf("%s%s redirects to %q, want it answered in place", host, path, rec.Header().Get("Location"))
			}
		}
	}
}

// Moving back swaps the two addresses. Neither direction was ever answered
// with a redirect a browser keeps, so the swap cannot loop.
func TestMovingBackReversesTheForwardWithoutALoop(t *testing.T) {
	r := withOldAddress(t)
	id := createShare(t, r.h, "mine")
	path := "/share/" + id
	wantForward(t, "before", req(t, r.h, "GET", oldApp, path), "https://"+guardApp+path)

	r.move(t, oldApp)
	if rec := req(t, r.h, "GET", oldApp, path); rec.Code != 200 {
		t.Fatalf("the address moved back to = %d, want its page served", rec.Code)
	}
	wantForward(t, "after", req(t, r.h, "GET", guardApp, path), "https://"+oldApp+path)
	wantForward(t, "after, file origin", req(t, r.h, "GET", guardFile, "/zip/"+id), "https://"+oldFile+"/zip/"+id)
	// Following the redirect lands on a host that serves.
	if rec := req(t, r.h, "GET", oldFile, "/zip/"+id); rec.Code != 200 {
		t.Errorf("the forwarded zip = %d", rec.Code)
	}
}

// Only the address last left forwards as an old address; the one before it
// is a foreign host again, and a foreign host is sent to the app origin's
// equivalent of the path with the same temporary redirect.
func TestAnAddressLeftTwiceAgoIsAForeignHost(t *testing.T) {
	r := newOldAddressRig(t, testBackend(t))
	r.move(t, "first.example.com", oldApp, guardApp)
	id := createShare(t, r.h, "mine")
	if _, ok := ForwardedHost(r.fwd, guardApp, "first.example.com"); ok {
		t.Fatal("the address left twice ago still forwards")
	}
	path := "/download/" + id + "/x"
	if rec := reqBearer(t, r.h, "GET", "files.first.example.com", path, testToken); rec.Code != http.StatusTemporaryRedirect {
		t.Errorf("a bearer download on a host that no longer forwards = %d, want the redirect", rec.Code)
	}
}

func TestForwardedHostNeverNamesACurrentOrigin(t *testing.T) {
	fwd, err := forward.Load(filepath.Join(t.TempDir(), "forwards"))
	if err != nil {
		t.Fatal(err)
	}
	// An old address that is the parent of the current domain: its file
	// origin is spelled exactly like a current origin would be were the
	// current domain "files.example.com".
	_ = fwd.Put(forward.Entry{Domain: "example.com", Kind: forward.KindOwn})
	current := "files.example.com"
	for host, want := range map[string][2]bool{
		"example.com":             {true, true},
		"Example.com.:443":        {true, true},
		"files.example.com":       {false, false},
		"files.files.example.com": {false, false},
		"other.example.com":       {false, false},
		"":                        {false, false},
	} {
		app, ok := ForwardedHost(fwd, current, host)
		if app != want[0] || ok != want[1] {
			t.Errorf("ForwardedHost(%q) = %v, %v; want %v, %v", host, app, ok, want[0], want[1])
		}
	}
	if _, ok := ForwardedHost(nil, current, "example.com"); ok {
		t.Error("a server with no forwards file forwards")
	}
	if _, ok := ForwardedHost(fwd, "", "example.com"); ok {
		t.Error("a server with no domain forwards")
	}
}
