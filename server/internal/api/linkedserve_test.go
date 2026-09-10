package api

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"hyperdrop/server/internal/linked"
	"hyperdrop/server/internal/store"
	"hyperdrop/server/internal/users"
)

// seedLinkedVolume writes the fixture volume every linked-share test reads:
// photo/2024/{a.jpg,b.jpg} and public-share/index.html.
func seedLinkedVolume(t *testing.T) string {
	t.Helper()
	vol := t.TempDir()
	mk := func(p, body string) {
		os.MkdirAll(filepath.Dir(filepath.Join(vol, p)), 0o755)
		os.WriteFile(filepath.Join(vol, p), []byte(body), 0o644)
	}
	mk("photo/2024/a.jpg", "AAAA")
	mk("photo/2024/b.jpg", "BB")
	mk("public-share/index.html", "<h1>hi</h1>")
	return vol
}

// linkedTestAPI is newTestAPIStore with the fixture volume scanned in.
func linkedTestAPI(t *testing.T) (http.Handler, *store.Store, string) {
	t.Helper()
	h, st := newTestAPIStore(t)
	vol := seedLinkedVolume(t)
	roots, _ := linked.NewRoots(nil, []string{vol})
	st.SetLinkedRoots(roots)
	return h, st, vol
}

// linkedTestAPIUsers is linkedTestAPI plus the users.Manager, for a test
// that seeds accounts beyond the admin against the source allowlist.
func linkedTestAPIUsers(t *testing.T) (http.Handler, *store.Store, *users.Manager) {
	t.Helper()
	h, st, m := newTestAPIStoreUsers(t)
	vol := seedLinkedVolume(t)
	roots, _ := linked.NewRoots(nil, []string{vol})
	st.SetLinkedRoots(roots)
	return h, st, m
}

func linkedShare(t *testing.T, st *store.Store, source string) store.Share {
	t.Helper()
	sh, err := st.CreateShare(store.CreateOptions{Name: "trip", Source: source, Folder: true})
	if err != nil {
		t.Fatal(err)
	}
	sh, err = st.Get(sh.ID)
	if err != nil {
		t.Fatal(err)
	}
	return sh
}

func TestLinkedShareServesViewDownloadAndZipFromTheFolder(t *testing.T) {
	h, st, vol := linkedTestAPI(t)
	sh := linkedShare(t, st, "photo/2024")
	rec := doReq(t, h, "GET", "/download/"+sh.ID+"/"+sh.Files[0].Slug, "", "")
	if rec.Code != 200 || rec.Body.String() != "AAAA" {
		t.Fatalf("download: %d %q", rec.Code, rec.Body.String())
	}
	if cd := rec.Header().Get("Content-Disposition"); !strings.Contains(cd, "a.jpg") {
		t.Fatalf("disposition = %q", cd)
	}
	rec = doReq(t, h, "GET", "/view/"+sh.ID+"/"+sh.Files[0].Slug, "", "")
	if rec.Code != 200 {
		t.Fatalf("view: %d", rec.Code)
	}
	os.WriteFile(filepath.Join(vol, "photo", "2024", "a.jpg"), []byte("AAAAAAAA"), 0o644)
	rec = doReq(t, h, "GET", "/download/"+sh.ID+"/"+sh.Files[0].Slug, "", "")
	if rec.Body.String() != "AAAAAAAA" {
		t.Fatal("served stale bytes: the share must read the file live")
	}
	rec = doReq(t, h, "GET", "/zip/"+sh.ID, "", "")
	if rec.Code != 200 || rec.Header().Get("Content-Length") != "" {
		t.Fatalf("zip: %d, Content-Length %q (a linked zip streams chunked)", rec.Code, rec.Header().Get("Content-Length"))
	}
	if !strings.Contains(rec.Body.String(), "b.jpg") {
		t.Fatal("zip lacks b.jpg")
	}
}

func TestLinkedListingIsLive(t *testing.T) {
	h, st, vol := linkedTestAPI(t)
	sh := linkedShare(t, st, "photo/2024")
	os.WriteFile(filepath.Join(vol, "photo", "2024", "c.jpg"), []byte("C"), 0o644)
	rec := doReq(t, h, "GET", "/share/"+sh.ID, "", "")
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "c.jpg") {
		t.Fatalf("listing: %d, has c.jpg=%v", rec.Code, strings.Contains(rec.Body.String(), "c.jpg"))
	}
}

func TestLinkedShareWhoseFolderIsGoneRendersTheUnavailablePage(t *testing.T) {
	h, st, vol := linkedTestAPI(t)
	sh := linkedShare(t, st, "photo/2024")
	slug := sh.Files[0].Slug
	os.RemoveAll(filepath.Join(vol, "photo"))
	for _, p := range []string{"/share/" + sh.ID, "/download/" + sh.ID + "/" + slug, "/zip/" + sh.ID} {
		rec := doReq(t, h, "GET", p, "", "")
		if rec.Code != 200 || !strings.Contains(rec.Body.String(), "not available on this server") {
			t.Errorf("%s: %d %q", p, rec.Code, rec.Body.String()[:min(80, rec.Body.Len())])
		}
	}
}

// The owner's own bearer fetch of a share whose folder is gone gets an
// ERROR, never the unavailable page: `hyperdrop fetch` saves what it is
// handed, so an HTML page answered with 200 would land on disk as the file.
func TestLinkedBearerDownloadOfAGoneFolderIs404(t *testing.T) {
	h, st, vol := linkedTestAPI(t)
	sh := linkedShare(t, st, "photo/2024")
	slug := sh.Files[0].Slug
	os.RemoveAll(filepath.Join(vol, "photo"))
	rec := doReq(t, h, "GET", "/download/"+sh.ID+"/"+slug, testToken, "")
	if rec.Code != 404 || !strings.Contains(rec.Body.String(), "source-missing") {
		t.Fatalf("bearer download: %d %q", rec.Code, rec.Body.String())
	}
	rec = doReq(t, h, "GET", "/download/"+sh.ID+"/"+slug, "", "")
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "not available on this server") {
		t.Fatalf("anonymous download: %d %q", rec.Code, rec.Body.String())
	}
}
