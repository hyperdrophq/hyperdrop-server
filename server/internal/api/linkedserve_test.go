package api

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"hyperdrop/server/internal/linked"
	"hyperdrop/server/internal/metadb"
	"hyperdrop/server/internal/store"
)

// seedLinkedVolume writes the fixture volume every linked-drop test reads:
// photo/2024/{a.jpg,b.jpg} and public-drop/index.html.
func seedLinkedVolume(t *testing.T) string {
	t.Helper()
	vol := t.TempDir()
	mk := func(p, body string) {
		os.MkdirAll(filepath.Dir(filepath.Join(vol, p)), 0o755)
		os.WriteFile(filepath.Join(vol, p), []byte(body), 0o644)
	}
	mk("photo/2024/a.jpg", "AAAA")
	mk("photo/2024/b.jpg", "BB")
	mk("public-drop/index.html", "<h1>hi</h1>")
	return vol
}

// linkedTestAPI is a handler with the fixture volume scanned in as its
// server roots.
func linkedTestAPI(t *testing.T) (http.Handler, *store.Store, string) {
	t.Helper()
	h, st, _, vol := linkedTestAPIParts(t)
	return h, st, vol
}

// linkedTestAPIUsers is linkedTestAPI plus the database, for a test that
// seeds accounts beyond the admin against the source allowlist.
func linkedTestAPIUsers(t *testing.T) (http.Handler, *store.Store, *metadb.DB) {
	t.Helper()
	h, st, db, _ := linkedTestAPIParts(t)
	return h, st, db
}

func linkedTestAPIParts(t *testing.T) (http.Handler, *store.Store, *metadb.DB, string) {
	t.Helper()
	vol := seedLinkedVolume(t)
	roots, err := linked.NewRoots(nil, []string{vol})
	if err != nil {
		t.Fatal(err)
	}
	b := testBackend(t)
	b.Roots = roots
	st := legacyStore(t)
	st.SetLinkedRoots(roots)
	return New(b, "2.0.0", testDomain(t), nil), st, b.DB, vol
}

func linkedDrop(t *testing.T, st *store.Store, source string) store.Drop {
	t.Helper()
	sh, err := st.CreateDrop(store.CreateOptions{Name: "trip", Source: source, Folder: true})
	if err != nil {
		t.Fatal(err)
	}
	sh, err = st.Get(sh.ID)
	if err != nil {
		t.Fatal(err)
	}
	return sh
}

func TestLinkedDropServesViewDownloadAndZipFromTheFolder(t *testing.T) {
	h, st, vol := linkedTestAPI(t)
	sh := linkedDrop(t, st, "photo/2024")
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
		t.Fatal("served stale bytes: the drop must read the file live")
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
	sh := linkedDrop(t, st, "photo/2024")
	os.WriteFile(filepath.Join(vol, "photo", "2024", "c.jpg"), []byte("C"), 0o644)
	rec := doReq(t, h, "GET", "/drop/"+sh.ID, "", "")
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "c.jpg") {
		t.Fatalf("listing: %d, has c.jpg=%v", rec.Code, strings.Contains(rec.Body.String(), "c.jpg"))
	}
}

func TestLinkedDropWhoseFolderIsGoneRendersTheUnavailablePage(t *testing.T) {
	h, st, vol := linkedTestAPI(t)
	sh := linkedDrop(t, st, "photo/2024")
	slug := sh.Files[0].Slug
	os.RemoveAll(filepath.Join(vol, "photo"))
	for _, p := range []string{"/drop/" + sh.ID, "/download/" + sh.ID + "/" + slug, "/zip/" + sh.ID} {
		rec := doReq(t, h, "GET", p, "", "")
		if rec.Code != 200 || !strings.Contains(rec.Body.String(), "not available on this server") {
			t.Errorf("%s: %d %q", p, rec.Code, rec.Body.String()[:min(80, rec.Body.Len())])
		}
	}
}

// The owner's own bearer fetch of a drop whose folder is gone gets an
// ERROR, never the unavailable page: `hyperdrop fetch` saves what it is
// handed, so an HTML page answered with 200 would land on disk as the file.
func TestLinkedBearerDownloadOfAGoneFolderIs404(t *testing.T) {
	h, st, vol := linkedTestAPI(t)
	sh := linkedDrop(t, st, "photo/2024")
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

// A linked drop serves its source folder live on every public byte route:
// /view and /download open one entry through the source's own root, and
// /zip streams the whole walk through it. The stored-blob layout holds
// nothing for any of them, so this is the whole of what makes a linked drop
// readable.
func TestALinkedEntryServesThroughItsSourceRoot(t *testing.T) {
	vol := seedLinkedVolume(t)
	roots, err := linked.NewRoots(nil, []string{vol})
	if err != nil {
		t.Fatal(err)
	}
	b := testBackendWithRoots(t, roots)
	h := New(b, "2.0.0", testDomain(t), nil)
	d, err := b.DB.CreateDrop(metadb.CreateOptions{Name: "trip", Owner: metadb.DefaultAdminName,
		Folder: true, Sources: []string{"photo/2024"}})
	if err != nil {
		t.Fatal(err)
	}
	a := linkedEntry(t, h, d.ID, "a.jpg")
	rec := doReq(t, h, "GET", "/download/"+d.ID+"/"+a.Slug, "", "")
	if rec.Code != 200 || rec.Body.String() != "AAAA" {
		t.Fatalf("download: %d %q", rec.Code, rec.Body.String())
	}
	if cd := rec.Header().Get("Content-Disposition"); !strings.Contains(cd, "a.jpg") {
		t.Fatalf("disposition = %q", cd)
	}
	if rec := doReq(t, h, "GET", "/view/"+d.ID+"/"+a.Slug, "", ""); rec.Code != 200 {
		t.Fatalf("view: %d", rec.Code)
	}
	// The bytes are read live, never copied: rewriting the file on the
	// server changes what the same link serves.
	if err := os.WriteFile(filepath.Join(vol, "photo", "2024", "a.jpg"), []byte("AAAAAAAA"), 0o644); err != nil {
		t.Fatal(err)
	}
	if rec := doReq(t, h, "GET", "/download/"+d.ID+"/"+a.Slug, "", ""); rec.Body.String() != "AAAAAAAA" {
		t.Fatal("served stale bytes: the drop must read the file live")
	}
	rec = doReq(t, h, "GET", "/zip/"+d.ID, "", "")
	if rec.Code != 200 || rec.Header().Get("Content-Length") != "" {
		t.Fatalf("zip: %d, Content-Length %q (a linked zip streams chunked)",
			rec.Code, rec.Header().Get("Content-Length"))
	}
	for _, name := range []string{"a.jpg", "b.jpg"} {
		if !strings.Contains(rec.Body.String(), name) {
			t.Errorf("zip lacks %s", name)
		}
	}
}

// linkedEntry reads one of a linked drop's entries back through the owner's
// own drop route, which is where a linked entry's slug is minted. It asserts
// the entry really is linked, so a test built on it cannot pass against an
// upload of the same name.
func linkedEntry(t *testing.T, h http.Handler, id, rel string) struct {
	Path   string `json:"path"`
	Slug   string `json:"slug"`
	Linked bool   `json:"linked"`
} {
	t.Helper()
	var d struct {
		Files []struct {
			Path   string `json:"path"`
			Slug   string `json:"slug"`
			Linked bool   `json:"linked"`
		} `json:"files"`
	}
	unmarshal(t, doReq(t, h, "GET", "/api/drops/"+id, testToken, ""), &d)
	for _, f := range d.Files {
		if f.Path == rel {
			if !f.Linked {
				t.Fatalf("%s is not a linked entry: %+v", rel, f)
			}
			return f
		}
	}
	t.Fatalf("drop %s holds no %s: %+v", id, rel, d.Files)
	panic("unreachable")
}

// A gallery fires one tile request per picture, and composing a linked drop
// costs a source walk plus a slug-assigning write, so the tile route must
// not resolve the drop through the walk. Proven from the outside: with the
// source folder GONE, every route that walks it renders the unavailable
// page, and the tile still comes back as itself.
func TestALinkedDropsTileIsServedWithoutWalkingTheSource(t *testing.T) {
	vol := seedLinkedVolume(t)
	roots, err := linked.NewRoots(nil, []string{vol})
	if err != nil {
		t.Fatal(err)
	}
	b := testBackendWithRoots(t, roots)
	h := New(b, "2.0.0", testDomain(t), nil)
	d, err := b.DB.CreateDrop(metadb.CreateOptions{Name: "trip", Owner: metadb.DefaultAdminName,
		Folder: true, Media: true, Sources: []string{"photo/2024"}})
	if err != nil {
		t.Fatal(err)
	}
	slug := linkedEntry(t, h, d.ID, "a.jpg").Slug
	tile := aJPEG(t, 24, 18)
	if rec := doReq(t, h, "PUT", "/api/drops/"+d.ID+"/thumbs/"+slug, testToken,
		string(tile)); rec.Code != 204 {
		t.Fatalf("put tile = %d %s", rec.Code, rec.Body)
	}
	if err := os.RemoveAll(filepath.Join(vol, "photo")); err != nil {
		t.Fatal(err)
	}
	// The source really is gone, so the assertion below cannot pass by
	// accident: the listing, which does walk it, says so.
	if rec := doReq(t, h, "GET", "/drop/"+d.ID, "", ""); !strings.Contains(rec.Body.String(),
		"not available on this server") {
		t.Fatalf("listing still resolves the source: %d", rec.Code)
	}
	rec := doReq(t, h, "GET", "/thumb/"+d.ID+"/"+slug, "", "")
	if rec.Code != 200 || rec.Header().Get("Content-Type") != "image/jpeg" {
		t.Fatalf("tile = %d %q, want the picture", rec.Code, rec.Header().Get("Content-Type"))
	}
	if rec.Body.String() != string(tile) {
		t.Fatalf("tile body is %d bytes, want the %d stored", rec.Body.Len(), len(tile))
	}
}
