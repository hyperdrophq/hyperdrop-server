package api

import (
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"hyperdrop/server/internal/linked"
	"hyperdrop/server/internal/users"
)

func TestHealthReportsSourcesOnlyWithARoot(t *testing.T) {
	h, st := newTestAPIStore(t)
	var out map[string]any
	unmarshal(t, doReq(t, h, "GET", "/api/health", "", ""), &out)
	if _, has := out["sources"]; has {
		t.Fatal("sources reported with no roots")
	}
	vol := t.TempDir()
	os.Mkdir(filepath.Join(vol, "photo"), 0o755)
	roots, _ := linked.NewRoots(nil, []string{vol})
	st.SetLinkedRoots(roots)
	unmarshal(t, doReq(t, h, "GET", "/api/health", "", ""), &out)
	if out["sources"] != true {
		t.Fatalf("health = %v", out)
	}
	_ = json.Marshal
}

// userSourceRoots decodes rec into a FRESH struct so an omitted sourceRoots
// key reads as nil rather than leaking a value from an earlier response.
func userSourceRoots(t *testing.T, rec *httptest.ResponseRecorder) []string {
	t.Helper()
	var res struct {
		User struct {
			SourceRoots []string `json:"sourceRoots"`
		} `json:"user"`
	}
	unmarshal(t, rec, &res)
	return res.User.SourceRoots
}

func TestSourceRootsRoundTripOnUsers(t *testing.T) {
	h := newTestAPI(t)
	rec := doReq(t, h, "POST", "/api/users", testToken,
		`{"username":"bob","quotaBytes":1,"sourceRoots":["photo/2024","public-share"]}`)
	if rec.Code != 201 {
		t.Fatalf("create: %d %s", rec.Code, rec.Body)
	}
	roots := userSourceRoots(t, rec)
	if len(roots) != 2 || roots[0] != "photo/2024" {
		t.Fatalf("echo = %+v", roots)
	}
	rec = doReq(t, h, "PATCH", "/api/users/bob", testToken, `{"sourceRoots":[]}`)
	roots = userSourceRoots(t, rec)
	if rec.Code != 200 || len(roots) != 0 {
		t.Fatalf("clear: %d %+v", rec.Code, roots)
	}
	rec = doReq(t, h, "PATCH", "/api/users/bob", testToken, `{"sourceRoots":["../etc"]}`)
	if rec.Code != 400 {
		t.Fatalf("bad root accepted: %d", rec.Code)
	}
	rec = doReq(t, h, "PATCH", "/api/users/bob", testToken, `{"quotaBytes":5}`)
	roots = userSourceRoots(t, rec)
	if rec.Code != 200 || len(roots) != 0 {
		t.Fatalf("absent field changed the list: %+v", roots)
	}
}

func TestShareViewCarriesSourceAndSourceMissing(t *testing.T) {
	h, st, vol := linkedTestAPI(t)
	sh := linkedShare(t, st, "photo/2024")
	var out struct {
		Source        string                  `json:"source"`
		SourceMissing bool                    `json:"sourceMissing"`
		Files         []struct{ Path string } `json:"files"`
	}
	unmarshal(t, doReq(t, h, "GET", "/api/shares/"+sh.ID, testToken, ""), &out)
	if out.Source != "photo/2024" || out.SourceMissing || len(out.Files) != 2 {
		t.Fatalf("%+v", out)
	}
	os.RemoveAll(filepath.Join(vol, "photo"))
	unmarshal(t, doReq(t, h, "GET", "/api/shares/"+sh.ID, testToken, ""), &out)
	if !out.SourceMissing {
		t.Fatalf("%+v", out)
	}
}

func TestSourcesListsRootsPerAccount(t *testing.T) {
	h, st, m := linkedTestAPIUsers(t)
	_ = st
	var out struct {
		Roots []struct{ Path, Name string } `json:"roots"`
	}
	unmarshal(t, doReq(t, h, "GET", "/api/sources", testToken, ""), &out)
	if len(out.Roots) != 2 || out.Roots[0].Path != "photo" || out.Roots[1].Path != "public-share" {
		t.Fatalf("admin roots = %+v", out.Roots)
	}
	bobRoots := []string{"photo/2024", "homes"}
	bob := seedUser(t, m, "bob")
	if _, err := m.Update("bob", users.Settings{SourceRoots: &bobRoots}); err != nil {
		t.Fatal(err)
	}
	unmarshal(t, doReq(t, h, "GET", "/api/sources", bob, ""), &out)
	if len(out.Roots) != 1 || out.Roots[0].Path != "photo/2024" || out.Roots[0].Name != "2024" {
		t.Fatalf("bob roots = %+v", out.Roots)
	}
	if rec := doReq(t, h, "GET", "/api/sources?all=1", bob, ""); rec.Code != 403 {
		t.Fatalf("all=1 for a user: %d", rec.Code)
	}
	eve := seedUser(t, m, "eve")
	rec := doReq(t, h, "GET", "/api/sources", eve, "")
	unmarshal(t, rec, &out)
	if rec.Code != 200 || len(out.Roots) != 0 {
		t.Fatalf("no allowlist: %d %+v", rec.Code, out.Roots)
	}
}

func TestBrowseListsOneLevelInsideAllowedRootsOnly(t *testing.T) {
	h, _, m := linkedTestAPIUsers(t)
	var out struct {
		Path  string                  `json:"path"`
		Dirs  []struct{ Name string } `json:"dirs"`
		Files []struct {
			Name     string `json:"name"`
			Size     int64  `json:"size"`
			Viewable bool   `json:"viewable"`
		} `json:"files"`
	}
	unmarshal(t, doReq(t, h, "GET", "/api/sources/browse?path=photo", testToken, ""), &out)
	if len(out.Dirs) != 1 || out.Dirs[0].Name != "2024" || len(out.Files) != 0 {
		t.Fatalf("photo: %+v", out)
	}
	unmarshal(t, doReq(t, h, "GET", "/api/sources/browse?path=photo/2024", testToken, ""), &out)
	if len(out.Files) != 2 || out.Files[0].Name != "a.jpg" || out.Files[0].Size != 4 || !out.Files[0].Viewable {
		t.Fatalf("2024: %+v", out)
	}
	for path, code := range map[string]int{
		// A hidden path is refused at the SOURCE, not merely left out of a
		// listing: browse must not open what no share may ever serve.
		"photo/../homes": 400, "homes": 403, "photo/2099": 404, "": 400,
		"photo/.git": 400, "photo/2024/@eaDir": 400,
	} {
		if rec := doReq(t, h, "GET", "/api/sources/browse?path="+path, testToken, ""); rec.Code != code {
			t.Errorf("%q: %d, want %d (%s)", path, rec.Code, code, rec.Body)
		}
	}
	bobRoots := []string{"photo/2024"}
	bob := seedUser(t, m, "bob")
	if _, err := m.Update("bob", users.Settings{SourceRoots: &bobRoots}); err != nil {
		t.Fatal(err)
	}
	if rec := doReq(t, h, "GET", "/api/sources/browse?path=photo", bob, ""); rec.Code != 403 {
		t.Fatalf("bob above his root: %d", rec.Code)
	}
	if rec := doReq(t, h, "GET", "/api/sources/browse?path=photo/2024", bob, ""); rec.Code != 200 {
		t.Fatalf("bob in his root: %d", rec.Code)
	}
}

func TestCreateLinkedShareValidatesAndRefusesUploads(t *testing.T) {
	h, _, _ := linkedTestAPI(t)
	for body, code := range map[string]int{
		`{"source":"photo/2024","files":[{"path":"x","size":1}]}`: 400,
		`{"source":"photo/2024","receive":true,"name":"n"}`:       400,
		`{"source":"photo/2024","reserveBytes":5}`:                400,
		`{"source":"../x"}`:        400,
		`{"source":"homes/alice"}`: 403,
		`{"source":"photo/2099"}`:  404,
		// A share pointed straight at a hidden folder would publish the
		// deleted files a NAS keeps in #recycle.
		`{"source":"photo/#recycle"}`:  400,
		`{"source":"photo/2024/.git"}`: 400,
	} {
		if rec := doReq(t, h, "POST", "/api/shares", testToken, body); rec.Code != code {
			t.Errorf("%s: %d, want %d (%s)", body, rec.Code, code, rec.Body)
		}
	}
	rec := doReq(t, h, "POST", "/api/shares", testToken, `{"source":"photo/2024","name":"trip"}`)
	if rec.Code != 201 {
		t.Fatalf("create: %d %s", rec.Code, rec.Body)
	}
	var out struct {
		ID     string                  `json:"id"`
		Source string                  `json:"source"`
		Folder bool                    `json:"folder"`
		Files  []struct{ Slug string } `json:"files"`
	}
	unmarshal(t, rec, &out)
	if out.Source != "photo/2024" || !out.Folder || len(out.Files) != 2 {
		t.Fatalf("%+v", out)
	}
	for _, p := range []struct{ method, path string }{
		{"PUT", "/api/shares/" + out.ID + "/files/new.txt"},
		{"POST", "/api/shares/" + out.ID + "/batch"},
		{"POST", "/api/shares/" + out.ID + "/encoded"},
		{"DELETE", "/api/shares/" + out.ID + "/files/a.jpg"},
	} {
		rec := doReq(t, h, p.method, p.path, testToken, "x")
		if rec.Code != 409 || !strings.Contains(rec.Body.String(), "share-linked") {
			t.Errorf("%s %s: %d %s", p.method, p.path, rec.Code, rec.Body)
		}
	}
	rec = doReq(t, h, "PATCH", "/api/shares/"+out.ID, testToken, `{"name":"renamed","listing":true}`)
	if rec.Code != 200 {
		t.Fatalf("patch: %d %s", rec.Code, rec.Body)
	}
	rec = doReq(t, h, "POST", "/api/shares", testToken, `{"source":"photo/2024/a.jpg"}`)
	// A fresh struct: shareOut's folder field is omitempty, so a false value
	// leaves the key absent and reusing out would keep its stale true from
	// the folder share created above.
	var one struct {
		Source string                  `json:"source"`
		Folder bool                    `json:"folder"`
		Files  []struct{ Slug string } `json:"files"`
	}
	unmarshal(t, rec, &one)
	if rec.Code != 201 || one.Folder || len(one.Files) != 1 {
		t.Fatalf("one file: %d %+v", rec.Code, one)
	}
}

func TestCreateLinkedGalleryGatesOnPlayability(t *testing.T) {
	h, _, vol := linkedTestAPI(t)
	if rec := doReq(t, h, "POST", "/api/shares", testToken,
		`{"source":"photo/2024","media":true}`); rec.Code != 201 {
		t.Fatalf("gallery of jpgs: %d %s", rec.Code, rec.Body)
	}
	// A HEIC is bucketed as a photo by extension (mediaKind's name fallback)
	// but is not in GalleryPlayable's strict allowlist, so it is a TILED
	// file the gallery cannot show: exactly what galleryRefusal exists to
	// catch. A plain document (e.g. notes.txt) would not do this: it is
	// never tiled, so it lands in the gallery's own unconstrained file list
	// instead of tripping the gate.
	os.WriteFile(filepath.Join(vol, "photo", "2024", "photo.heic"), []byte("heic"), 0o644)
	// Taken after photo.heic lands, so the only difference a refused create
	// could make is a second share appearing: the first share is linked to
	// the same folder and would otherwise pick up photo.heic in its own live
	// listing regardless of what this test does next.
	before := doReq(t, h, "GET", "/api/shares", testToken, "").Body.String()
	rec := doReq(t, h, "POST", "/api/shares", testToken, `{"source":"photo/2024","media":true}`)
	if rec.Code != 400 || !strings.Contains(rec.Body.String(), "not-gallery-playable") {
		t.Fatalf("gallery with a non-playable file: %d %s", rec.Code, rec.Body)
	}
	if after := doReq(t, h, "GET", "/api/shares", testToken, "").Body.String(); after != before {
		t.Fatalf("a refused create left a share behind:\nbefore %s\nafter  %s", before, after)
	}
}

func TestLinkedShareCanBecomeAGalleryWhenItsFilesPlay(t *testing.T) {
	h, st, vol := linkedTestAPI(t)
	sh := linkedShare(t, st, "photo/2024")
	if rec := doReq(t, h, "PATCH", "/api/shares/"+sh.ID, testToken, `{"media":true}`); rec.Code != 200 {
		t.Fatalf("gallery: %d %s", rec.Code, rec.Body)
	}
	// A HEIC is bucketed as a photo by extension but is not in
	// GalleryPlayable's strict allowlist, exactly as in
	// TestCreateLinkedGalleryGatesOnPlayability: a plain document would not
	// trip the gate, since it is never tiled.
	os.WriteFile(filepath.Join(vol, "photo", "2024", "photo.heic"), []byte("heic"), 0o644)
	if rec := doReq(t, h, "PATCH", "/api/shares/"+sh.ID, testToken, `{"media":false}`); rec.Code != 200 {
		t.Fatalf("leave: %d", rec.Code)
	}
	if rec := doReq(t, h, "PATCH", "/api/shares/"+sh.ID, testToken, `{"media":true}`); rec.Code != 400 {
		t.Fatalf("a non-playable file in the folder must refuse the gallery: %d", rec.Code)
	}
}

// A picked file can be looked at before it is shared: the owner's client
// fetches its bytes through the same two boundaries browse applies, and the
// answer is an attachment so a client never saves a page as the file.
func TestSourceFileServesBytesInsideAllowedRootsOnly(t *testing.T) {
	h, _, m := linkedTestAPIUsers(t)
	rec := doReq(t, h, "GET", "/api/sources/file?path=photo/2024/a.jpg", testToken, "")
	if rec.Code != 200 || rec.Body.String() != "AAAA" {
		t.Fatalf("file: %d %q", rec.Code, rec.Body.String())
	}
	if cd := rec.Header().Get("Content-Disposition"); !strings.HasPrefix(cd, "attachment") || !strings.Contains(cd, "a.jpg") {
		t.Fatalf("disposition %q", cd)
	}
	if ct := rec.Header().Get("Content-Type"); ct != "image/jpeg" {
		t.Fatalf("type %q", ct)
	}
	if rec.Header().Get("Cross-Origin-Resource-Policy") != "same-origin" || rec.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("headers %v", rec.Header())
	}
	for path, code := range map[string]int{
		// A folder has no bytes to serve; the listing route is for those.
		"photo/2024": 400, "photo": 400,
		"photo/../homes/x": 400, "homes/alice/a": 403, "photo/2024/none.jpg": 404, "": 400,
		"photo/.git/x": 400, "photo/2024/@eaDir/t.jpg": 400,
	} {
		if rec := doReq(t, h, "GET", "/api/sources/file?path="+path, testToken, ""); rec.Code != code {
			t.Errorf("%q: %d, want %d (%s)", path, rec.Code, code, rec.Body)
		}
	}
	bobRoots := []string{"photo/2024"}
	bob := seedUser(t, m, "bob")
	if _, err := m.Update("bob", users.Settings{SourceRoots: &bobRoots}); err != nil {
		t.Fatal(err)
	}
	if rec := doReq(t, h, "GET", "/api/sources/file?path=photo/2024/a.jpg", bob, ""); rec.Code != 200 {
		t.Fatalf("bob in his root: %d", rec.Code)
	}
	if rec := doReq(t, h, "GET", "/api/sources/file?path=photo/2024/../2024/a.jpg", bob, ""); rec.Code != 400 {
		t.Fatalf("bob with a dot segment: %d", rec.Code)
	}
	if rec := doReq(t, h, "GET", "/api/sources/file?path=photo/2024/a.jpg", "", ""); rec.Code != 401 {
		t.Fatalf("anonymous: %d", rec.Code)
	}
}

// Several picks make ONE linked share. Each source lists under its own
// name, a folder's files below it and a file as itself, so two sources can
// hold files of the same name without colliding; the names themselves must
// differ. Every byte still opens through the source root's os.Root.
func TestMultiSourceLinkedShareListsEachUnderItsName(t *testing.T) {
	h, _, _ := linkedTestAPI(t)
	rec := doReq(t, h, "POST", "/api/shares", testToken,
		`{"sources":["photo/2024","public-share/index.html"],"name":"mix"}`)
	if rec.Code != 201 {
		t.Fatalf("create: %d %s", rec.Code, rec.Body)
	}
	var out struct {
		ID      string   `json:"id"`
		Source  string   `json:"source"`
		Sources []string `json:"sources"`
		Folder  bool     `json:"folder"`
		Files   []struct {
			Path string `json:"path"`
			Slug string `json:"slug"`
		} `json:"files"`
	}
	unmarshal(t, rec, &out)
	if out.Source != "photo/2024" || len(out.Sources) != 2 || out.Sources[1] != "public-share/index.html" || !out.Folder {
		t.Fatalf("%+v", out)
	}
	var paths []string
	slugs := map[string]string{}
	for _, f := range out.Files {
		paths = append(paths, f.Path)
		slugs[f.Path] = f.Slug
	}
	if strings.Join(paths, ",") != "2024/a.jpg,2024/b.jpg,index.html" {
		t.Fatalf("paths %v", paths)
	}
	for rel, want := range map[string]string{"2024/a.jpg": "AAAA", "index.html": "<h1>hi</h1>"} {
		rec := doReq(t, h, "GET", "/download/"+out.ID+"/"+slugs[rel], "", "")
		if rec.Code != 200 || rec.Body.String() != want {
			t.Fatalf("%s: %d %q", rel, rec.Code, rec.Body.String())
		}
	}
	// The zip carries every source's files under the same names.
	rec = doReq(t, h, "GET", "/zip/"+out.ID, "", "")
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "2024/a.jpg") || !strings.Contains(rec.Body.String(), "index.html") {
		t.Fatalf("zip: %d", rec.Code)
	}
	// A later read walks the same way.
	unmarshal(t, doReq(t, h, "GET", "/api/shares/"+out.ID, testToken, ""), &out)
	if len(out.Files) != 3 || len(out.Sources) != 2 {
		t.Fatalf("re-read: %+v", out)
	}
	for body, code := range map[string]int{
		// Two sources of one name would list on top of each other.
		`{"sources":["photo/2024","photo/2024"]}`: 400,
		// One of several failing refuses the whole share, not the rest.
		`{"sources":["photo/2024","homes/alice"]}`:         403,
		`{"sources":["photo/2024","photo/2099"]}`:          404,
		`{"sources":["photo/2024","photo/.git"]}`:          400,
		`{"sources":["photo/2024"],"source":"photo/2024"}`: 400,
	} {
		if rec := doReq(t, h, "POST", "/api/shares", testToken, body); rec.Code != code {
			t.Errorf("%s: %d, want %d (%s)", body, rec.Code, code, rec.Body)
		}
	}
	// ONE source in the list is the single-source share: its files list
	// without a prefix, exactly as `source` makes them.
	rec = doReq(t, h, "POST", "/api/shares", testToken, `{"sources":["photo/2024"]}`)
	if rec.Code != 201 {
		t.Fatalf("single: %d %s", rec.Code, rec.Body)
	}
	unmarshal(t, rec, &out)
	if len(out.Files) != 2 || out.Files[0].Path != "a.jpg" || out.Source != "photo/2024" || len(out.Sources) != 1 {
		t.Fatalf("single: %+v", out)
	}
}
