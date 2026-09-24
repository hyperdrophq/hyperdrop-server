package api

import (
	"archive/tar"
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"hyperdrop/server/internal/metadb"
)

// tarEntries reads a whole tar stream into name-ordered slices.
func tarEntries(t *testing.T, r io.Reader) (names []string, bodies map[string][]byte) {
	t.Helper()
	bodies = map[string][]byte{}
	tr := tar.NewReader(r)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			return names, bodies
		}
		if err != nil {
			t.Fatalf("tar: %v", err)
		}
		data, err := io.ReadAll(tr)
		if err != nil {
			t.Fatalf("tar body %s: %v", hdr.Name, err)
		}
		names = append(names, hdr.Name)
		bodies[hdr.Name] = data
	}
}

func uploadFile(t *testing.T, h http.Handler, token, id, relpath, content string) {
	t.Helper()
	rec := doReq(t, h, "PUT", "/api/shares/"+id+"/files/"+relpath, token, content)
	if rec.Code != 201 {
		t.Fatalf("upload %s: status %d body %s", relpath, rec.Code, rec.Body)
	}
}

type manifestOut struct {
	FormatVersion int    `json:"formatVersion"`
	Schema        int    `json:"schema"`
	ServerVersion string `json:"serverVersion"`
	Account       string `json:"account"`
	Blobs         []struct {
		SHA256 string `json:"sha256"`
		Size   int64  `json:"size"`
	} `json:"blobs"`
	Shares []struct {
		ID         string   `json:"id"`
		Name       string   `json:"name"`
		TotalBytes int64    `json:"totalBytes"`
		Files      int      `json:"files"`
		Hashes     []string `json:"hashes"`
	} `json:"shares"`
	TotalBytes int64  `json:"totalBytes"`
	Domain     string `json:"domain"`
}

// The manifest names the domain the source server serves, so restore can
// warn when the target serves a different one (every restored link changes
// host). A server with no domain omits the field, and restore has nothing
// to compare.
func TestBackupManifestCarriesDomain(t *testing.T) {
	dom := testDomain(t)
	if err := dom.Adopt("share.example.com"); err != nil {
		t.Fatal(err)
	}
	h := New(testBackend(t), "2.0.0", dom, nil)
	got := doReq(t, h, "GET", "/api/backup", testToken, "")
	if got.Code != 200 {
		t.Fatalf("backup status = %d body %s", got.Code, got.Body)
	}
	_, bodies := tarEntries(t, bytes.NewReader(got.Body.Bytes()))
	var m manifestOut
	if err := json.Unmarshal(bodies["manifest.json"], &m); err != nil {
		t.Fatalf("manifest: %v", err)
	}
	if m.Domain != "share.example.com" {
		t.Fatalf("manifest domain = %q, want share.example.com", m.Domain)
	}

	noDomain := newTestAPI(t)
	got = doReq(t, noDomain, "GET", "/api/backup", testToken, "")
	_, bodies = tarEntries(t, bytes.NewReader(got.Body.Bytes()))
	if strings.Contains(string(bodies["manifest.json"]), `"domain"`) {
		t.Fatalf("a server with no domain must omit the field: %s", bodies["manifest.json"])
	}
}

func TestBackupLiveSharesManifestBlobsAndRecords(t *testing.T) {
	h := newTestAPI(t)
	// Two shares; the same content in both, so its blob must appear ONCE.
	plain := createShare(t, h, "plain")
	uploadFile(t, h, testToken, plain, "a.txt", "same bytes")
	rec := doReq(t, h, "POST", "/api/shares", testToken, `{"name":"locked","password":"pw"}`)
	if rec.Code != 201 {
		t.Fatalf("create locked: %d %s", rec.Code, rec.Body)
	}
	var locked struct {
		ID string `json:"id"`
	}
	unmarshal(t, rec, &locked)
	uploadFile(t, h, testToken, locked.ID, "b.txt", "same bytes")
	uploadFile(t, h, testToken, locked.ID, "c.txt", "different")

	got := doReq(t, h, "GET", "/api/backup", testToken, "")
	if got.Code != 200 {
		t.Fatalf("backup status = %d body %s", got.Code, got.Body)
	}
	if ct := got.Header().Get("Content-Type"); ct != "application/x-tar" {
		t.Fatalf("Content-Type = %q", ct)
	}
	if got.Header().Get("X-Backup-Shares") != "2" {
		t.Fatalf("X-Backup-Shares = %q, want 2", got.Header().Get("X-Backup-Shares"))
	}
	names, bodies := tarEntries(t, bytes.NewReader(got.Body.Bytes()))
	if len(names) == 0 || names[0] != "manifest.json" {
		t.Fatalf("first entry = %v, want manifest.json", names)
	}
	var m manifestOut
	if err := json.Unmarshal(bodies["manifest.json"], &m); err != nil {
		t.Fatalf("manifest: %v", err)
	}
	if m.FormatVersion != backupFormatVersion || m.Account != "admin" || len(m.Shares) != 2 {
		t.Fatalf("manifest = %+v", m)
	}
	if len(m.Blobs) != 2 {
		t.Fatalf("blobs = %+v, want the two unique contents once each", m.Blobs)
	}
	blobCount, recordCount := 0, 0
	for name := range bodies {
		if strings.HasPrefix(name, "blobs/") {
			blobCount++
		}
		if strings.HasPrefix(name, "shares/") {
			recordCount++
		}
	}
	if blobCount != 2 || recordCount != 2 {
		t.Fatalf("entries: %d blobs, %d records; want 2 and 2 (%v)", blobCount, recordCount, names)
	}
	var lockedRec metadb.ShareRecord
	if err := json.Unmarshal(bodies["shares/"+locked.ID+".json"], &lockedRec); err != nil {
		t.Fatalf("record: %v", err)
	}
	if lockedRec.PasswordHash == "" {
		t.Fatalf("record lost the password hash")
	}
	if lockedRec.Owner != "admin" || len(lockedRec.Files) != 2 {
		t.Fatalf("record = %+v", lockedRec)
	}
	for _, f := range lockedRec.Files {
		if f.Slug == "" || f.SHA256 == "" {
			t.Fatalf("record file lost slug or hash: %+v", f)
		}
		if string(bodies["blobs/"+f.SHA256]) == "" {
			t.Fatalf("blob for %s missing from archive", f.Path)
		}
	}
	if hdr := got.Header().Get("X-Backup-Bytes"); hdr == "" || hdr == "0" {
		t.Fatalf("X-Backup-Bytes = %q", hdr)
	}
}

func TestBackupIsOwnerScoped(t *testing.T) {
	h, db := newTestAPIWithUsers(t)
	bobToken := seedUser(t, db, "bob")
	rec := doReq(t, h, "POST", "/api/shares", bobToken, `{"name":"bobs"}`)
	if rec.Code != 201 {
		t.Fatalf("bob create: %d %s", rec.Code, rec.Body)
	}
	var bobs struct {
		ID string `json:"id"`
	}
	unmarshal(t, rec, &bobs)
	createShare(t, h, "admins")

	adminBackup := doReq(t, h, "GET", "/api/backup", testToken, "")
	_, adminBodies := tarEntries(t, bytes.NewReader(adminBackup.Body.Bytes()))
	if _, leaked := adminBodies["shares/"+bobs.ID+".json"]; leaked {
		t.Fatalf("admin backup carries bob's share")
	}

	bobBackup := doReq(t, h, "GET", "/api/backup", bobToken, "")
	if bobBackup.Code != 200 {
		t.Fatalf("bob backup: %d", bobBackup.Code)
	}
	var m manifestOut
	_, bobBodies := tarEntries(t, bytes.NewReader(bobBackup.Body.Bytes()))
	if err := json.Unmarshal(bobBodies["manifest.json"], &m); err != nil {
		t.Fatalf("manifest: %v", err)
	}
	if m.Account != "bob" || len(m.Shares) != 1 || m.Shares[0].ID != bobs.ID {
		t.Fatalf("bob manifest = %+v", m)
	}
}

func TestBackupSkipsExpired(t *testing.T) {
	h, b := newTestAPIBackend(t)
	past := time.Now().Add(-time.Hour)
	dead, err := b.DB.CreateShare(metadb.CreateOptions{Name: "dead", Owner: "admin", ExpiresAt: &past})
	if err != nil {
		t.Fatal(err)
	}
	createShare(t, h, "alive")

	rec := doReq(t, h, "GET", "/api/backup", testToken, "")
	_, bodies := tarEntries(t, bytes.NewReader(rec.Body.Bytes()))
	if _, has := bodies["shares/"+dead.ID+".json"]; has {
		t.Fatalf("expired share rode the backup")
	}
	var m manifestOut
	json.Unmarshal(bodies["manifest.json"], &m)
	if len(m.Shares) != 1 {
		t.Fatalf("manifest shares = %+v", m.Shares)
	}
}

func TestBackupAllowedInReadOnly(t *testing.T) {
	h, b := newTestAPIBackend(t)
	createShare(t, h, "kept")
	b.FS.SetReadOnly(true)
	rec := doReq(t, h, "GET", "/api/backup", testToken, "")
	if rec.Code != 200 {
		t.Fatalf("read-only backup status = %d body %s", rec.Code, rec.Body)
	}
}

func TestBackupRequiresAuth(t *testing.T) {
	h := newTestAPI(t)
	req := httptest.NewRequest("GET", "/api/backup", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 401 {
		t.Fatalf("unauthenticated backup = %d, want 401", rec.Code)
	}
}

// A gallery's tiles ride the archive too. Without them a restored gallery
// comes back with no pictures in its grid.
//
// A tile is the only shape a sidecar takes here: a poster is decoration the
// app regenerates, and the linked slugs, the source filters and the gallery
// metadata are fields of the record.
func TestBackupCarriesAShareTiles(t *testing.T) {
	h, b := newTestAPIBackend(t)
	rec := doReq(t, h, "POST", "/api/shares", testToken, `{"name":"Trip","media":true}`)
	var cr struct{ ID string }
	unmarshal(t, rec, &cr)
	slug := uploadGetSlug(t, h, cr.ID, "a.jpg", "photo bytes")
	tile := aJPEG(t, 16, 12)
	if rec := doReq(t, h, "PUT", "/api/shares/"+cr.ID+"/poster", testToken, "poster-bytes"); rec.Code != 204 {
		t.Fatalf("poster = %d", rec.Code)
	}
	if rec := doReq(t, h, "PUT", "/api/shares/"+cr.ID+"/thumbs/"+slug, testToken, string(tile)); rec.Code != 204 {
		t.Fatalf("thumb = %d", rec.Code)
	}
	if rec := doReq(t, h, "PUT", "/api/shares/"+cr.ID+"/gallery", testToken,
		`{"items":[{"slug":"`+slug+`","w":40,"h":30}]}`); rec.Code != 200 {
		t.Fatalf("gallery = %d", rec.Code)
	}

	got := doReq(t, h, "GET", "/api/backup", testToken, "")
	if got.Code != 200 {
		t.Fatalf("backup = %d", got.Code)
	}
	names, bodies := tarEntries(t, bytes.NewReader(got.Body.Bytes()))
	want := "sidecars/" + cr.ID + "/thumbs/" + slug + ".jpg"
	if !bytes.Equal(bodies[want], tile) {
		t.Fatalf("archive is missing %s (%v)", want, names)
	}
	for _, gone := range []string{"poster.jpg", "gallery.json", "slugs.json", "linkedfilter.json"} {
		if _, has := bodies["sidecars/"+cr.ID+"/"+gone]; has {
			t.Errorf("the archive still carries %s", gone)
		}
	}
	// The gallery metadata rides the RECORD instead.
	var record metadb.ShareRecord
	if err := json.Unmarshal(bodies["shares/"+cr.ID+".json"], &record); err != nil {
		t.Fatalf("record: %v", err)
	}
	if item, ok := record.Gallery[slug]; !ok || item.Width != 40 || item.Height != 30 {
		t.Fatalf("record gallery = %+v", record.Gallery)
	}

	// And the tiles go back in through the restore route, which is what makes
	// the round trip real rather than a well-formed archive nothing reads.
	rec = doReq(t, h, "POST", "/api/shares", testToken, `{"name":"Copy","media":true}`)
	var copyID struct{ ID string }
	unmarshal(t, rec, &copyID)
	copySlug := uploadGetSlug(t, h, copyID.ID, "a.jpg", "photo bytes")
	entries := [][2]any{
		{"thumbs/" + copySlug + ".jpg", bodies[want]},
		{"poster.jpg", []byte("poster-bytes")}, // refused, and named, never fatal
	}
	rec = doReq(t, h, "PUT", "/api/restore/shares/"+copyID.ID+"/sidecars", testToken,
		thumbTar(t, entries))
	if rec.Code != 200 {
		t.Fatalf("restore sidecars = %d %s", rec.Code, rec.Body)
	}
	var res struct {
		Stored  int      `json:"stored"`
		Skipped []string `json:"skipped"`
	}
	unmarshal(t, rec, &res)
	if res.Stored != 1 || len(res.Skipped) != 1 || res.Skipped[0] != "poster.jpg" {
		t.Fatalf("restore result = %+v", res)
	}
	if got, err := b.FS.Thumb(copyID.ID, copySlug); err != nil || !bytes.Equal(got, tile) {
		t.Errorf("restored tile = %d bytes %v", len(got), err)
	}
}

// A linked share's record is the whole of it: it holds no stored file, so no
// content rides the archive for it, and its sources, their filters and the
// slugs its entries were handed are fields of the record.
func TestBackupCarriesALinkedSharesSourcesAndSlugs(t *testing.T) {
	h, b, _ := linkedTestAPI(t)
	d, err := b.DB.CreateShare(metadb.CreateOptions{Name: "linked", Owner: metadb.DefaultAdminName,
		Folder: true, Sources: []string{"photo/2024"}})
	if err != nil {
		t.Fatal(err)
	}
	id := d.ID
	// Reading the share assigns the walk's slugs, which is what the record
	// then carries.
	if rec := doReq(t, h, "GET", "/api/shares/"+id, testToken, ""); rec.Code != 200 {
		t.Fatalf("read = %d %s", rec.Code, rec.Body)
	}

	got := doReq(t, h, "GET", "/api/backup", testToken, "")
	if got.Code != 200 {
		t.Fatalf("backup = %d", got.Code)
	}
	_, bodies := tarEntries(t, bytes.NewReader(got.Body.Bytes()))
	var record metadb.ShareRecord
	if err := json.Unmarshal(bodies["shares/"+id+".json"], &record); err != nil {
		t.Fatalf("record: %v", err)
	}
	if len(record.Sources) != 1 || record.Sources[0].Path != "photo/2024" {
		t.Fatalf("record sources = %+v", record.Sources)
	}
	if len(record.Slugs) == 0 {
		t.Fatalf("record carries no linked slugs: %+v", record)
	}
	if len(record.Files) != 0 {
		t.Fatalf("a linked share's record names stored files: %+v", record.Files)
	}
}
