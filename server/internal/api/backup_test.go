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

	"hyperdrop/server/internal/store"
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
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	dom := testDomain(t)
	if err := dom.Adopt("drop.example.com"); err != nil {
		t.Fatal(err)
	}
	h := New(st, testUsers(t), "2.0.0", dom)
	got := doReq(t, h, "GET", "/api/backup", testToken, "")
	if got.Code != 200 {
		t.Fatalf("backup status = %d body %s", got.Code, got.Body)
	}
	_, bodies := tarEntries(t, bytes.NewReader(got.Body.Bytes()))
	var m manifestOut
	if err := json.Unmarshal(bodies["manifest.json"], &m); err != nil {
		t.Fatalf("manifest: %v", err)
	}
	if m.Domain != "drop.example.com" {
		t.Fatalf("manifest domain = %q, want drop.example.com", m.Domain)
	}

	noDomain := newTestAPI(t)
	got = doReq(t, noDomain, "GET", "/api/backup", testToken, "")
	_, bodies = tarEntries(t, bytes.NewReader(got.Body.Bytes()))
	if strings.Contains(string(bodies["manifest.json"]), `"domain"`) {
		t.Fatalf("a server with no domain must omit the field: %s", bodies["manifest.json"])
	}
}

func TestBackupStreamsManifestBlobsAndRecords(t *testing.T) {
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
	if m.FormatVersion != 1 || m.Account != "admin" || len(m.Shares) != 2 {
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
	var lockedRec store.Share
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
	h, um := newTestAPIWithUsers(t)
	bobToken := seedUser(t, um, "bob")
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
	h, st := newTestAPIStore(t)
	past := time.Now().Add(-time.Hour)
	dead, err := st.CreateShare(store.CreateOptions{Name: "dead", Owner: "admin", ExpiresAt: &past})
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
	h, st := newTestAPIStore(t)
	createShare(t, h, "kept")
	st.SetReadOnly(true)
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
