package api

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"hyperdrop/server/internal/ddns"
	"hyperdrop/server/internal/dropfs"
	"hyperdrop/server/internal/metadb"
)

const migrateTestVersion = "2.0.0"

// A record's slugs are validated on the way in, so a test record cannot make
// one up.
const (
	migrateTestSlug  = "0192b3c4-5678-4abc-8def-000000000001"
	migrateTestSlug2 = "0192b3c4-5678-4abc-8def-000000000002"
)

// newMigrateAPI builds a destination-side handler with the migration surface,
// and hands back the backend it serves from so a test can read what an
// import actually landed.
func newMigrateAPI(t *testing.T) (http.Handler, Backend, string) {
	t.Helper()
	dir := t.TempDir()
	b := testBackendAt(t, dir)
	upd, _ := testDDNS(t)
	h := NewWithMigration(b, migrateTestVersion, testDomain(t), upd, Deployment{DataDir: dir})
	return h, b, dir
}

// migrateAPIWithDDNS is newMigrateAPI plus the ddns.Updater it wired in and
// that updater's stub hit counter, for a test that needs to observe whether
// THIS side actually heartbeats, not just what its store reports, which a
// dropped Start call would leave looking identical.
func migrateAPIWithDDNS(t *testing.T) (http.Handler, *ddns.Updater, *atomic.Int32) {
	t.Helper()
	dir := t.TempDir()
	upd, hits := testDDNS(t)
	h := NewWithMigration(testBackendAt(t, dir), migrateTestVersion, testDomain(t), upd,
		Deployment{DataDir: dir})
	return h, upd, hits
}

func sha(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }

// openSession does the admin-authenticated handshake and returns the session token.
func openSession(t *testing.T, h http.Handler) string {
	t.Helper()
	body := fmt.Sprintf(`{"sourceServerID":"srcserverid01","version":%q,"schema":%d}`,
		migrateTestVersion, metadb.SchemaVersion)
	rec := doReq(t, h, "POST", "/api/migrate/session", testToken, body)
	if rec.Code != http.StatusOK {
		t.Fatalf("open session: %d %s", rec.Code, rec.Body)
	}
	var out struct {
		Token string `json:"token"`
	}
	unmarshal(t, rec, &out)
	if out.Token == "" {
		t.Fatal("no session token returned")
	}
	return out.Token
}

// putBlob issues PUT /api/migrate/blobs/{hash} with resume headers. A total
// of zero means this body is the whole of it: the header is always sent,
// because the declared length is what tells a partial chunk from a finished
// one.
func putBlob(t *testing.T, h http.Handler, token, hash string, body []byte, offset, total int64) *httptest.ResponseRecorder {
	t.Helper()
	if total <= 0 {
		total = offset + int64(len(body))
	}
	req := httptest.NewRequest("PUT", "/api/migrate/blobs/"+hash, strings.NewReader(string(body)))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Upload-Offset", fmt.Sprint(offset))
	req.Header.Set("Upload-Total", fmt.Sprint(total))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestSessionRequiresAdminToken(t *testing.T) {
	h, _, _ := newMigrateAPI(t)
	if rec := doReq(t, h, "POST", "/api/migrate/session", "", `{}`); rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated session open = %d, want 401", rec.Code)
	}
}

// Import routes take the SESSION token only: the admin device token is about
// to be overwritten by the users import, so it cannot be the credential the
// import itself depends on.
func TestImportRoutesRejectTheAdminToken(t *testing.T) {
	h, _, _ := newMigrateAPI(t)
	openSession(t, h)
	rec := doReq(t, h, "POST", "/api/migrate/blobs/missing", testToken, `{"hashes":[]}`)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("admin token on an import route = %d, want 401", rec.Code)
	}
}

func TestSessionRefusesAVersionMismatch(t *testing.T) {
	h, _, _ := newMigrateAPI(t)
	rec := doReq(t, h, "POST", "/api/migrate/session", testToken,
		fmt.Sprintf(`{"sourceServerID":"srcserverid01","version":"9.9.9","schema":%d}`, metadb.SchemaVersion))
	if rec.Code != http.StatusConflict {
		t.Fatalf("version mismatch = %d, want 409 (%s)", rec.Code, rec.Body)
	}
}

func TestSessionRefusesANonEmptyDestination(t *testing.T) {
	h, _, _ := newMigrateAPI(t)
	createDrop(t, h, "already here")
	rec := doReq(t, h, "POST", "/api/migrate/session", testToken,
		fmt.Sprintf(`{"sourceServerID":"srcserverid01","version":%q,"schema":%d}`,
			migrateTestVersion, metadb.SchemaVersion))
	if rec.Code != http.StatusConflict {
		t.Fatalf("non-empty destination = %d, want 409 (%s)", rec.Code, rec.Body)
	}
	var out struct {
		Code string `json:"code"`
	}
	unmarshal(t, rec, &out)
	if out.Code != "not-empty" {
		t.Fatalf("code = %q, want not-empty", out.Code)
	}
}

func TestBlobsMissingReportsTheSetDifference(t *testing.T) {
	h, _, _ := newMigrateAPI(t)
	tok := openSession(t, h)

	present := []byte("already here")
	hPresent, hAbsent := sha(present), sha([]byte("not here"))
	if rec := putBlob(t, h, tok, hPresent, present, 0, 0); rec.Code != http.StatusCreated {
		t.Fatalf("putBlob: %d %s", rec.Code, rec.Body)
	}

	body, _ := json.Marshal(map[string][]string{"hashes": {hPresent, hAbsent}})
	rec := doReq(t, h, "POST", "/api/migrate/blobs/missing", tok, string(body))
	if rec.Code != http.StatusOK {
		t.Fatalf("blobs/missing: %d %s", rec.Code, rec.Body)
	}
	var out struct {
		Missing []string `json:"missing"`
	}
	unmarshal(t, rec, &out)
	if len(out.Missing) != 1 || out.Missing[0] != hAbsent {
		t.Fatalf("missing = %v, want [%s]", out.Missing, hAbsent)
	}
}

func TestBlobPutResumesAndRejectsCorruption(t *testing.T) {
	h, b, _ := newMigrateAPI(t)
	tok := openSession(t, h)

	payload := []byte(strings.Repeat("q", 100))
	hash := sha(payload)
	if rec := putBlob(t, h, tok, hash, payload[:40], 0, 100); rec.Code != http.StatusAccepted {
		t.Fatalf("first chunk: %d %s", rec.Code, rec.Body)
	}
	if b.FS.HasIncoming(dropfs.KindMigrate, "", hash) {
		t.Fatal("a partial transfer was marked complete")
	}
	if rec := putBlob(t, h, tok, hash, payload[40:], 40, 100); rec.Code != http.StatusCreated {
		t.Fatalf("second chunk: %d %s", rec.Code, rec.Body)
	}
	if !b.FS.HasIncoming(dropfs.KindMigrate, "", hash) {
		t.Fatal("content missing after a resumed write")
	}

	bad := sha([]byte("declared"))
	if rec := putBlob(t, h, tok, bad, []byte("delivered"), 0, 0); rec.Code != http.StatusBadRequest {
		t.Fatalf("corrupt content = %d, want 400", rec.Code)
	}
}

func TestBlobPutReportsTheOffsetOnMismatch(t *testing.T) {
	h, _, _ := newMigrateAPI(t)
	tok := openSession(t, h)
	payload := []byte("0123456789")
	hash := sha(payload)
	putBlob(t, h, tok, hash, payload[:4], 0, 10)

	rec := putBlob(t, h, tok, hash, payload[4:], 9, 10)
	if rec.Code != http.StatusConflict {
		t.Fatalf("bad offset = %d, want 409 (%s)", rec.Code, rec.Body)
	}
	var out struct {
		Code   string `json:"code"`
		Offset int64  `json:"offset"`
	}
	unmarshal(t, rec, &out)
	if out.Code != "offset" || out.Offset != 4 {
		t.Fatalf("body = %+v, want code=offset offset=4", out)
	}
}

func TestDropImportReports409WithMissingHashes(t *testing.T) {
	h, _, _ := newMigrateAPI(t)
	tok := openSession(t, h)

	absent := sha([]byte("never sent"))
	body := fmt.Sprintf(`{"id":"aB3kD9xQm2","name":"n","owner":"admin",
		"createdAt":"2026-01-01T00:00:00Z",
		"files":[{"path":"a.bin","size":10,"slug":%q,"sha256":%q}]}`, migrateTestSlug, absent)
	rec := doReq(t, h, "PUT", "/api/migrate/drops/aB3kD9xQm2", tok, body)
	if rec.Code != http.StatusConflict {
		t.Fatalf("status = %d, want 409 (%s)", rec.Code, rec.Body)
	}
	var out struct {
		Code    string   `json:"code"`
		Missing []string `json:"missing"`
	}
	unmarshal(t, rec, &out)
	if out.Code != "missing-blobs" || len(out.Missing) != 1 || out.Missing[0] != absent {
		t.Fatalf("body = %+v", out)
	}
}

func TestDropImportLandsAndDeleteIsIdempotent(t *testing.T) {
	h, b, _ := newMigrateAPI(t)
	tok := openSession(t, h)

	payload := []byte("drop content")
	hash := sha(payload)
	putBlob(t, h, tok, hash, payload, 0, 0)

	body := migrateDropBody("aB3kD9xQm2", "admin", "a.bin", migrateTestSlug, hash, len(payload))
	if rec := doReq(t, h, "PUT", "/api/migrate/drops/aB3kD9xQm2", tok, body); rec.Code != http.StatusOK {
		t.Fatalf("import: %d %s", rec.Code, rec.Body)
	}
	d, err := b.DB.Drop("aB3kD9xQm2")
	if err != nil {
		t.Fatalf("drop not stored: %v", err)
	}
	if len(d.Files) != 1 || d.Files[0].SHA256 != hash {
		t.Fatalf("row = %+v", d.Files)
	}
	// The bytes followed the rows, under the record's own path.
	if _, err := b.FS.Stat("aB3kD9xQm2", "a.bin"); err != nil {
		t.Fatalf("the adopted file is not there: %v", err)
	}

	for i := 0; i < 2; i++ {
		rec := doReq(t, h, "DELETE", "/api/migrate/drops/aB3kD9xQm2", tok, "")
		if rec.Code != http.StatusNoContent {
			t.Fatalf("delete %d = %d, want 204", i, rec.Code)
		}
	}
}

// migrateDropBody is one record on the wire, the shape the source sends.
func migrateDropBody(id, owner, path, slug, hash string, size int) string {
	return fmt.Sprintf(`{"id":%q,"name":"n","owner":%q,
		"createdAt":"2026-01-01T00:00:00Z",
		"files":[{"path":%q,"size":%d,"slug":%q,"sha256":%q}]}`,
		id, owner, path, size, slug, hash)
}

// An account's bytes are not evidence for another account's on a LIVE server,
// which is why a restore is per owner. A migration rebuilds a whole volume
// from one source, so content already here under any account is content this
// record can be given: it is copied into the new path rather than refused and
// re-uploaded.
func TestDropImportCopiesContentHeldUnderAnotherOwner(t *testing.T) {
	h, b, _ := newMigrateAPI(t)
	tok := openSession(t, h)

	payload := []byte("shared across accounts")
	hash := sha(payload)
	putBlob(t, h, tok, hash, payload, 0, 0)
	first := migrateDropBody("aB3kD9xQm2", "admin", "a.bin", migrateTestSlug, hash, len(payload))
	if rec := doReq(t, h, "PUT", "/api/migrate/drops/aB3kD9xQm2", tok, first); rec.Code != http.StatusOK {
		t.Fatalf("first import: %d %s", rec.Code, rec.Body)
	}

	// A second account, and a drop of theirs naming the same content. The
	// staged copy is still there, so this also proves the copy path by
	// sweeping it first.
	users := `{"users":[` + migrateUserJSON("admin", metadb.RoleAdmin) + `,` +
		migrateUserJSON("bob", metadb.RoleUser) + `]}`
	if rec := doReq(t, h, "PUT", "/api/migrate/users", tok, users); rec.Code != http.StatusOK {
		t.Fatalf("users: %d %s", rec.Code, rec.Body)
	}
	if b.FS.SweepIncoming(0) == 0 {
		t.Fatal("nothing was staged, so the copy path is not what this exercises")
	}

	second := migrateDropBody("bB3kD9xQm3", "bob", "b.bin", migrateTestSlug2, hash, len(payload))
	rec := doReq(t, h, "PUT", "/api/migrate/drops/bB3kD9xQm3", tok, second)
	if rec.Code != http.StatusOK {
		t.Fatalf("second import = %d %s, want it copied rather than refused", rec.Code, rec.Body)
	}
	if _, err := b.FS.Stat("bB3kD9xQm3", "b.bin"); err != nil {
		t.Fatalf("the copied file is not there: %v", err)
	}
}

// migrateUserJSON is one account record on the wire.
func migrateUserJSON(name, role string) string {
	return fmt.Sprintf(`{"username":%q,"passwordHash":"$2a$04$abcdefghijklmnopqrstuv",
		"role":%q,"createdAt":"2026-01-01T00:00:00Z"}`, name, role)
}

func TestIdentityImportChangesServerID(t *testing.T) {
	h, b, _ := newMigrateAPI(t)
	tok := openSession(t, h)
	before := b.FS.ServerID()

	// 32 bytes of 0xA5, base64.
	rec := doReq(t, h, "PUT", "/api/migrate/identity", tok,
		`{"secret":"paWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaU="}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("identity: %d %s", rec.Code, rec.Body)
	}
	if b.FS.ServerID() == before {
		t.Fatal("serverID unchanged after the identity import")
	}
}

func TestSessionSuspendsSweepsUntilFinalize(t *testing.T) {
	h, b, _ := newMigrateAPI(t)
	tok := openSession(t, h)
	if !b.FS.Importing() {
		t.Fatal("opening a session did not suspend the sweepers")
	}
	if rec := doReq(t, h, "POST", "/api/migrate/finalize", tok, `{}`); rec.Code != http.StatusOK {
		t.Fatalf("finalize: %d %s", rec.Code, rec.Body)
	}
	if b.FS.Importing() {
		t.Fatal("finalize did not resume the sweepers")
	}
	// The token must be dead now.
	if rec := doReq(t, h, "GET", "/api/migrate/state", tok, ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("state after finalize = %d, want 401", rec.Code)
	}
}

func TestMigrateStateReportsFingerprints(t *testing.T) {
	h, b, _ := newMigrateAPI(t)
	tok := openSession(t, h)

	payload := []byte("state content")
	hash := sha(payload)
	putBlob(t, h, tok, hash, payload, 0, 0)
	body := migrateDropBody("aB3kD9xQm2", "admin", "a.bin", migrateTestSlug, hash, len(payload))
	doReq(t, h, "PUT", "/api/migrate/drops/aB3kD9xQm2", tok, body)

	rec := doReq(t, h, "GET", "/api/migrate/state", tok, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("state: %d %s", rec.Code, rec.Body)
	}
	var out struct {
		Drops        int                           `json:"drops"`
		Fingerprints map[string]metadb.Fingerprint `json:"fingerprints"`
	}
	unmarshal(t, rec, &out)
	if out.Drops != 1 {
		t.Fatalf("drops = %d, want 1", out.Drops)
	}
	// The destination answers exactly what the source would fingerprint the
	// same record as, or the delta pass never converges.
	rec2 := doReq(t, h, "GET", "/api/migrate/state", tok, "")
	_ = rec2
	want, err := b.DB.Export("aB3kD9xQm2")
	if err != nil {
		t.Fatal(err)
	}
	if got := out.Fingerprints["aB3kD9xQm2"]; got != metadb.FingerprintOf(want) {
		t.Fatalf("fingerprint = %q, want %q", got, metadb.FingerprintOf(want))
	}
}
