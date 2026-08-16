package api

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"hyperdrop/server/internal/store"
	"hyperdrop/server/internal/users"
)

// restoreArchive drives the restore routes from a backup tar, the way the
// CLI does: preflight, one missing probe, blob PUTs, then record PUTs.
// Returns the per-record response recorders keyed by share id.
func restoreArchive(t *testing.T, h http.Handler, token string, archive []byte) map[string]*httptest.ResponseRecorder {
	t.Helper()
	_, bodies := tarEntries(t, bytes.NewReader(archive))
	var m manifestOut
	if err := json.Unmarshal(bodies["manifest.json"], &m); err != nil {
		t.Fatalf("manifest: %v", err)
	}

	pf := doReq(t, h, "POST", "/api/restore/preflight", token,
		fmt.Sprintf(`{"schema":%d,"shares":%d,"totalBytes":%d}`, m.Schema, len(m.Shares), m.TotalBytes))
	if pf.Code != 200 {
		t.Fatalf("preflight: %d %s", pf.Code, pf.Body)
	}

	var hashes []string
	for _, b := range m.Blobs {
		hashes = append(hashes, b.SHA256)
	}
	hj, _ := json.Marshal(map[string]any{"hashes": hashes})
	miss := doReq(t, h, "POST", "/api/restore/blobs/missing", token, string(hj))
	if miss.Code != 200 {
		t.Fatalf("missing: %d %s", miss.Code, miss.Body)
	}
	var missing struct {
		Missing []string `json:"missing"`
	}
	unmarshal(t, miss, &missing)

	for _, hash := range missing.Missing {
		data, has := bodies["blobs/"+hash]
		if !has {
			t.Fatalf("archive lacks blob %s", hash)
		}
		req := httptest.NewRequest("PUT", "/api/restore/blobs/"+hash, bytes.NewReader(data))
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Upload-Offset", "0")
		req.Header.Set("Upload-Total", fmt.Sprint(len(data)))
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != 200 {
			t.Fatalf("blob PUT %s: %d %s", hash, rec.Code, rec.Body)
		}
	}

	out := map[string]*httptest.ResponseRecorder{}
	for name, data := range bodies {
		if !strings.HasPrefix(name, "shares/") {
			continue
		}
		id := strings.TrimSuffix(strings.TrimPrefix(name, "shares/"), ".json")
		out[id] = doReq(t, h, "PUT", "/api/restore/shares/"+id, token, string(data))
	}
	return out
}

func TestRestoreRoundTripOverHTTP(t *testing.T) {
	src := newTestAPI(t)
	plain := createShare(t, src, "plain")
	uploadFile(t, src, testToken, plain, "docs/a.txt", "carried bytes")
	rec := doReq(t, src, "POST", "/api/shares", testToken, `{"name":"locked","password":"pw"}`)
	var locked struct {
		ID string `json:"id"`
	}
	unmarshal(t, rec, &locked)
	uploadFile(t, src, testToken, locked.ID, "b.txt", "carried bytes")
	backup := doReq(t, src, "GET", "/api/backup", testToken, "")

	dst, um := newTestAPIWithUsers(t)
	carolToken := seedUser(t, um, "carol")
	results := restoreArchive(t, dst, carolToken, backup.Body.Bytes())
	for id, r := range results {
		if r.Code != 200 {
			t.Fatalf("record PUT %s: %d %s", id, r.Code, r.Body)
		}
	}

	// Same ID answers, owned by carol now, slugs preserved.
	srcShare := doReq(t, src, "GET", "/api/shares/"+plain, testToken, "")
	dstShare := doReq(t, dst, "GET", "/api/shares/"+plain, carolToken, "")
	if dstShare.Code != 200 {
		t.Fatalf("restored share read: %d %s", dstShare.Code, dstShare.Body)
	}
	var a, b struct {
		Files []struct {
			Path string `json:"path"`
			Slug string `json:"slug"`
		} `json:"files"`
	}
	unmarshal(t, srcShare, &a)
	unmarshal(t, dstShare, &b)
	if len(a.Files) != 1 || len(b.Files) != 1 || a.Files[0].Slug != b.Files[0].Slug {
		t.Fatalf("slug not preserved: %+v vs %+v", a, b)
	}

	// The public download route serves the restored bytes under the old link.
	dl := doReq(t, dst, "GET", "/download/"+plain+"/"+b.Files[0].Slug, "", "")
	if dl.Code != 200 || dl.Body.String() != "carried bytes" {
		t.Fatalf("restored download: %d %q", dl.Code, dl.Body)
	}

	// The passworded share still gates: its public page asks for the password.
	if pw := doReq(t, dst, "GET", "/download/"+locked.ID+"/anything", "", ""); pw.Code == 200 &&
		strings.Contains(pw.Body.String(), "carried bytes") {
		t.Fatalf("restored password gate lost")
	}

	// Idempotent: a second pass converges with nothing to upload.
	again := restoreArchive(t, dst, carolToken, backup.Body.Bytes())
	for id, r := range again {
		if r.Code != 200 {
			t.Fatalf("re-restore %s: %d %s", id, r.Code, r.Body)
		}
	}
}

func TestRestoreShareOwnedElsewhere409(t *testing.T) {
	src := newTestAPI(t)
	id := createShare(t, src, "contested")
	uploadFile(t, src, testToken, id, "a.txt", "abc")
	backup := doReq(t, src, "GET", "/api/backup", testToken, "")

	dst, um := newTestAPIWithUsers(t)
	carol := seedUser(t, um, "carol")
	dave := seedUser(t, um, "dave")
	for _, r := range restoreArchive(t, dst, carol, backup.Body.Bytes()) {
		if r.Code != 200 {
			t.Fatalf("carol restore: %d %s", r.Code, r.Body)
		}
	}
	for _, r := range restoreArchive(t, dst, dave, backup.Body.Bytes()) {
		if r.Code != 409 {
			t.Fatalf("dave restore = %d %s, want 409", r.Code, r.Body)
		}
		var e struct {
			Code string `json:"code"`
		}
		unmarshal(t, r, &e)
		if e.Code != "owned-elsewhere" {
			t.Fatalf("code = %q, want owned-elsewhere", e.Code)
		}
	}
}

func TestRestorePreflightSchemaMismatch(t *testing.T) {
	h := newTestAPI(t)
	rec := doReq(t, h, "POST", "/api/restore/preflight", testToken, `{"schema":99,"shares":1,"totalBytes":1}`)
	if rec.Code != 409 {
		t.Fatalf("preflight = %d %s, want 409", rec.Code, rec.Body)
	}
	var e struct {
		Code string `json:"code"`
	}
	unmarshal(t, rec, &e)
	if e.Code != "schema-mismatch" {
		t.Fatalf("code = %q", e.Code)
	}
}

func TestRestorePreflightQuota(t *testing.T) {
	h, um := newTestAPIWithUsers(t)
	quota := int64(10)
	if _, err := um.Create("tiny", "tiny-pw", users.RoleUser, users.Settings{QuotaBytes: &quota}); err != nil {
		t.Fatal(err)
	}
	tok, err := um.MintToken("tiny", "test")
	if err != nil {
		t.Fatal(err)
	}
	schema := currentSchemaOf(t, h)
	rec := doReq(t, h, "POST", "/api/restore/preflight", tok,
		fmt.Sprintf(`{"schema":%d,"shares":1,"totalBytes":100}`, schema))
	if rec.Code != 507 {
		t.Fatalf("preflight = %d %s, want 507", rec.Code, rec.Body)
	}
	var e struct {
		Code string `json:"code"`
	}
	unmarshal(t, rec, &e)
	if e.Code != "quota" {
		t.Fatalf("code = %q", e.Code)
	}
}

// currentSchemaOf reads the live schema through a valid preflight, so tests
// need not import the store's constant.
func currentSchemaOf(t *testing.T, h http.Handler) int {
	t.Helper()
	for schema := 0; schema < 20; schema++ {
		rec := doReq(t, h, "POST", "/api/restore/preflight", testToken,
			fmt.Sprintf(`{"schema":%d,"shares":0,"totalBytes":0}`, schema))
		if rec.Code == 200 {
			return schema
		}
	}
	t.Fatalf("no accepted schema found")
	return 0
}

func TestRestoreBlobQuotaAdmission507(t *testing.T) {
	h, um := newTestAPIWithUsers(t)
	quota := int64(10)
	um.Create("tiny", "tiny-pw", users.RoleUser, users.Settings{QuotaBytes: &quota})
	tok, _ := um.MintToken("tiny", "test")

	content := strings.Repeat("x", 64)
	hash := sha256HexAPI([]byte(content))
	req := httptest.NewRequest("PUT", "/api/restore/blobs/"+hash, strings.NewReader(content))
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Upload-Offset", "0")
	req.Header.Set("Upload-Total", "64")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 507 {
		t.Fatalf("blob PUT = %d %s, want 507", rec.Code, rec.Body)
	}
	var e struct {
		Code string `json:"code"`
	}
	unmarshal(t, rec, &e)
	if e.Code != "quota" {
		t.Fatalf("code = %q", e.Code)
	}
}

func TestRestoreRefusedInReadOnly(t *testing.T) {
	h, st := newTestAPIStore(t)
	st.SetReadOnly(true)
	for _, tc := range []struct{ method, path, body string }{
		{"POST", "/api/restore/preflight", `{"schema":1,"shares":0,"totalBytes":0}`},
		{"PUT", "/api/restore/blobs/" + strings.Repeat("a", 64), "x"},
		{"PUT", "/api/restore/shares/abcde12345", `{"id":"abcde12345"}`},
	} {
		rec := doReq(t, h, tc.method, tc.path, testToken, tc.body)
		if rec.Code != 409 {
			t.Fatalf("%s %s = %d %s, want 409 read-only", tc.method, tc.path, rec.Code, rec.Body)
		}
	}
}

func TestRestoreExpiredRecord409(t *testing.T) {
	h := newTestAPI(t)
	past := time.Now().Add(-time.Hour).UTC()
	sh := store.Share{ID: "Abcde12345", Name: "dead", CreatedAt: time.Now().UTC(), ExpiresAt: &past}
	data, _ := json.Marshal(sh)
	rec := doReq(t, h, "PUT", "/api/restore/shares/"+sh.ID, testToken, string(data))
	if rec.Code != 409 {
		t.Fatalf("expired record = %d %s, want 409", rec.Code, rec.Body)
	}
	var e struct {
		Code string `json:"code"`
	}
	unmarshal(t, rec, &e)
	if e.Code != "expired" {
		t.Fatalf("code = %q", e.Code)
	}
}

func TestRestoreShareCapacityOnlyBlocksNewIDs(t *testing.T) {
	src := newTestAPI(t)
	id := createShare(t, src, "one")
	uploadFile(t, src, testToken, id, "a.txt", "abc")
	backup := doReq(t, src, "GET", "/api/backup", testToken, "")

	dst, st := newTestAPIStore(t)
	for _, r := range restoreArchive(t, dst, testToken, backup.Body.Bytes()) {
		if r.Code != 200 {
			t.Fatalf("restore: %d %s", r.Code, r.Body)
		}
	}
	// AdmissionLimit is a fraction of the ceiling: 2 puts the limit at 1,
	// which the one restored share already fills.
	st.SetMaxShares(2)
	if !st.AtCapacity() {
		t.Fatalf("test setup: store not at capacity")
	}

	// Overwriting the existing id adds no share: allowed at capacity.
	for _, r := range restoreArchive(t, dst, testToken, backup.Body.Bytes()) {
		if r.Code != 200 {
			t.Fatalf("overwrite at capacity: %d %s", r.Code, r.Body)
		}
	}
	// A NEW id would grow the index: refused.
	sh := store.Share{ID: "Zzzzz99999", Name: "extra", CreatedAt: time.Now().UTC()}
	data, _ := json.Marshal(sh)
	rec := doReq(t, dst, "PUT", "/api/restore/shares/"+sh.ID, testToken, string(data))
	if rec.Code != 507 {
		t.Fatalf("new id at capacity = %d %s, want 507", rec.Code, rec.Body)
	}
}

func sha256HexAPI(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}
