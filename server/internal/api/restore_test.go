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

	"hyperdrop/server/internal/metadb"
	"hyperdrop/server/internal/sharefs"
)

// restoreArchive drives the restore routes from a backup tar, the way the
// CLI does: one missing probe, a preflight for the bytes that probe says are
// still to come, blob PUTs, then record PUTs. The probe comes first because
// the preflight answers about what is ABOUT TO UPLOAD, so a re-run whose
// content all landed asks about zero.
// Returns the per-record response recorders keyed by share id.
func restoreArchive(t *testing.T, h http.Handler, token string, archive []byte) map[string]*httptest.ResponseRecorder {
	t.Helper()
	_, bodies := tarEntries(t, bytes.NewReader(archive))
	var m manifestOut
	if err := json.Unmarshal(bodies["manifest.json"], &m); err != nil {
		t.Fatalf("manifest: %v", err)
	}

	var hashes []string
	size := map[string]int64{}
	for _, b := range m.Blobs {
		hashes = append(hashes, b.SHA256)
		size[b.SHA256] = b.Size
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

	var missingBytes int64
	for _, hash := range missing.Missing {
		missingBytes += size[hash]
	}
	pf := doReq(t, h, "POST", "/api/restore/preflight", token,
		fmt.Sprintf(`{"schema":%d,"shares":%d,"totalBytes":%d}`, m.Schema, len(m.Shares), missingBytes))
	if pf.Code != 200 {
		t.Fatalf("preflight: %d %s", pf.Code, pf.Body)
	}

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
		if rec.Code != 201 {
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

	dst, db := newTestAPIWithUsers(t)
	carolToken := seedUser(t, db, "carol")
	results := restoreArchive(t, dst, carolToken, backup.Body.Bytes())
	for id, r := range results {
		if r.Code != 201 {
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
		if r.Code != 201 {
			t.Fatalf("re-restore %s: %d %s", id, r.Code, r.Body)
		}
	}
}

func TestRestoreShareOwnedElsewhere409(t *testing.T) {
	src := newTestAPI(t)
	id := createShare(t, src, "contested")
	uploadFile(t, src, testToken, id, "a.txt", "abc")
	backup := doReq(t, src, "GET", "/api/backup", testToken, "")

	dst, db := newTestAPIWithUsers(t)
	carol := seedUser(t, db, "carol")
	dave := seedUser(t, db, "dave")
	for _, r := range restoreArchive(t, dst, carol, backup.Body.Bytes()) {
		if r.Code != 201 {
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
	h, db := newTestAPIWithUsers(t)
	quota := int64(10)
	if _, err := db.CreateUser("tiny", "tiny-pw", metadb.RoleUser, metadb.Settings{QuotaBytes: &quota}); err != nil {
		t.Fatal(err)
	}
	tok, err := db.MintToken("tiny", "test")
	if err != nil {
		t.Fatal(err)
	}
	rec := doReq(t, h, "POST", "/api/restore/preflight", tok,
		fmt.Sprintf(`{"schema":%d,"shares":1,"totalBytes":100}`, metadb.SchemaVersion))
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

func TestRestoreBlobQuotaAdmission507(t *testing.T) {
	h, db := newTestAPIWithUsers(t)
	quota := int64(10)
	db.CreateUser("tiny", "tiny-pw", metadb.RoleUser, metadb.Settings{QuotaBytes: &quota})
	tok, _ := db.MintToken("tiny", "test")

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
	h, b := newTestAPIBackend(t)
	b.FS.SetReadOnly(true)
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
	rec0 := metadb.ShareRecord{ID: "Abcde12345", Name: "dead", Owner: "admin",
		CreatedAt: time.Now().UTC(), ExpiresAt: &past}
	data, _ := json.Marshal(rec0)
	rec := doReq(t, h, "PUT", "/api/restore/shares/"+rec0.ID, testToken, string(data))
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

func sha256HexAPI(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// One staged copy of a hash serves every path naming it: the restore stages
// the content once and each file the record names is given its own copy.
func TestRestoreAdoptsOneStagedHashIntoEveryPath(t *testing.T) {
	src := newTestAPI(t)
	id := createShare(t, src, "twins")
	uploadFile(t, src, testToken, id, "one.txt", "identical bytes")
	uploadFile(t, src, testToken, id, "two.txt", "identical bytes")
	backup := doReq(t, src, "GET", "/api/backup", testToken, "")

	dst, b := newTestAPIBackend(t)
	_, bodies := tarEntries(t, bytes.NewReader(backup.Body.Bytes()))
	var m manifestOut
	unmarshalBytes(t, bodies["manifest.json"], &m)
	if len(m.Blobs) != 1 {
		t.Fatalf("the archive carries %d blobs for one distinct content", len(m.Blobs))
	}
	for _, r := range restoreArchive(t, dst, testToken, backup.Body.Bytes()) {
		if r.Code != 201 {
			t.Fatalf("record PUT: %d %s", r.Code, r.Body)
		}
	}
	for _, rel := range []string{"one.txt", "two.txt"} {
		if _, err := b.FS.Stat(id, rel); err != nil {
			t.Fatalf("%s was never given its bytes: %v", rel, err)
		}
	}
	// The staged copy is not a file of the share, and the record's own paths
	// are what the owner reads.
	if !b.FS.HasIncoming(sharefs.KindRestore, "admin", m.Blobs[0].SHA256) {
		t.Fatal("the staged copy was consumed rather than kept for the next path")
	}
}

// unmarshalBytes decodes a tar member the way unmarshal decodes a response.
func unmarshalBytes(t *testing.T, data []byte, v any) {
	t.Helper()
	if err := json.Unmarshal(data, v); err != nil {
		t.Fatalf("bad JSON %s: %v", data, err)
	}
}

// A second record under the same id REPLACES the first: its rows take the
// old ones away, so the content the new paths name has to be located while
// the old rows still stand, and the paths the new record shares must not be
// left on disk with no row pointing at them.
func TestRestoreReplacesARecordAndMovesItsContent(t *testing.T) {
	src := newTestAPI(t)
	first := createShare(t, src, "first")
	uploadFile(t, src, testToken, first, "a.txt", "moving bytes")
	backup := doReq(t, src, "GET", "/api/backup", testToken, "")

	dst, b := newTestAPIBackend(t)
	for _, r := range restoreArchive(t, dst, testToken, backup.Body.Bytes()) {
		if r.Code != 201 {
			t.Fatalf("first restore: %d %s", r.Code, r.Body)
		}
	}
	// The same content under a different path, and nothing staged any more.
	b.FS.SweepIncoming(0)
	rec, err := b.DB.Export(first)
	if err != nil {
		t.Fatal(err)
	}
	rec.Files[0].Path = "moved/b.txt"
	body, err := json.Marshal(rec)
	if err != nil {
		t.Fatal(err)
	}
	if got := doReq(t, dst, "PUT", "/api/restore/shares/"+first, testToken, string(body)); got.Code != 201 {
		t.Fatalf("replacing record: %d %s", got.Code, got.Body)
	}
	if _, err := b.FS.Stat(first, "moved/b.txt"); err != nil {
		t.Fatalf("the replacing record's file has no bytes: %v", err)
	}
	if _, err := b.FS.Stat(first, "a.txt"); err == nil {
		t.Fatal("the path the new record dropped is still on disk")
	}
	dl := doReq(t, dst, "GET", "/download/"+first+"/"+rec.Files[0].Slug, "", "")
	if dl.Code != 200 || dl.Body.String() != "moving bytes" {
		t.Fatalf("moved file = %d %q", dl.Code, dl.Body)
	}
}

// The record PUT is where the account's ceilings are finally enforced: the
// content was admitted as it arrived, but a record can name content this
// account already holds and upload nothing at all.
func TestRestoreRecordRefusedOverQuota(t *testing.T) {
	src := newTestAPI(t)
	id := createShare(t, src, "fat")
	uploadFile(t, src, testToken, id, "a.txt", "ten bytes!")
	backup := doReq(t, src, "GET", "/api/backup", testToken, "")
	_, bodies := tarEntries(t, bytes.NewReader(backup.Body.Bytes()))
	record := bodies["shares/"+id+".json"]

	dst, b := newTestAPIBackend(t)
	quota := int64(5)
	if _, err := b.DB.CreateUser("tiny", "tiny-pw", metadb.RoleUser,
		metadb.Settings{QuotaBytes: &quota}); err != nil {
		t.Fatal(err)
	}
	tok, err := b.DB.MintToken("tiny", "test")
	if err != nil {
		t.Fatal(err)
	}
	// The content is staged by hand: the blob PUT's own admission would
	// refuse it first, and the ceiling this pins is the RECORD's.
	if _, err := b.FS.StageIncoming(sharefs.KindRestore, "tiny", sha256HexAPI([]byte("ten bytes!")),
		strings.NewReader("ten bytes!"), 0, 10); err != nil {
		t.Fatal(err)
	}

	rec := doReq(t, dst, "PUT", "/api/restore/shares/"+id, tok, string(record))
	if rec.Code != 507 || errCode(t, rec.Body.String()) != "quota" {
		t.Fatalf("over-quota record = %d %s, want 507 quota", rec.Code, rec.Body)
	}
	if _, err := b.DB.Share(id); err == nil {
		t.Fatal("the refused record landed a row")
	}
	if _, err := b.FS.Stat(id, "a.txt"); err == nil {
		t.Fatal("the refused record landed a file")
	}
}

// Re-restoring the same record must not be charged twice, or a converged
// re-run fails on an account that exactly fits.
func TestRestoreRecordCreditsTheIdItReplaces(t *testing.T) {
	src := newTestAPI(t)
	id := createShare(t, src, "exact")
	uploadFile(t, src, testToken, id, "a.txt", "ten bytes!")
	backup := doReq(t, src, "GET", "/api/backup", testToken, "")

	dst, b := newTestAPIBackend(t)
	quota := int64(10)
	if _, err := b.DB.CreateUser("snug", "snug-pw", metadb.RoleUser,
		metadb.Settings{QuotaBytes: &quota}); err != nil {
		t.Fatal(err)
	}
	tok, err := b.DB.MintToken("snug", "test")
	if err != nil {
		t.Fatal(err)
	}
	for pass := 0; pass < 2; pass++ {
		for _, r := range restoreArchive(t, dst, tok, backup.Body.Bytes()) {
			if r.Code != 201 {
				t.Fatalf("pass %d: %d %s", pass, r.Code, r.Body)
			}
		}
	}
	if u, err := b.DB.Usage("snug"); err != nil || u.Bytes != 10 {
		t.Fatalf("usage after two passes = %+v %v, want 10 bytes once", u, err)
	}
}

// A record whose content is not here yet leaves the server exactly as it
// found it, and names what to upload so the client fixes it in one round
// trip.
func TestRestoreRecordNamesWhatIsNotStagedYet(t *testing.T) {
	src := newTestAPI(t)
	id := createShare(t, src, "unsent")
	uploadFile(t, src, testToken, id, "a.txt", "never uploaded to the target")
	backup := doReq(t, src, "GET", "/api/backup", testToken, "")
	_, bodies := tarEntries(t, bytes.NewReader(backup.Body.Bytes()))

	dst, b := newTestAPIBackend(t)
	rec := doReq(t, dst, "PUT", "/api/restore/shares/"+id, testToken, string(bodies["shares/"+id+".json"]))
	if rec.Code != 409 || errCode(t, rec.Body.String()) != "missing-blobs" {
		t.Fatalf("record with nothing staged = %d %s, want 409 missing-blobs", rec.Code, rec.Body)
	}
	var out struct {
		Missing []string `json:"missing"`
	}
	unmarshal(t, rec, &out)
	want := sha256HexAPI([]byte("never uploaded to the target"))
	if len(out.Missing) != 1 || out.Missing[0] != want {
		t.Fatalf("missing = %v, want [%s]", out.Missing, want)
	}
	if _, err := b.DB.Share(id); err == nil {
		t.Fatal("the refused record landed a row")
	}
}

// A file row can outlive the bytes it names, and a restore is what puts
// them back: the probe asks for the hash again rather than trusting the
// row, and the record that follows lands the content behind the link the
// share already has.
func TestRestoreAsksAgainForAHashWhoseFileIsGone(t *testing.T) {
	h, b := newTestAPIBackend(t)
	id := createShare(t, h, "lost")
	uploadFile(t, h, testToken, id, "a.txt", "the only copy")
	backup := doReq(t, h, "GET", "/api/backup", testToken, "")
	if err := b.FS.RemoveFile(id, "a.txt"); err != nil {
		t.Fatal(err)
	}
	hash := sha256HexAPI([]byte("the only copy"))
	hj, _ := json.Marshal(map[string]any{"hashes": []string{hash}})
	miss := doReq(t, h, "POST", "/api/restore/blobs/missing", testToken, string(hj))
	if miss.Code != 200 {
		t.Fatalf("missing probe = %d %s", miss.Code, miss.Body)
	}
	var out struct {
		Missing []string `json:"missing"`
	}
	unmarshal(t, miss, &out)
	if len(out.Missing) != 1 || out.Missing[0] != hash {
		t.Fatalf("missing = %v, want [%s]", out.Missing, hash)
	}
	for did, r := range restoreArchive(t, h, testToken, backup.Body.Bytes()) {
		if r.Code != 201 {
			t.Fatalf("record PUT %s: %d %s", did, r.Code, r.Body)
		}
	}
	share := doReq(t, h, "GET", "/api/shares/"+id, testToken, "")
	var v struct {
		Files []struct {
			Path string `json:"path"`
			Slug string `json:"slug"`
		} `json:"files"`
	}
	unmarshal(t, share, &v)
	if len(v.Files) != 1 {
		t.Fatalf("files after the restore: %+v", v.Files)
	}
	dl := doReq(t, h, "GET", "/download/"+id+"/"+v.Files[0].Slug, "", "")
	if dl.Code != 200 || dl.Body.String() != "the only copy" {
		t.Fatalf("restored download = %d %q", dl.Code, dl.Body)
	}
}
