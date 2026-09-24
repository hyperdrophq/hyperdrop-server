package api

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"hyperdrop/server/internal/metadb"
	"hyperdrop/server/internal/shareid"
)

// linkedRecord is a restore body for one linked share of one source, its
// single entry already handed slug.
func linkedRecord(t *testing.T, id, source, rel, slug string, revokedAt *time.Time) string {
	t.Helper()
	rec := metadb.ShareRecord{ID: id, Name: "restored", Folder: true,
		CreatedAt: time.Date(2026, 9, 1, 0, 0, 0, 0, time.UTC),
		Sources:   []metadb.SourceRecord{{Path: source, RevokedAt: revokedAt}},
		Slugs:     map[string]string{rel: slug}}
	b, err := json.Marshal(rec)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// A backup taken before the allowlist narrowed still restores, but the
// server, not the record, decides the revoke: a source the restoring account
// is not granted lands revoked, and no public route serves its bytes.
func TestARestoredSourceTheAccountIsNotGrantedLandsRevoked(t *testing.T) {
	h, _, _ := linkedTestAPI(t)
	bob := grantedUser(t, h, "bob", "photo/2024")
	slug := shareid.NewSlug()
	rec := doReq(t, h, "PUT", "/api/restore/shares/ZZZZZZZZZZ", bob,
		linkedRecord(t, "ZZZZZZZZZZ", "public-share", "index.html", slug, nil))
	if rec.Code != 201 {
		t.Fatalf("restore = %d %s, want 201", rec.Code, rec.Body)
	}
	var got revokedView
	unmarshal(t, doReq(t, h, "GET", "/api/shares/ZZZZZZZZZZ", bob, ""), &got)
	if len(got.Files) != 0 || !got.SourceMissing {
		t.Fatalf("restored share = %+v, want no files and sourceMissing", got)
	}
	if st := got.Linked["public-share"].Revoked; st == nil || st.At == "" {
		t.Fatalf("linked state = %+v, want public-share revoked", got.Linked)
	}
	for _, p := range []string{"/download/ZZZZZZZZZZ/" + slug, "/share/ZZZZZZZZZZ", "/zip/ZZZZZZZZZZ"} {
		r := doReq(t, h, "GET", p, "", "")
		if strings.Contains(r.Body.String(), "<h1>hi</h1>") {
			t.Fatalf("%s served an ungranted source's bytes", p)
		}
		if r.Code != 404 && !strings.Contains(r.Body.String(), "not available on this server") {
			t.Fatalf("%s = %d, want 404 or the unavailable page", p, r.Code)
		}
	}
}

// A share revoked by an allowlist edit stays revoked when its record comes
// back without the revoke on it.
func TestARevokedShareRestoredWithoutItsRevokeStaysRevoked(t *testing.T) {
	h, _, _ := linkedTestAPI(t)
	bob := grantedUser(t, h, "bob", "photo/2024")
	var made revokedView
	unmarshal(t, doReq(t, h, "POST", "/api/shares", bob, `{"source":"photo/2024","name":"trip"}`), &made)
	slugA := slugOf(t, made, "a.jpg")
	if rec := doReq(t, h, "PATCH", "/api/users/bob", testToken, `{"sourceRoots":[],"confirmRevoke":true}`); rec.Code != 200 {
		t.Fatalf("revoke = %d %s", rec.Code, rec.Body)
	}
	rec := doReq(t, h, "PUT", "/api/restore/shares/"+made.ID, bob,
		linkedRecord(t, made.ID, "photo/2024", "a.jpg", slugA, nil))
	if rec.Code != 201 {
		t.Fatalf("restore = %d %s, want 201", rec.Code, rec.Body)
	}
	var got revokedView
	unmarshal(t, doReq(t, h, "GET", "/api/shares/"+made.ID, bob, ""), &got)
	if st := got.Linked["photo/2024"].Revoked; st == nil || len(got.Files) != 0 {
		t.Fatalf("restored share = %+v, want photo/2024 still revoked", got)
	}
	if r := doReq(t, h, "GET", "/download/"+made.ID+"/"+slugA, "", ""); r.Body.String() == "AAAA" {
		t.Fatalf("a re-restored revoked share served its bytes: %d", r.Code)
	}
}

// A granted source restores exactly as the record carries it: served when
// the record carries no revoke, revoked at the record's own moment when it
// does.
func TestAGrantedSourceRestoresAsTheRecordCarriesIt(t *testing.T) {
	h, _, _ := linkedTestAPI(t)
	bob := grantedUser(t, h, "bob", "photo/2024")
	slug := shareid.NewSlug()
	rec := doReq(t, h, "PUT", "/api/restore/shares/YYYYYYYYYY", bob,
		linkedRecord(t, "YYYYYYYYYY", "photo/2024", "a.jpg", slug, nil))
	if rec.Code != 201 {
		t.Fatalf("restore = %d %s, want 201", rec.Code, rec.Body)
	}
	if r := doReq(t, h, "GET", "/download/YYYYYYYYYY/"+slug, "", ""); r.Code != 200 || r.Body.String() != "AAAA" {
		t.Fatalf("granted restore download = %d %q, want 200 AAAA under the record's slug", r.Code, r.Body.String())
	}

	at := time.Date(2026, 9, 2, 3, 4, 5, 0, time.UTC)
	rec = doReq(t, h, "PUT", "/api/restore/shares/XXXXXXXXXX", bob,
		linkedRecord(t, "XXXXXXXXXX", "photo/2024", "a.jpg", shareid.NewSlug(), &at))
	if rec.Code != 201 {
		t.Fatalf("restore revoked = %d %s, want 201", rec.Code, rec.Body)
	}
	var got revokedView
	unmarshal(t, doReq(t, h, "GET", "/api/shares/XXXXXXXXXX", bob, ""), &got)
	st := got.Linked["photo/2024"].Revoked
	if st == nil {
		t.Fatalf("linked state = %+v, want the record's revoke kept", got.Linked)
	}
	if when, err := time.Parse(time.RFC3339Nano, st.At); err != nil || !when.Equal(at) {
		t.Fatalf("revoked at %q, want the record's %s", st.At, at)
	}
}

// The path rules create applies are the restore's too: a malformed or
// hidden source, or one no server root lists, is refused outright.
func TestARestoredSourceOutsideTheServerRootsIsRefused(t *testing.T) {
	h, _, _ := linkedTestAPI(t)
	bob := grantedUser(t, h, "bob", "photo/2024")
	for _, c := range []struct {
		source, code string
		status       int
	}{
		{"../etc", "bad-source", 400},
		{"photo/.git", "bad-source", 400},
		{"nowhere/at-all", "source-forbidden", 403},
	} {
		rec := doReq(t, h, "PUT", "/api/restore/shares/WWWWWWWWWW", bob,
			linkedRecord(t, "WWWWWWWWWW", c.source, "a.jpg", shareid.NewSlug(), nil))
		if rec.Code != c.status || !strings.Contains(rec.Body.String(), `"code":"`+c.code+`"`) {
			t.Errorf("%s: %d %s, want %d %s", c.source, rec.Code, rec.Body, c.status, c.code)
		}
	}
	if r := doReq(t, h, "GET", "/api/shares/WWWWWWWWWW", bob, ""); r.Code != 404 {
		t.Fatalf("a refused record left a share: %d", r.Code)
	}
}
