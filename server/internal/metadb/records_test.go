package metadb

import (
	"errors"
	"reflect"
	"testing"
	"time"
)

func TestExportImportRoundTripsEverythingTheRowsHold(t *testing.T) {
	db := openTest(t)
	mustUser(t, db, "alice")
	exp := time.Now().Add(time.Hour).UTC().Truncate(time.Second)
	d := mustShare(t, db, CreateOptions{Owner: "alice", Name: "n", Folder: true, PasswordHash: "h", ExpiresAt: &exp,
		Files: []PendingFile{{Path: "a/x.txt", Size: 3}, {Path: "b.txt", Size: 1}}})
	if _, err := db.CommitFile(CommitInput{ShareID: d.ID, Path: "a/x.txt", Size: 3, SHA256: hashOf("abc"), Mime: "text/plain"}); err != nil {
		t.Fatal(err)
	}
	if _, err := db.AddFolder(d.ID, "empty"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Schedule(d.ID, Scheduled{Kind: "expiry", ApplyAt: exp, Clear: true}); err != nil {
		t.Fatal(err)
	}
	if err := db.SetGallery(d.ID, map[string]GalleryItem{fileSlug(t, db, d.ID, "a/x.txt"): {Width: 4, Height: 3}}); err != nil {
		t.Fatal(err)
	}
	rec, err := db.Export(d.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(rec.Files) != 1 || rec.Files[0].Path != "a/x.txt" || len(rec.Folders) != 1 || len(rec.Scheduled) != 1 || len(rec.Gallery) != 1 {
		t.Fatalf("export: %+v", rec)
	}
	other := openTest(t)
	mustUser(t, other, "alice")
	if err := other.Import(rec); err != nil {
		t.Fatal(err)
	}
	again, err := other.Export(d.ID)
	if err != nil || !reflect.DeepEqual(rec, again) {
		t.Fatalf("round trip differs:\n%+v\n%+v\n%v", rec, again, err)
	}
	fps, err := other.Fingerprints()
	if err != nil || fps[d.ID] != FingerprintOf(rec) {
		t.Fatalf("fingerprint: %v %v", fps, err)
	}
	// The pending file was left behind on purpose, and the counters agree.
	got, _ := other.Share(d.ID)
	if got.FileCount != 1 || got.Bytes != 3 || got.PasswordGen != rec.PasswordGen {
		t.Fatalf("imported share: %+v", got)
	}
}

func TestImportReplacesAnExistingShareAndRefusesAnUnknownOwner(t *testing.T) {
	db := openTest(t)
	mustUser(t, db, "alice")
	d := mustShare(t, db, CreateOptions{Owner: "alice", Name: "old"})
	rec, _ := db.Export(d.ID)
	rec.Name = "new"
	if err := db.Import(rec); err != nil {
		t.Fatal(err)
	}
	if got, _ := db.Share(d.ID); got.Name != "new" {
		t.Fatalf("name %q", got.Name)
	}
	rec.Owner = "nobody"
	if err := db.Import(rec); !errors.Is(err, ErrConflict) {
		t.Fatalf("unknown owner: %v", err)
	}
}

func TestImportRoundTripsALinkedSharesSourcesFiltersAndSlugs(t *testing.T) {
	db := openTest(t)
	mustUser(t, db, "alice")
	d := mustShare(t, db, CreateOptions{Owner: "alice", Name: "l", Sources: []string{"share/a", "share/b"}})
	fixed := []string{"x", "y"}
	if _, err := db.EditFilter(d.ID, []FilterEdit{{Source: "share/a", SetFixed: true, Fixed: true, FixedList: fixed, Hide: []string{"x"}}}); err != nil {
		t.Fatal(err)
	}
	slugs, err := db.AssignSlugs(d.ID, []string{"a/x", "b/z"})
	if err != nil {
		t.Fatal(err)
	}
	rec, _ := db.Export(d.ID)
	if len(rec.Sources) != 2 || rec.Sources[0].Fixed == nil || len(rec.Sources[0].Hidden) != 1 || !reflect.DeepEqual(rec.Slugs, slugs) {
		t.Fatalf("export: %+v", rec)
	}
	other := openTest(t)
	mustUser(t, other, "alice")
	if err := other.Import(rec); err != nil {
		t.Fatal(err)
	}
	if again, _ := other.AssignSlugs(d.ID, []string{"a/x", "b/z"}); !reflect.DeepEqual(again, slugs) {
		t.Fatalf("slugs after import: %v", again)
	}
	f, _ := other.Filters(d.ID)
	if f["share/a"].Fixed == nil || len(*f["share/a"].Fixed) != 2 || len(f["share/a"].Hidden) != 1 {
		t.Fatalf("filters after import: %+v", f)
	}
}

func TestHashLocationFindsOneCommittedFilePerOwner(t *testing.T) {
	db := openTest(t)
	mustUser(t, db, "alice")
	mustUser(t, db, "bob")
	a := mustShare(t, db, CreateOptions{Owner: "alice", Name: "a", Files: []PendingFile{{Path: "f", Size: 1}}})
	h := hashOf("x")
	if _, err := db.CommitFile(CommitInput{ShareID: a.ID, Path: "f", Size: 1, SHA256: h}); err != nil {
		t.Fatal(err)
	}
	if id, p, err := db.HashLocation("alice", h, ""); err != nil || id != a.ID || p != "f" {
		t.Fatalf("alice: %s %s %v", id, p, err)
	}
	if _, _, err := db.HashLocation("bob", h, ""); !errors.Is(err, ErrNotFound) {
		t.Fatalf("bob: %v", err)
	}
	if id, _, err := db.HashLocation("", h, ""); err != nil || id != a.ID {
		t.Fatalf("any: %s %v", id, err)
	}
	// An excluded share's own rows do not answer, and a second share holding
	// the same content does.
	if _, _, err := db.HashLocation("alice", h, a.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("excluding the only holder: %v", err)
	}
	b := mustShare(t, db, CreateOptions{Owner: "alice", Name: "b", Files: []PendingFile{{Path: "g", Size: 1}}})
	if _, err := db.CommitFile(CommitInput{ShareID: b.ID, Path: "g", Size: 1, SHA256: h}); err != nil {
		t.Fatal(err)
	}
	if id, p, err := db.HashLocation("alice", h, a.ID); err != nil || id != b.ID || p != "g" {
		t.Fatalf("excluding the first holder: %s %s %v", id, p, err)
	}
}

func TestARevokedSourceRoundTripsThroughTheRecordAndMovesTheFingerprint(t *testing.T) {
	db := openTest(t)
	seedUser(t, db, "alice")
	d := linkedShareFor(t, db, "alice", "photo/2024")
	live, err := db.Fingerprints()
	if err != nil {
		t.Fatal(err)
	}
	three := 3
	if _, err := db.UpdateUserAccess("alice", Settings{}, []SourceAccess{{ShareID: d.ID, Source: "photo/2024", Revoke: true, Files: &three}}); err != nil {
		t.Fatal(err)
	}
	revoked, _ := db.Fingerprints()
	if live[d.ID] == revoked[d.ID] {
		t.Fatal("the fingerprint ignores the revoke, so a destination would think it already holds this share")
	}
	rec, err := db.Export(d.ID)
	if err != nil {
		t.Fatal(err)
	}
	if rec.Sources[0].RevokedAt == nil || rec.Sources[0].RevokedFiles == nil || *rec.Sources[0].RevokedFiles != 3 {
		t.Fatalf("exported source = %+v", rec.Sources[0])
	}
	other := openTest(t)
	seedUser(t, other, "alice")
	if err := other.Import(rec); err != nil {
		t.Fatal(err)
	}
	got, _ := other.Share(d.ID)
	if !got.Sources[0].Revoked() || *got.Sources[0].RevokedFiles != 3 {
		t.Fatalf("imported source = %+v", got.Sources[0])
	}
}

func TestTheRecordFingerprintMatchesTheTableFingerprintForARevokedSource(t *testing.T) {
	db := openTest(t)
	seedUser(t, db, "alice")
	d := linkedShareFor(t, db, "alice", "photo/2024")
	three := 3
	if _, err := db.UpdateUserAccess("alice", Settings{}, []SourceAccess{{ShareID: d.ID, Source: "photo/2024", Revoke: true, Files: &three}}); err != nil {
		t.Fatal(err)
	}
	rec, err := db.Export(d.ID)
	if err != nil {
		t.Fatal(err)
	}
	fps, err := db.Fingerprints()
	if err != nil {
		t.Fatal(err)
	}
	if FingerprintOf(rec) != fps[d.ID] {
		t.Fatalf("revoked: record fingerprint %q, table fingerprint %q", FingerprintOf(rec), fps[d.ID])
	}
	if _, err := db.UpdateUserAccess("alice", Settings{}, []SourceAccess{{ShareID: d.ID, Source: "photo/2024"}}); err != nil {
		t.Fatal(err)
	}
	rec, err = db.Export(d.ID)
	if err != nil {
		t.Fatal(err)
	}
	fps, err = db.Fingerprints()
	if err != nil {
		t.Fatal(err)
	}
	if FingerprintOf(rec) != fps[d.ID] {
		t.Fatalf("restored: record fingerprint %q, table fingerprint %q", FingerprintOf(rec), fps[d.ID])
	}
}
