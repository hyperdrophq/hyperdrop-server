package metadb

import (
	"testing"
	"time"
)

func linkedDropFor(t *testing.T, db *DB, owner string, sources ...string) Drop {
	t.Helper()
	d, err := db.CreateDrop(CreateOptions{Name: "trip", Owner: owner, Folder: true, Sources: sources})
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func TestUpdateUserAccessRevokesAndRestoresASource(t *testing.T) {
	db := openTest(t)
	seedUser(t, db, "alice")
	d := linkedDropFor(t, db, "alice", "photo/2024")
	before, _ := db.Drop(d.ID)
	two := 2
	roots := []string{}
	if _, err := db.UpdateUserAccess("alice", Settings{SourceRoots: &roots},
		[]SourceAccess{{DropID: d.ID, Source: "photo/2024", Revoke: true, Files: &two}}); err != nil {
		t.Fatal(err)
	}
	after, err := db.Drop(d.ID)
	if err != nil {
		t.Fatal(err)
	}
	src := after.Sources[0]
	if !src.Revoked() || src.RevokedFiles == nil || *src.RevokedFiles != 2 {
		t.Fatalf("source after revoke = %+v", src)
	}
	if after.ModifiedAt == nil || (before.ModifiedAt != nil && !after.ModifiedAt.After(*before.ModifiedAt)) {
		t.Fatalf("revoke did not touch the drop: %v then %v", before.ModifiedAt, after.ModifiedAt)
	}
	u, _ := db.User("alice")
	if len(u.SourceRoots) != 0 {
		t.Fatalf("settings not applied in the same call: %v", u.SourceRoots)
	}
	roots = []string{"photo"}
	if _, err := db.UpdateUserAccess("alice", Settings{SourceRoots: &roots},
		[]SourceAccess{{DropID: d.ID, Source: "photo/2024"}}); err != nil {
		t.Fatal(err)
	}
	restored, _ := db.Drop(d.ID)
	if restored.Sources[0].Revoked() || restored.Sources[0].RevokedFiles != nil {
		t.Fatalf("source after restore = %+v", restored.Sources[0])
	}
}

func TestRestoringASourceKeepsItsFilter(t *testing.T) {
	db := openTest(t)
	seedUser(t, db, "alice")
	d := linkedDropFor(t, db, "alice", "photo/2024")
	if _, err := db.EditFilter(d.ID, []FilterEdit{{Source: "photo/2024", Hide: []string{"a.jpg"}}}); err != nil {
		t.Fatal(err)
	}
	if _, err := db.UpdateUserAccess("alice", Settings{}, []SourceAccess{{DropID: d.ID, Source: "photo/2024", Revoke: true}}); err != nil {
		t.Fatal(err)
	}
	if _, err := db.UpdateUserAccess("alice", Settings{}, []SourceAccess{{DropID: d.ID, Source: "photo/2024"}}); err != nil {
		t.Fatal(err)
	}
	f, err := db.Filters(d.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(f["photo/2024"].Hidden) != 1 || f["photo/2024"].Hidden[0] != "a.jpg" {
		t.Fatalf("filter after restore = %+v, want a.jpg still hidden", f["photo/2024"])
	}
}

func TestLinkedDropsOfListsOnlyThatOwnersLinkedDrops(t *testing.T) {
	db := openTest(t)
	seedUser(t, db, "alice")
	seedUser(t, db, "bob")
	mine := linkedDropFor(t, db, "alice", "photo/2024")
	linkedDropFor(t, db, "bob", "photo/2024")
	if _, err := db.CreateDrop(CreateOptions{Name: "plain", Owner: "alice"}); err != nil {
		t.Fatal(err)
	}
	got, err := db.LinkedDropsOf("alice")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].ID != mine.ID || len(got[0].Sources) != 1 {
		t.Fatalf("LinkedDropsOf = %+v", got)
	}
	_ = time.Now
}
