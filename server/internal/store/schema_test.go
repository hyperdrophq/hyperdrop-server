package store

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestMigrateFreshDirEndsAtLatest(t *testing.T) {
	s, _ := New(t.TempDir())
	if err := s.Migrate(); err != nil {
		t.Fatal(err)
	}
	v, err := s.SchemaVersion()
	if err != nil || v != len(migrations) {
		t.Fatalf("schema = %d err %v, want %d", v, err, len(migrations))
	}
	// Idempotent: second run is a no-op.
	if err := s.Migrate(); err != nil {
		t.Fatal(err)
	}
}

func TestMigrateFoldsPreSchemaData(t *testing.T) {
	dir := t.TempDir()
	s, _ := New(dir)
	sh, _ := s.CreateShare(CreateOptions{Name: "legacy"})
	s.AddFile(sh.ID, "f.txt", strings.NewReader("legacy bytes"), -1)
	// Fake 2.6-era data: unlink from blobs, strip the hash, no schema stamp.
	got, _ := s.Get(sh.ID)
	p, _ := s.FilePath(sh.ID, "f.txt")
	data, _ := os.ReadFile(p)
	os.Remove(p)
	os.WriteFile(p, data, 0o644)
	got.Files[0].SHA256 = ""
	s.writeMeta(got)
	os.RemoveAll(filepath.Join(dir, "blobs"))

	if err := s.Migrate(); err != nil {
		t.Fatal(err)
	}
	after, _ := s.Get(sh.ID)
	if after.Files[0].SHA256 == "" {
		t.Fatal("blob-dedup step did not run")
	}
	if v, _ := s.SchemaVersion(); v != len(migrations) {
		t.Fatalf("schema = %d, want %d", v, len(migrations))
	}
}

func TestMigrateBackfillsMimes(t *testing.T) {
	dir := t.TempDir()
	s, _ := New(dir)
	sh, _ := s.CreateShare(CreateOptions{Name: "old"})
	s.AddFile(sh.ID, "doc.txt", strings.NewReader("pre-2.9 text"), -1)
	// Fake a pre-2.9 entry: strip the recorded mime and the schema stamp.
	got, _ := s.Get(sh.ID)
	got.Files[0].Mime = ""
	s.writeMeta(got)
	os.Remove(filepath.Join(dir, "schema"))

	if err := s.Migrate(); err != nil {
		t.Fatal(err)
	}
	after, _ := s.Get(sh.ID)
	if after.Files[0].Mime != "text/plain; charset=utf-8" {
		t.Fatalf("mime after migrate = %q", after.Files[0].Mime)
	}
	if v, _ := s.SchemaVersion(); v != len(migrations) {
		t.Fatalf("schema = %d, want %d", v, len(migrations))
	}
	// Idempotent second pass.
	if n, err := s.MigrateMimes(); err != nil || n != 0 {
		t.Fatalf("second pass migrated %d err %v, want 0", n, err)
	}
}

func TestMigrateRefusesNewerSchema(t *testing.T) {
	dir := t.TempDir()
	s, _ := New(dir)
	os.WriteFile(filepath.Join(dir, "schema"), []byte(fmt.Sprintf("%d\n", len(migrations)+5)), 0o644)
	err := s.Migrate()
	if !errors.Is(err, ErrSchemaTooNew) {
		t.Fatalf("err = %v, want ErrSchemaTooNew", err)
	}
}

func TestMigrateResumesAfterFailedStep(t *testing.T) {
	s, _ := New(t.TempDir())
	// Extend the chain with a failing step, then a recording step.
	ran := []string{}
	saved := migrations
	defer func() { migrations = saved }()
	boom := true
	migrations = append(migrations,
		migration{to: len(saved) + 1, name: "boom", run: func(st *Store) error {
			if boom {
				return errors.New("boom")
			}
			ran = append(ran, "boom")
			return nil
		}},
		migration{to: len(saved) + 2, name: "after", run: func(st *Store) error {
			ran = append(ran, "after")
			return nil
		}},
	)
	if err := s.Migrate(); err == nil {
		t.Fatal("expected failure from boom step")
	}
	// Completed steps up to the failure are stamped; the rest didn't run.
	if v, _ := s.SchemaVersion(); v != len(saved) {
		t.Fatalf("schema after failure = %d, want %d", v, len(saved))
	}
	if len(ran) != 0 {
		t.Fatalf("later steps ran: %v", ran)
	}
	// Restart: only the failed step onwards runs.
	boom = false
	if err := s.Migrate(); err != nil {
		t.Fatal(err)
	}
	if v, _ := s.SchemaVersion(); v != len(saved)+2 {
		t.Fatalf("schema = %d, want %d", v, len(saved)+2)
	}
	if strings.Join(ran, ",") != "boom,after" {
		t.Fatalf("ran = %v, want [boom after]", ran)
	}
}
