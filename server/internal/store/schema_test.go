package store

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func TestMigrateStampsFreshDir(t *testing.T) {
	s, _ := New(t.TempDir())
	if err := s.Migrate(); err != nil {
		t.Fatal(err)
	}
	v, err := s.SchemaVersion()
	if err != nil || v != currentSchema {
		t.Fatalf("schema = %d err %v, want %d", v, err, currentSchema)
	}
	// Idempotent: second run is a no-op.
	if err := s.Migrate(); err != nil {
		t.Fatal(err)
	}
}

func TestMigrateRestampsOlderStamp(t *testing.T) {
	dir := t.TempDir()
	s, _ := New(dir)
	os.WriteFile(filepath.Join(dir, "schema"), []byte("0\n"), 0o644)
	if err := s.Migrate(); err != nil {
		t.Fatal(err)
	}
	if v, _ := s.SchemaVersion(); v != currentSchema {
		t.Fatalf("schema = %d, want %d", v, currentSchema)
	}
}

func TestMigrateRefusesNewerSchema(t *testing.T) {
	dir := t.TempDir()
	s, _ := New(dir)
	os.WriteFile(filepath.Join(dir, "schema"), []byte(fmt.Sprintf("%d\n", currentSchema+5)), 0o644)
	err := s.Migrate()
	if !errors.Is(err, ErrSchemaTooNew) {
		t.Fatalf("err = %v, want ErrSchemaTooNew", err)
	}
}

func TestMigrateRejectsCorruptStamp(t *testing.T) {
	dir := t.TempDir()
	s, _ := New(dir)
	os.WriteFile(filepath.Join(dir, "schema"), []byte("not-a-number\n"), 0o644)
	if err := s.Migrate(); err == nil {
		t.Fatal("corrupt stamp must refuse to load")
	}
}
