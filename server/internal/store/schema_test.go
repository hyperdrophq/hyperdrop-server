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

func TestCheckSchemaAcceptsLoadable(t *testing.T) {
	dir := t.TempDir()
	s, _ := New(dir)
	// Fresh dir (no stamp) is loadable.
	if err := s.CheckSchema(); err != nil {
		t.Fatalf("fresh dir: %v", err)
	}
	// Equal stamp is loadable.
	os.WriteFile(filepath.Join(dir, "schema"), []byte(fmt.Sprintf("%d\n", currentSchema)), 0o644)
	if err := s.CheckSchema(); err != nil {
		t.Fatalf("equal stamp: %v", err)
	}
}

func TestCheckSchemaRejectsNewer(t *testing.T) {
	dir := t.TempDir()
	s, _ := New(dir)
	os.WriteFile(filepath.Join(dir, "schema"), []byte(fmt.Sprintf("%d\n", currentSchema+5)), 0o644)
	if err := s.CheckSchema(); !errors.Is(err, ErrSchemaTooNew) {
		t.Fatalf("err = %v, want ErrSchemaTooNew", err)
	}
}

func TestCheckSchemaIsReadOnly(t *testing.T) {
	dir := t.TempDir()
	s, _ := New(dir)
	os.WriteFile(filepath.Join(dir, "schema"), []byte("0\n"), 0o644)
	if err := s.CheckSchema(); err != nil {
		t.Fatal(err)
	}
	// Unlike Migrate, CheckSchema must NOT bump the stamp.
	if v, _ := s.SchemaVersion(); v != 0 {
		t.Fatalf("schema = %d, want 0 (CheckSchema must not write)", v)
	}
}

func TestOldNamingSchemaIsRefusedWithoutChangingData(t *testing.T) {
	dir := t.TempDir()
	s, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}
	stamp := filepath.Join(dir, "schema")
	if err := os.WriteFile(stamp, []byte("1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, check := range []func() error{s.CheckSchema, s.Migrate} {
		if err := check(); err == nil {
			t.Fatal("the old naming schema must be refused, not silently opened or restamped")
		}
	}
	if data, err := os.ReadFile(stamp); err != nil || string(data) != "1\n" {
		t.Fatalf("old stamp was changed: %q, %v", data, err)
	}
}
