package store

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func TestPrepareSchemaStampsFreshDir(t *testing.T) {
	s, _ := New(t.TempDir())
	if err := s.PrepareSchema(); err != nil {
		t.Fatal(err)
	}
	v, err := s.SchemaVersion()
	if err != nil || v != currentSchema {
		t.Fatalf("schema = %d err %v, want %d", v, err, currentSchema)
	}
	// Idempotent: second run is a no-op.
	if err := s.PrepareSchema(); err != nil {
		t.Fatal(err)
	}
}

func TestPrepareSchemaRefusesZeroStamp(t *testing.T) {
	dir := t.TempDir()
	s, _ := New(dir)
	os.WriteFile(filepath.Join(dir, "schema"), []byte("0\n"), 0o644)
	if err := s.PrepareSchema(); !errors.Is(err, ErrSchemaTooOld) {
		t.Fatalf("err = %v, want ErrSchemaTooOld", err)
	}
	if v, _ := s.SchemaVersion(); v != 0 {
		t.Fatalf("schema = %d, want unchanged zero stamp", v)
	}
}

func TestPrepareSchemaRefusesNewerSchema(t *testing.T) {
	dir := t.TempDir()
	s, _ := New(dir)
	os.WriteFile(filepath.Join(dir, "schema"), []byte(fmt.Sprintf("%d\n", currentSchema+5)), 0o644)
	err := s.PrepareSchema()
	if !errors.Is(err, ErrSchemaTooNew) {
		t.Fatalf("err = %v, want ErrSchemaTooNew", err)
	}
}

func TestPrepareSchemaRejectsCorruptStamp(t *testing.T) {
	dir := t.TempDir()
	s, _ := New(dir)
	os.WriteFile(filepath.Join(dir, "schema"), []byte("not-a-number\n"), 0o644)
	if err := s.PrepareSchema(); err == nil {
		t.Fatal("corrupt stamp must refuse to load")
	}
}

func TestPrepareSchemaRefusesUnstampedExistingData(t *testing.T) {
	dir := t.TempDir()
	s, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}
	oldRecord := filepath.Join(dir, "drops", "old-record")
	if err := os.Mkdir(oldRecord, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, check := range []func() error{s.CheckSchema, s.PrepareSchema} {
		if err := check(); !errors.Is(err, ErrSchemaTooOld) {
			t.Fatalf("err = %v, want ErrSchemaTooOld", err)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "schema")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("refusal wrote a schema stamp: %v", err)
	}
}

func TestPrepareSchemaAcceptsFreshProvisioningInfrastructure(t *testing.T) {
	dir := t.TempDir()
	s, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"update", "certmagic"} {
		if err := os.Mkdir(filepath.Join(dir, name), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "domain"), []byte("drop.example.com\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := s.PrepareSchema(); err != nil {
		t.Fatalf("fresh provisioned volume: %v", err)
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
	if err := s.CheckSchema(); !errors.Is(err, ErrSchemaTooOld) {
		t.Fatalf("err = %v, want ErrSchemaTooOld", err)
	}
	// Unlike PrepareSchema, CheckSchema must NOT bump the stamp.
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
	if err := os.WriteFile(stamp, []byte("2\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, check := range []func() error{s.CheckSchema, s.PrepareSchema} {
		if err := check(); err == nil {
			t.Fatal("the old naming schema must be refused, not silently opened or restamped")
		}
	}
	if data, err := os.ReadFile(stamp); err != nil || string(data) != "2\n" {
		t.Fatalf("old stamp was changed: %q, %v", data, err)
	}
}
