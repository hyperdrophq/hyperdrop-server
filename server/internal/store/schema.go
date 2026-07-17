// Data-schema versioning: <dataDir>/schema holds an integer stamp. The
// binary refuses to load data stamped NEWER than the schema it knows
// (downgrade protection); anything else is stamped up to current at boot.
package store

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// currentSchema is the data layout this binary writes: content-addressed
// blobs + per-file recorded MIME (2), plus share editing state — pending
// actions, password generation, share kind (3). (The number is not 1
// because pre-release dev servers already stamped 2; the value only ever
// compares, never resets.)
const currentSchema = 3

// ErrSchemaTooNew: the data dir was written by a newer server binary.
var ErrSchemaTooNew = errors.New("data schema is newer than this server — deploy the current server version")

func (s *Store) schemaPath() string { return filepath.Join(s.dataDir, "schema") }

// SchemaVersion reads the stamp; a missing file is version 0 (a brand-new
// data dir).
func (s *Store) SchemaVersion() (int, error) {
	data, err := os.ReadFile(s.schemaPath())
	if errors.Is(err, os.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	v, err := strconv.Atoi(strings.TrimSpace(string(data)))
	if err != nil || v < 0 {
		return 0, fmt.Errorf("corrupt schema stamp %q", strings.TrimSpace(string(data)))
	}
	return v, nil
}

func (s *Store) writeSchema(v int) error {
	tmp := s.schemaPath() + ".tmp"
	if err := os.WriteFile(tmp, []byte(fmt.Sprintf("%d\n", v)), 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, s.schemaPath())
}

// Migrate stamps the data dir at the current schema. Call before serving;
// on error the server must not start.
func (s *Store) Migrate() error {
	cur, err := s.SchemaVersion()
	if err != nil {
		return err
	}
	if cur > currentSchema {
		return fmt.Errorf("%w (data schema %d, this server knows %d)", ErrSchemaTooNew, cur, currentSchema)
	}
	if cur == currentSchema {
		return nil
	}
	return s.writeSchema(currentSchema)
}
