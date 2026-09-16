// Data-schema versioning: <dataDir>/schema holds an integer stamp. The binary
// refuses every other stamp and stamps a fresh, record-free volume at boot.
package store

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// currentSchema is the data layout this binary writes. Schema 3 is the v2
// baseline; its number remains distinct from earlier development layouts so
// stale data can never be mistaken for current data.
//
// A future breaking data-format change bumps this number and ships a forward
// migration with fixture coverage. Never reset or reuse a schema number.
const currentSchema = 3

// ErrSchemaTooNew: the data dir was written by a newer server binary.
var ErrSchemaTooNew = errors.New("data schema is newer than this server — deploy the current server version")

// ErrSchemaTooOld refuses data that predates the v2 baseline. No files are
// migrated or deleted automatically.
var ErrSchemaTooOld = errors.New("data schema predates the v2 baseline — use a fresh data directory")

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
	return writeFileSync(s.schemaPath(), []byte(fmt.Sprintf("%d\n", v)))
}

// schemaGuard reads the stamp and returns ErrSchemaTooNew (with counts) when
// the data was written by a newer binary. The returned int is the stamp.
func (s *Store) schemaGuard() (int, error) {
	cur, err := s.SchemaVersion()
	if err != nil {
		return 0, err
	}
	if cur > currentSchema {
		return cur, fmt.Errorf("%w (data schema %d, this server knows %d)", ErrSchemaTooNew, cur, currentSchema)
	}
	if cur != 0 && cur < currentSchema {
		return cur, fmt.Errorf("%w (data schema %d, this server requires %d)", ErrSchemaTooOld, cur, currentSchema)
	}
	if cur == 0 {
		if _, err := os.Stat(s.schemaPath()); err == nil {
			return 0, fmt.Errorf("%w (data schema 0, this server requires %d)", ErrSchemaTooOld, currentSchema)
		} else if !errors.Is(err, os.ErrNotExist) {
			return 0, err
		}
		hasRecords, err := s.hasUnstampedRecords()
		if err != nil {
			return 0, err
		}
		if hasRecords {
			return 0, fmt.Errorf("%w (existing data has no schema stamp; this server requires %d)", ErrSchemaTooOld, currentSchema)
		}
	}
	return cur, nil
}

// hasUnstampedRecords distinguishes product records from infrastructure state
// that a fresh installer may create before first boot (update staging,
// certificates, domain configuration). Only record-bearing directories make
// a missing stamp unsafe to bless.
func (s *Store) hasUnstampedRecords() (bool, error) {
	for _, name := range []string{"drops", "users"} {
		entries, err := os.ReadDir(filepath.Join(s.dataDir, name))
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return false, err
		}
		if len(entries) != 0 {
			return true, nil
		}
	}
	return false, nil
}

// CheckSchema reports whether THIS binary can load the data as-is, WITHOUT
// modifying the stamp (unlike PrepareSchema). Returns ErrSchemaTooNew when the data
// is newer than this server knows. Used by the `checkschema` pre-flight so a
// downgrade is refused before the running container is replaced.
func (s *Store) CheckSchema() error {
	_, err := s.schemaGuard()
	return err
}

// PrepareSchema validates an existing schema stamp or stamps a fresh data
// directory. It never migrates, deletes, or rewrites existing data.
func (s *Store) PrepareSchema() error {
	cur, err := s.schemaGuard()
	if err != nil {
		return err
	}
	if cur == currentSchema {
		return nil
	}
	// Only a fresh volume (stamp 0) reaches here — schemaGuard already refused
	// any other nonzero stamp. Existing data is never migrated or deleted.
	return s.writeSchema(currentSchema)
}
