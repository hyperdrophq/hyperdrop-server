// Data-schema versioning: <dataDir>/schema holds an integer stamp. There is one
// schema (see currentSchema); the binary refuses any other nonzero stamp and stamps a fresh volume at boot.
package store

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// currentSchema is the data layout this binary writes. HyperDrop has never
// been released, so there is exactly ONE schema and no history to carry: every
// earlier numbering was development churn and is gone. The stamp exists purely
// to prevent older or newer layouts from being interpreted as this one.
//
// Bump it on a breaking data-format change. From the first release onward a bump
// also owes a forward migration;
// until then, a dev volume that can't be read is simply wiped.
const currentSchema = 3

// ErrSchemaTooNew: the data dir was written by a newer server binary.
var ErrSchemaTooNew = errors.New("data schema is newer than this server — deploy the current server version")

// ErrSchemaTooOld refuses pre-release data using the previous naming contract.
// No files are migrated or deleted automatically.
var ErrSchemaTooOld = errors.New("data schema predates the Catch naming contract — use a fresh data directory")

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
	return cur, nil
}

// CheckSchema reports whether THIS binary can load the data as-is, WITHOUT
// modifying the stamp (unlike Migrate). Returns ErrSchemaTooNew when the data
// is newer than this server knows. Used by the `checkschema` pre-flight so a
// downgrade is refused before the running container is replaced.
func (s *Store) CheckSchema() error {
	_, err := s.schemaGuard()
	return err
}

// Migrate stamps the data dir at the current schema. Call before serving;
// on error the server must not start.
func (s *Store) Migrate() error {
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
