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

// currentSchema is the data layout this binary writes. The stamp exists
// for downgrade protection (a newer stamp refuses to start); bump it on
// breaking data-format changes.
//
// 2 (v1.6): per-user accounts — <data>/users/, owner field on share metas,
// admin bootstrapped from HYPERDROP_ADMIN_PASSWORD (HYPERDROP_TOKEN gone).
const currentSchema = 2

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
	return s.writeSchema(currentSchema)
}
