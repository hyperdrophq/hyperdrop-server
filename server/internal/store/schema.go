// Data-schema versioning: <dataDir>/schema holds an integer stamp; the
// binary embeds the full ordered migration chain and applies missing steps
// one at a time on startup, re-stamping after each. Data stamped NEWER than
// the chain refuses to load (downgrade protection).
package store

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// ErrSchemaTooNew: the data dir was written by a newer server binary.
var ErrSchemaTooNew = errors.New("data schema is newer than this server — deploy the current server version")

type migration struct {
	to   int    // schema version this step produces
	name string // for logs
	run  func(*Store) error
}

// migrations is the full ordered chain; append-only, one entry per schema
// bump. A server N versions behind still migrates step by step.
var migrations = []migration{
	{to: 1, name: "blob-dedup", run: func(s *Store) error { _, err := s.MigrateBlobs(); return err }},
	{to: 2, name: "mime-backfill", run: func(s *Store) error { _, err := s.MigrateMimes(); return err }},
}

func (s *Store) schemaPath() string { return filepath.Join(s.dataDir, "schema") }

// SchemaVersion reads the stamp; a missing file is version 0 (pre-schema
// data or a brand-new data dir).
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

// Migrate brings the data dir up to the latest schema, one step at a time.
// Call before serving; on error the server must not start.
func (s *Store) Migrate() error {
	cur, err := s.SchemaVersion()
	if err != nil {
		return err
	}
	latest := 0
	if len(migrations) > 0 {
		latest = migrations[len(migrations)-1].to
	}
	if cur > latest {
		return fmt.Errorf("%w (data schema %d, this server knows %d)", ErrSchemaTooNew, cur, latest)
	}
	for _, m := range migrations {
		if m.to <= cur {
			continue
		}
		if err := m.run(s); err != nil {
			return fmt.Errorf("migration %d (%s): %w", m.to, m.name, err)
		}
		if err := s.writeSchema(m.to); err != nil {
			return fmt.Errorf("stamping schema %d: %w", m.to, err)
		}
		cur = m.to
	}
	return nil
}
