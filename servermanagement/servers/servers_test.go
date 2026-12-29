package servers

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestLoadMissingIsEmpty(t *testing.T) {
	s := Store{Path: filepath.Join(t.TempDir(), "servers.json")}
	rows, err := s.Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if len(rows) != 0 {
		t.Fatalf("want no rows, got %v", rows)
	}
}

func TestUpdateRoundTripsAndKeepsNoSecretFields(t *testing.T) {
	s := Store{Path: filepath.Join(t.TempDir(), "servers.json")}
	row := Row{
		Host:  "203.0.113.10",
		Port:  22,
		User:  "root",
		Auth:  "password",
		State: "installed",
		Since: time.Now().UTC(),
	}
	err := s.Update(func(rows []Row) ([]Row, error) {
		return Upsert(rows, row), nil
	})
	if err != nil {
		t.Fatalf("Update: %v", err)
	}

	rows, err := s.Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if len(rows) != 1 || rows[0].Host != row.Host || rows[0].Auth != "password" {
		t.Fatalf("unexpected rows: %+v", rows)
	}
	if rows[0].ID == "" {
		t.Fatalf("want a fresh ID, got empty")
	}

	raw, err := os.ReadFile(s.Path)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	text := string(raw)
	for _, forbidden := range []string{`"password"`, `token`, `joinCode`} {
		// The auth value "password" itself is allowed; only the JSON KEY
		// "password" (quoted, as a field name) must never appear.
		if forbidden == `"password"` {
			if strings.Contains(text, `"password":`) || strings.Contains(text, `"password" :`) {
				t.Fatalf("file must not contain a password field: %s", text)
			}
			continue
		}
		if strings.Contains(text, forbidden) {
			t.Fatalf("file must not contain %q: %s", forbidden, text)
		}
	}
}

func TestLoadRefusesAnUnreadableFile(t *testing.T) {
	cases := []struct {
		name    string
		content string
	}{
		{"garbage", "not json at all {{{"},
		{"wrong version", `{"version":2}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "servers.json")
			if err := os.WriteFile(path, []byte(tc.content), 0o600); err != nil {
				t.Fatalf("WriteFile: %v", err)
			}
			s := Store{Path: path}
			_, err := s.Load()
			if err == nil {
				t.Fatalf("want an error")
			}
			if !strings.Contains(err.Error(), path) {
				t.Fatalf("error must name the path %q: %v", path, err)
			}
			after, readErr := os.ReadFile(path)
			if readErr != nil {
				t.Fatalf("ReadFile after: %v", readErr)
			}
			if string(after) != tc.content {
				t.Fatalf("file must be unchanged, got %q", after)
			}
		})
	}
}

func TestUpsertReplacesByHostAndPort(t *testing.T) {
	first := Row{Host: "10.0.0.1", Port: 22, User: "root", Auth: "key", State: "installed", Since: time.Now()}
	rows := Upsert(nil, first)
	if len(rows) != 1 {
		t.Fatalf("want 1 row, got %d", len(rows))
	}
	id := rows[0].ID
	if id == "" {
		t.Fatalf("want a fresh ID")
	}

	updated := Row{Host: "10.0.0.1", Port: 22, User: "admin", Auth: "agent", State: "added", Since: time.Now()}
	rows = Upsert(rows, updated)
	if len(rows) != 1 {
		t.Fatalf("want still 1 row after replace, got %d", len(rows))
	}
	if rows[0].User != "admin" || rows[0].State != "added" {
		t.Fatalf("row was not replaced: %+v", rows[0])
	}
	if rows[0].ID != id {
		t.Fatalf("replace must keep the existing ID, want %q got %q", id, rows[0].ID)
	}

	other := Row{Host: "10.0.0.2", Port: 22, User: "root", Auth: "key", State: "installed", Since: time.Now()}
	rows = Upsert(rows, other)
	if len(rows) != 2 {
		t.Fatalf("want 2 rows after append, got %d", len(rows))
	}
	if rows[1].ID == "" || rows[1].ID == id {
		t.Fatalf("appended row wants its own fresh ID, got %q", rows[1].ID)
	}
}

func TestRemove(t *testing.T) {
	rows := Upsert(nil, Row{Host: "a", Port: 22})
	rows = Upsert(rows, Row{Host: "b", Port: 2222})
	rows = Remove(rows, "a", 22)
	if len(rows) != 1 || rows[0].Host != "b" {
		t.Fatalf("unexpected rows after remove: %+v", rows)
	}
	rows = Remove(rows, "nonexistent", 22)
	if len(rows) != 1 {
		t.Fatalf("removing a missing row must be a no-op, got %+v", rows)
	}
}

func TestFindByIDHostAndHostPort(t *testing.T) {
	rows := Upsert(nil, Row{Host: "example.com", Port: 22})
	rows = Upsert(rows, Row{Host: "example.com", Port: 2222})
	id := rows[1].ID

	if row, ok := Find(rows, id); !ok || row.Port != 2222 {
		t.Fatalf("Find by ID failed: %+v ok=%v", row, ok)
	}
	if row, ok := Find(rows, "example.com"); !ok || row.Port != 22 {
		t.Fatalf("Find by bare host (port 22) failed: %+v ok=%v", row, ok)
	}
	if row, ok := Find(rows, "example.com:2222"); !ok || row.Port != 2222 {
		t.Fatalf("Find by host:port failed: %+v ok=%v", row, ok)
	}
	if _, ok := Find(rows, "nope"); ok {
		t.Fatalf("Find must miss an absent key")
	}
}

func TestConcurrentWritersKeepBothRows(t *testing.T) {
	s := Store{Path: filepath.Join(t.TempDir(), "servers.json")}
	const n = 20
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			host := "host-" + string(rune('a'+i))
			err := s.Update(func(rows []Row) ([]Row, error) {
				return Upsert(rows, Row{Host: host, Port: 22, State: "installed", Since: time.Now()}), nil
			})
			if err != nil {
				t.Errorf("Update: %v", err)
			}
		}(i)
	}
	wg.Wait()

	rows, err := s.Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if len(rows) != n {
		t.Fatalf("want %d rows, got %d: %+v", n, len(rows), rows)
	}
}

func TestFileModeIs0600(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("file mode bits are not meaningful on windows")
	}
	s := Store{Path: filepath.Join(t.TempDir(), "servers.json")}
	err := s.Update(func(rows []Row) ([]Row, error) {
		return Upsert(rows, Row{Host: "a", Port: 22}), nil
	})
	if err != nil {
		t.Fatalf("Update: %v", err)
	}
	info, err := os.Stat(s.Path)
	if err != nil {
		t.Fatalf("Stat: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("want mode 0600, got %v", info.Mode().Perm())
	}
}

func TestLockFileRefusesASecondHolderUntilReleased(t *testing.T) {
	path := filepath.Join(t.TempDir(), "x.lock")
	unlock, err := LockFile(path, 0)
	if err != nil {
		t.Fatalf("LockFile: %v", err)
	}
	if _, err := LockFile(path, 0); !errors.Is(err, ErrLockHeld) {
		t.Fatalf("second LockFile: want ErrLockHeld, got %v", err)
	}
	unlock()
	again, err := LockFile(path, 0)
	if err != nil {
		t.Fatalf("LockFile after release: %v", err)
	}
	again()
}

// Shared holders coexist and keep an exclusive holder out until the last
// one lets go; an exclusive holder keeps a shared one out.
func TestLockSharedCoexistsAndExcludesLockFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "busy.lock")
	one, err := LockShared(path, 0)
	if err != nil {
		t.Fatalf("LockShared: %v", err)
	}
	two, err := LockShared(path, 0)
	if err != nil {
		t.Fatalf("second LockShared: %v", err)
	}
	if _, err := LockFile(path, 0); !errors.Is(err, ErrLockHeld) {
		t.Fatalf("LockFile beside two shared holders: want ErrLockHeld, got %v", err)
	}
	one()
	if _, err := LockFile(path, 0); !errors.Is(err, ErrLockHeld) {
		t.Fatalf("LockFile beside one shared holder: want ErrLockHeld, got %v", err)
	}
	two()
	excl, err := LockFile(path, 0)
	if err != nil {
		t.Fatalf("LockFile once the shared holders let go: %v", err)
	}
	if _, err := LockShared(path, 0); !errors.Is(err, ErrLockHeld) {
		t.Fatalf("LockShared beside an exclusive holder: want ErrLockHeld, got %v", err)
	}
	excl()
}
