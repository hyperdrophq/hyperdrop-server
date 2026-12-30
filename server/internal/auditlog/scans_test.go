package auditlog

import (
	"database/sql"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"hyperdrop/server/internal/sqlscan"
)

// statements records every statement the package's tests run on audit.db.
// The writer's loop, its cycle and the call that asks for a cycle only call
// the steps that run them.
var statements = sqlscan.Record("hyperdrop/server/internal/auditlog",
	sqlscan.Roles{Loops: []string{"(*Log).run", "(*Log).cycle", "(*Log).FlushNow"}})

// acceptedScans is every whole-table read the package runs on purpose: the
// log grows by an entry for every sign-in, change and download, so a
// statement that reads it from end to end is here with the reason it is
// right, and TestMain fails on any other and on an entry no statement needs
// any more. A filter that should not read the log whole gets an index.
var acceptedScans = sqlscan.Accepted{
	Small: map[string]string{
		"state": "a row for each thing the log keeps about itself",
	},
	Scans: map[[2]string]string{
		{"(*Store).Query", "events"}:   "walks the entries newest first up to the page's limit; a filter with no index of its own (part of a share's name, a date window on a file whose order record is owed) is held to each entry on the way",
		{"(*Log).countOwed", "events"}: "the writer counts a file that has no count row, once",
		{"(*Store).Stats", "events"}:   "counts a file's entries directly; the server reads the count row",
	},
}

func TestMain(m *testing.M) {
	driverName = statements.Name
	code := m.Run()
	if code == 0 {
		code = checkScans()
	}
	os.Exit(code)
}

// checkScans holds what the tests ran to acceptedScans, on a new file,
// whose plans are the ones SQLite picks with no statistics to go by: the
// log never gathers any.
func checkScans() int {
	dir, err := os.MkdirTemp("", "auditlog-scans")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	defer os.RemoveAll(dir)
	s, err := Open(dir)
	if err == nil {
		err = s.Close()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	raw, err := sql.Open("sqlite", filepath.Join(dir, FileName))
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	defer raw.Close()
	problems := statements.Check(raw, acceptedScans, wholeRun())
	if len(problems) == 0 {
		return 0
	}
	fmt.Fprintf(os.Stderr, "--- FAIL: whole-table reads (acceptedScans, scans_test.go)\n%s\nFAIL\n", strings.Join(problems, "\n"))
	return 1
}

// wholeRun reports whether every test of the package ran, which is when a
// statement the list accepts and none ran is known to be gone.
func wholeRun() bool {
	for _, name := range []string{"test.run", "test.skip", "test.fuzz", "test.bench", "test.list"} {
		if f := flag.Lookup(name); f != nil && f.Value.String() != "" {
			return false
		}
	}
	return !testing.Short()
}
