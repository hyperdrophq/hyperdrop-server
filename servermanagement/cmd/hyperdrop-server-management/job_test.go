package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"hyperdrop/servermanagement/jobs"
)

// writeJobRecord writes a job record file directly, the way jobs.Job.Serve
// would, so a test can drive runJob without a real job or server.
func writeJobRecord(t *testing.T, configDir string, r jobs.Record) {
	t.Helper()
	dir := filepath.Join(configDir, "jobs")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, r.ID+".json"), data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestRunJobDoesNothingForAnUnknownID(t *testing.T) {
	dir := t.TempDir()
	dialed, opened := false, false
	runJob(dir, "0000000000000000", false,
		func(int) bool { dialed = true; return true },
		func(bool, string, string) error { opened = true; return nil })
	if dialed || opened {
		t.Fatal("runJob acted on a job with no record")
	}
}

func TestRunJobDoesNothingWhenThePortDoesNotAnswer(t *testing.T) {
	dir := t.TempDir()
	writeJobRecord(t, dir, jobs.Record{ID: "1111111111111111", Port: 4001, Token: "tok"})
	opened := false
	runJob(dir, "1111111111111111", false,
		func(port int) bool { return false },
		func(bool, string, string) error { opened = true; return nil })
	if opened {
		t.Fatal("runJob opened a window for a port that does not answer")
	}
}

func TestRunJobOpensTheWindowForAnAnsweringPort(t *testing.T) {
	dir := t.TempDir()
	writeJobRecord(t, dir, jobs.Record{ID: "2222222222222222", Port: 4002, Token: "tok2"})
	var gotPreferBrowser bool
	var gotURL, gotTitle string
	runJob(dir, "2222222222222222", true,
		func(port int) bool {
			if port != 4002 {
				t.Fatalf("dial asked about port %d, want 4002", port)
			}
			return true
		},
		func(preferBrowser bool, u, title string) error {
			gotPreferBrowser, gotURL, gotTitle = preferBrowser, u, title
			return nil
		})
	if !gotPreferBrowser {
		t.Fatal("runJob did not carry preferBrowser through to open")
	}
	if want := "http://127.0.0.1:4002/#t=tok2"; gotURL != want {
		t.Fatalf("opened %q, want %q", gotURL, want)
	}
	if gotTitle != jobWindowTitle {
		t.Fatalf("title %q, want %q", gotTitle, jobWindowTitle)
	}
}
