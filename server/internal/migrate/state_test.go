package migrate

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadStateMissingFileIsIdle(t *testing.T) {
	st, err := LoadState(filepath.Join(t.TempDir(), "migration.json"))
	if err != nil {
		t.Fatalf("LoadState on a missing file: %v", err)
	}
	if st.Phase != PhaseIdle {
		t.Fatalf("Phase = %q, want %q", st.Phase, PhaseIdle)
	}
	if st.Active() {
		t.Fatal("an idle state must not be Active")
	}
}

func TestSaveLoadStateRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "migration.json")
	want := State{
		Phase: PhaseBulk, DestBaseURL: "https://drop.example.com",
		DestToken: "hd_m_secret", DestServerID: "977cef5092ebdaa5",
		ReadOnly: true, BytesDone: 5, BytesTotal: 10, FilesDone: 1, FilesTotal: 4,
		CurrentShare: "aB3kD9xQm2",
	}
	if err := SaveState(path, want); err != nil {
		t.Fatal(err)
	}
	got, err := LoadState(path)
	if err != nil {
		t.Fatal(err)
	}
	if got.Phase != want.Phase || got.DestBaseURL != want.DestBaseURL ||
		got.DestToken != want.DestToken || got.DestServerID != want.DestServerID ||
		!got.ReadOnly || got.BytesDone != 5 || got.FilesTotal != 4 ||
		got.CurrentShare != want.CurrentShare {
		t.Fatalf("round trip lost fields: %+v", got)
	}
}

// The split-brain guard: a source that crashed mid-cutover must come back
// read-only, or it accepts writes DNS has already routed elsewhere.
func TestReadOnlySurvivesReload(t *testing.T) {
	path := filepath.Join(t.TempDir(), "migration.json")
	if err := SaveState(path, State{Phase: PhaseCutover, ReadOnly: true}); err != nil {
		t.Fatal(err)
	}
	got, err := LoadState(path)
	if err != nil {
		t.Fatal(err)
	}
	if !got.ReadOnly {
		t.Fatal("read-only did not survive a reload — a crashed source would accept writes")
	}
}

func TestLoadStateTornFileIsIdle(t *testing.T) {
	path := filepath.Join(t.TempDir(), "migration.json")
	if err := os.WriteFile(path, []byte(`{"phase":"bulk`), 0o600); err != nil {
		t.Fatal(err)
	}
	st, err := LoadState(path)
	if err != nil {
		t.Fatalf("a torn state file must not be fatal: %v", err)
	}
	if st.Phase != PhaseIdle {
		t.Fatalf("Phase = %q, want %q", st.Phase, PhaseIdle)
	}
}

func TestActiveOnlyDuringStreamWork(t *testing.T) {
	for _, p := range []Phase{PhasePreflight, PhaseSeed, PhaseBulk, PhaseDelta, PhaseCutover} {
		if !(State{Phase: p}).Active() {
			t.Errorf("phase %q should be Active", p)
		}
	}
	for _, p := range []Phase{PhaseIdle, PhaseDone, PhaseFailed, PhaseCancelled} {
		if (State{Phase: p}).Active() {
			t.Errorf("phase %q should not be Active", p)
		}
	}
}

func TestSaveStateIsNotWorldReadable(t *testing.T) {
	// The file holds the destination's session token.
	path := filepath.Join(t.TempDir(), "migration.json")
	if err := SaveState(path, State{Phase: PhaseBulk, DestToken: "hd_m_secret"}); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode = %v, want 0600 — this file holds a bearer token", fi.Mode().Perm())
	}
}

// A converged copy is finished work, not work in flight. Reporting it as Active
// wedges the migration: POST /api/migrate refuses with 409 "already running", so
// neither a further delta pass nor the cutover can ever be started.
func TestCopiedIsNotActive(t *testing.T) {
	if (State{Phase: PhaseCopied}).Active() {
		t.Fatal("PhaseCopied reports as Active")
	}
}
