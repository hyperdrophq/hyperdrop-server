package migrate

import (
	"path/filepath"
	"testing"
)

func newSessions(t *testing.T) *SessionStore {
	t.Helper()
	return NewSessionStore(filepath.Join(t.TempDir(), "migrate-session.json"))
}

func TestOpenSessionMintsAToken(t *testing.T) {
	ss := newSessions(t)
	if _, ok := ss.Current(); ok {
		t.Fatal("a fresh store already has a session")
	}
	s, err := ss.Open("srcserverid01", 1000, 3)
	if err != nil {
		t.Fatal(err)
	}
	if len(s.Token) < 32 {
		t.Fatalf("token %q is too short to be unguessable", s.Token)
	}
	if !ss.Valid(s.Token) {
		t.Fatal("the minted token is not valid")
	}
	if ss.Valid("") || ss.Valid("wrong") {
		t.Fatal("an unrelated token was accepted")
	}
}

// Re-opening for the SAME source must reuse the session, or a source that
// restarted mid-migration could not authenticate to finish its own work.
func TestReopenSameSourceKeepsToken(t *testing.T) {
	ss := newSessions(t)
	first, err := ss.Open("srcserverid01", 1000, 3)
	if err != nil {
		t.Fatal(err)
	}
	again, err := ss.Open("srcserverid01", 2000, 5)
	if err != nil {
		t.Fatal(err)
	}
	if again.Token != first.Token {
		t.Fatal("re-opening for the same source minted a new token")
	}
	if again.BytesExpected != 2000 || again.SharesExpected != 5 {
		t.Fatalf("totals not refreshed: %+v", again)
	}
}

func TestOpenRefusesASecondSource(t *testing.T) {
	ss := newSessions(t)
	if _, err := ss.Open("srcserverid01", 1, 1); err != nil {
		t.Fatal(err)
	}
	if _, err := ss.Open("otherserver9", 1, 1); err == nil {
		t.Fatal("a second, different source was allowed to open a session")
	}
}

func TestSessionSurvivesReload(t *testing.T) {
	path := filepath.Join(t.TempDir(), "migrate-session.json")
	first, err := NewSessionStore(path).Open("srcserverid01", 1, 1)
	if err != nil {
		t.Fatal(err)
	}
	if !NewSessionStore(path).Valid(first.Token) {
		t.Fatal("session did not survive a destination restart")
	}
}

func TestCloseEndsTheSession(t *testing.T) {
	ss := newSessions(t)
	s, err := ss.Open("srcserverid01", 1, 1)
	if err != nil {
		t.Fatal(err)
	}
	if err := ss.Close(); err != nil {
		t.Fatal(err)
	}
	if ss.Valid(s.Token) {
		t.Fatal("the token still works after Close")
	}
	if _, ok := ss.Current(); ok {
		t.Fatal("a session remains after Close")
	}
}
