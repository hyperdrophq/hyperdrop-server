package metadb

import (
	"bytes"
	"testing"
	"time"
)

func TestSlackChecksPersistAndNewerEventsWin(t *testing.T) {
	dir := t.TempDir()
	db, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	p := newProvider(t, db)
	s := ProviderSecrets{ClientSecret: "client", RosterToken: "bot", SlackSigningSecret: "sensitive-signing-secret"}
	if err = db.SetProviderCredentials(p.ID, "app", "Example", "", []LoginTenant{{ID: "T1"}}, s, "", loginNow); err != nil {
		t.Fatal(err)
	}
	var stored []byte
	if err = db.r.QueryRow(`SELECT slack_signing_sealed FROM login_providers WHERE id=?`, p.ID).Scan(&stored); err != nil || len(stored) == 0 || bytes.Contains(stored, []byte(s.SlackSigningSecret)) {
		t.Fatal("signing secret was not sealed")
	}
	bindIdentity(t, db, p.ID, "alice", true)
	if _, err = db.SetProviderEnabled(p.ID, true, nil, loginNow); err != nil {
		t.Fatal(err)
	}
	queue := func(event string, want bool) {
		t.Helper()
		if got, err := db.QueueSlackCheck(p.ID, "sub-alice", event, loginNow, loginNow); err != nil || got != want {
			t.Fatalf("queued %v, want %v: %v", got, want, err)
		}
	}
	next := func() SlackCheck {
		t.Helper()
		c, ok, err := db.NextSlackCheck(loginNow)
		if err != nil || !ok {
			t.Fatalf("expected queued event: %v", err)
		}
		return c
	}
	queue("Ev1", true)
	queue("Ev1", false)
	if err = db.Close(); err != nil {
		t.Fatal(err)
	}
	db, err = Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	c := next()
	queue("Ev2", true)
	if prev, _, err := db.FinishSlackCheck(c, loginNow, loginNow, "deactivated", true); err != nil || prev.Username != "" {
		t.Fatal("superseded work applied")
	}
	c = next()
	if c.Event != "Ev2" {
		t.Fatal("lost newer event")
	}
	later := loginNow.Add(time.Minute)
	if err := db.RecordCheck(p.ID, c.Subject, "member", false, later); err != nil {
		t.Fatal(err)
	}
	if prev, _, err := db.FinishSlackCheck(c, loginNow, loginNow, "deactivated", true); err != nil || prev.Username != "" {
		t.Fatal("overrode newer sign-in")
	}
	queue("Ev2", false)
	if _, ok, err := db.NextSlackCheck(later); err != nil || ok {
		t.Fatal("finished work remained")
	}
	if _, err = db.ClearProviderCredentials(p.ID, later); err != nil {
		t.Fatal(err)
	}
	if got, err := db.ProviderSecrets(p.ID); err != nil || got.SlackSigningSecret != "" {
		t.Fatal("key retained after removal")
	}
	queue("Ev3", false)
}
