package metadb

import (
	"errors"
	"testing"
	"time"
)

// passwordAgent mints name an agent connection by its password at now,
// collected unless pending, and answers its raw value.
func passwordAgent(t *testing.T, db *DB, name string, now time.Time, pending bool) string {
	t.Helper()
	u, err := db.User(name)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := db.MintAgentConnectionIfPasswordIs(name, "AI app · Claude (claude.ai)", u.PasswordHash, "", now, now.Add(2*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if !pending {
		if err := db.ConfirmAgentConnection(raw, now); err != nil {
			t.Fatal(err)
		}
	}
	return raw
}

// agentRow is the account's agent connection whose value is raw, as the
// device list reads it.
func agentRow(t *testing.T, db *DB, name, raw string) Token {
	t.Helper()
	u, err := db.User(name)
	if err != nil {
		t.Fatal(err)
	}
	return tokenNamedIn(t, u, AgentTokenHash(raw))
}

func TestAnAgentConnectionCallsNothingUntilCollected(t *testing.T) {
	db := openTest(t)
	mustUser(t, db, "alice")
	t0 := time.Now()
	raw := passwordAgent(t, db, "alice", t0, true)
	if _, _, err := db.UserByAgentToken(raw, t0); !errors.Is(err, ErrBadCredentials) {
		t.Fatalf("a pending connection resolves: %v", err)
	}
	tok := agentRow(t, db, "alice", raw)
	if tok.Kind != TokenKindAgent || tok.IdleUntil.IsZero() || !tok.ExpiresAt.IsZero() || tok.Ended(t0) || !tok.Ended(tok.IdleUntil) {
		t.Fatalf("the pending row: %+v", tok)
	}
	if err := db.ConfirmAgentConnection(raw, t0.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if u, got, err := db.UserByAgentToken(raw, t0.Add(time.Hour)); err != nil || u.Username != "alice" || got.Kind != TokenKindAgent {
		t.Fatalf("the collected connection = %q %+v %v", u.Username, got, err)
	}
	if tok := agentRow(t, db, "alice", raw); !tok.IdleUntil.IsZero() || tok.Ended(t0.Add(365*24*time.Hour)) || tok.RenewAt != nil {
		t.Fatalf("the collected row: %+v", tok)
	}

	late := passwordAgent(t, db, "alice", t0, true)
	if err := db.ConfirmAgentConnection(late, t0.Add(2*time.Minute)); !errors.Is(err, ErrBadCredentials) {
		t.Fatalf("a connection collected at its deadline = %v, want ErrBadCredentials", err)
	}
	n, err := db.PruneAgentConnections(t0.Add(2 * time.Minute))
	if err != nil || n != 1 {
		t.Fatalf("prune = %d %v, want the one never collected", n, err)
	}
	if _, _, err := db.UserByAgentToken(raw, t0.Add(time.Hour)); err != nil {
		t.Fatalf("the prune took the collected connection: %v", err)
	}
	if _, err := db.UserByToken(raw, ClientInfo{}); !errors.Is(err, ErrBadCredentials) {
		t.Fatalf("the bearer lookup accepts an agent connection: %v", err)
	}
}

func TestAnAgentConnectionEndsNoLaterThanItsApprover(t *testing.T) {
	db, p := readyLogin(t)
	t0 := loginNow
	_, phone := limitedDevice(t, db, p, "Anna's iPhone", true, t0)
	end := t0.Add(LimitedDeviceFor)

	at := t0.Add(24 * time.Hour)
	_, raw, _, approver, err := db.MintAgentConnectionApprovedBy("anna", phone, "AI app · Claude (claude.ai)", at, at.Add(2*time.Minute))
	if err != nil || approver != "Anna's iPhone" {
		t.Fatalf("approve = %q %v", approver, err)
	}
	if err := db.ConfirmAgentConnection(raw, at); err != nil {
		t.Fatal(err)
	}
	tok := agentRow(t, db, "anna", raw)
	wantRenewAt(t, "an AI app the limited phone allowed", tok, &end)
	if tok.ViaToken != phone || tok.SignInMethod != SignInMethodApproved {
		t.Fatalf("the allowed row: %+v", tok)
	}
	if _, _, err := db.UserByAgentToken(raw, end.Add(-time.Second)); err != nil {
		t.Fatalf("before the end: %v", err)
	}
	if _, _, err := db.UserByAgentToken(raw, end); !errors.Is(err, ErrBadCredentials) {
		t.Fatalf("at the end = %v, want ErrBadCredentials", err)
	}
	if n, err := db.PruneAgentConnections(end); err != nil || n != 1 {
		t.Fatalf("prune at the end = %d %v", n, err)
	}
	if _, _, _, _, err := db.MintAgentConnectionApprovedBy("anna", phone, "AI app", end, end.Add(time.Minute)); !errors.Is(err, ErrNoSuchToken) {
		t.Fatalf("an AI app allowed at the phone's end = %v, want ErrNoSuchToken", err)
	}

	_, open := limitedDevice(t, db, p, "Anna's Mac", false, t0)
	_, raw, _, _, err = db.MintAgentConnectionApprovedBy("anna", open, "AI app", t0, t0.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	wantRenewAt(t, "an AI app an unlimited device allowed", agentRow(t, db, "anna", raw), nil)
}

func TestABindLimitsTheAccountsAgentConnections(t *testing.T) {
	db, p := readyLogin(t)
	t0 := loginNow
	t1 := t0.Add(2 * time.Hour)
	mustUser(t, db, "carl")
	raw := passwordAgent(t, db, "carl", t0, false)
	if err := db.BindIdentity(Identity{ProviderID: p.ID, Subject: "U2", Username: "carl"}, true, limitedIf(true), t1); err != nil {
		t.Fatal(err)
	}
	end := t1.Add(LimitedDeviceFor)
	wantRenewAt(t, "an AI app's connection after a limiting bind", agentRow(t, db, "carl", raw), &end)
}

// Turning AI apps off deletes every connection in the transaction that
// stores the switch, and while it is off nothing mints or collects one.
func TestTurningAgentsOffIsOneTransactionAndHoldsEveryMint(t *testing.T) {
	db := openTest(t)
	mustUser(t, db, "alice")
	t0 := time.Now()
	passwordAgent(t, db, "alice", t0, false)
	pending := passwordAgent(t, db, "alice", t0, true)
	if n, err := db.TurnAgentsOff(); err != nil || n != 2 {
		t.Fatalf("TurnAgentsOff = %d, %v", n, err)
	}
	if v, ok, err := db.Setting(AgentSwitchSetting); err != nil || !ok || v != "off" {
		t.Fatalf("the switch reads %q %v %v", v, ok, err)
	}
	if err := db.ConfirmAgentConnection(pending, t0); !errors.Is(err, ErrAgentsOff) {
		t.Fatalf("a collect while off = %v", err)
	}
	u, _ := db.User("alice")
	if _, err := db.MintAgentConnectionIfPasswordIs("alice", "AI app", u.PasswordHash, "", t0, t0.Add(time.Minute)); !errors.Is(err, ErrAgentsOff) {
		t.Fatalf("a mint while off = %v", err)
	}
	if err := db.DeleteSetting(AgentSwitchSetting); err != nil {
		t.Fatal(err)
	}
	passwordAgent(t, db, "alice", t0, false)
}
