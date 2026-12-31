package metadb

import (
	"database/sql"
	"errors"
	"sort"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"
)

// execRaw runs one statement through the database's own write path.
func execRaw(t *testing.T, db *DB, query string, args ...any) {
	t.Helper()
	if err := db.write(func(tx *sql.Tx) error {
		_, err := tx.Exec(query, args...)
		return err
	}); err != nil {
		t.Fatal(err)
	}
}

// markerUser makes a user holding the marker; bound adds a provider labelled
// label and an identity for it.
func markerUser(t *testing.T, db *DB, name string, bound bool) {
	t.Helper()
	mustUser(t, db, name)
	execRaw(t, db, `UPDATE users SET password_hash = ? WHERE username = ?`, ProviderPasswordMarker, name)
	if !bound {
		return
	}
	execRaw(t, db, `INSERT OR IGNORE INTO login_providers(id, kind, label, issuer, default_quota_bytes, created_at)
		VALUES('p1', 'slack', 'Example ID', 'https://example.test', 0, 1)`)
	execRaw(t, db, `INSERT INTO user_identities(provider_id, subject, username, bound_at) VALUES('p1', ?, ?, 1)`, "sub-"+name, name)
}

func median(d []time.Duration) time.Duration {
	sort.Slice(d, func(i, j int) bool { return d[i] < d[j] })
	return d[len(d)/2]
}

func TestTheMarkerAccountTimesLikeAWrongPassword(t *testing.T) {
	defer func(c int) { BcryptCost = c }(BcryptCost)
	BcryptCost = 10
	db := openTest(t)
	markerUser(t, db, "alice", false)
	if _, err := db.Authenticate("alice", "x"); !errors.Is(err, ErrBadCredentials) {
		t.Fatalf("marker account: err = %v, want ErrBadCredentials", err)
	}
	var marker, unknown []time.Duration
	for i := 0; i < 5; i++ {
		start := time.Now()
		db.Authenticate("alice", "x")
		marker = append(marker, time.Since(start))
		start = time.Now()
		db.Authenticate("nobody", "x")
		unknown = append(unknown, time.Since(start))
	}
	if m, u := median(marker), median(unknown); m < u/2 {
		t.Fatalf("marker median %v is under half the unknown-name median %v", m, u)
	}
}

func TestABoundAccountRefusesEveryPasswordPath(t *testing.T) {
	db := openTest(t)
	markerUser(t, db, "alice", false)
	raw, err := db.MintInvite("alice")
	if err != nil {
		t.Fatal(err)
	}
	execRaw(t, db, `INSERT INTO login_providers(id, kind, label, issuer, default_quota_bytes, created_at)
		VALUES('p1', 'slack', 'Example ID', 'https://example.test', 0, 1)`)
	execRaw(t, db, `INSERT INTO user_identities(provider_id, subject, username, bound_at) VALUES('p1', 's', 'alice', 1)`)

	admin := RoleAdmin
	for name, err := range map[string]error{
		"SetPassword":              db.SetPassword("alice", "a-fine-password"),
		"SetPasswordKeepingTokens": db.SetPasswordKeepingTokens("alice", "a-fine-password"),
		"SetPasswordMintingToken": func() error {
			_, e := db.SetPasswordMintingToken("alice", "a-fine-password", "l", time.Now(), nil)
			return e
		}(),
		"MintInvite":      func() error { _, e := db.MintInvite("alice"); return e }(),
		"SpendInvite":     func() error { _, _, e := db.SpendInvite(raw, "l", time.Now()); return e }(),
		"UpdateUser role": func() error { _, e := db.UpdateUser("alice", Settings{Role: &admin}); return e }(),
		"SetPasswordMintingWebSession": func() error {
			_, e := db.SetPasswordMintingWebSession("alice", "a-fine-password", "web", false, time.Now(), time.Now(), nil)
			return e
		}(),
	} {
		var pb *ProviderBoundError
		if !errors.Is(err, ErrProviderBound) || !errors.As(err, &pb) || pb.Label != "Example ID" {
			t.Errorf("%s: err = %v, want ErrProviderBound labelled Example ID", name, err)
		}
	}
	if u, _ := db.User("alice"); !u.SlackOnly() || u.Role != RoleUser {
		t.Fatalf("a refused change moved the account: %+v", u)
	}
}

func TestAnUnboundMarkerAccountTakesAPassword(t *testing.T) {
	db := openTest(t)
	markerUser(t, db, "alice", false)
	if err := db.SetPassword("alice", "a-fine-password"); err != nil {
		t.Fatal(err)
	}
}

func TestPromotionWithAPasswordWorks(t *testing.T) {
	db := openTest(t)
	markerUser(t, db, "alice", true)
	admin, pw := RoleAdmin, "a-fine-password"
	u, err := db.UpdateUser("alice", Settings{Role: &admin, Password: &pw})
	if err != nil {
		t.Fatal(err)
	}
	if u.Role != RoleAdmin || u.SlackOnly() {
		t.Fatalf("promoted account = role %q, marker %v", u.Role, u.SlackOnly())
	}
	if _, err := db.Authenticate("alice", pw); err != nil {
		t.Fatalf("the promoted account does not sign in with its password: %v", err)
	}
}

func TestAPasswordAloneOnABoundAccountIsRefused(t *testing.T) {
	db := openTest(t)
	markerUser(t, db, "alice", true)
	pw := "a-fine-password"
	if _, err := db.UpdateUser("alice", Settings{Password: &pw}); !errors.Is(err, ErrProviderBound) {
		t.Fatalf("err = %v, want ErrProviderBound", err)
	}
}

func TestTheMarkerIsNeverABcryptHash(t *testing.T) {
	if _, err := bcrypt.Cost([]byte(ProviderPasswordMarker)); err == nil {
		t.Fatal("the marker parses as a bcrypt hash")
	}
}

func TestAnUnboundMarkerAccountIsPromotedOnlyWithAPassword(t *testing.T) {
	db := openTest(t)
	markerUser(t, db, "alice", false)
	admin, pw := RoleAdmin, "a-fine-password"
	if _, err := db.UpdateUser("alice", Settings{Role: &admin}); !errors.Is(err, ErrProviderBound) {
		t.Fatalf("role alone: err = %v, want ErrProviderBound", err)
	}
	if u, _ := db.User("alice"); u.Role != RoleUser || !u.SlackOnly() {
		t.Fatalf("a refused promotion moved the account: %+v", u)
	}
	u, err := db.UpdateUser("alice", Settings{Role: &admin, Password: &pw})
	if err != nil || u.Role != RoleAdmin || u.SlackOnly() {
		t.Fatalf("role with a password: %+v, %v", u, err)
	}
}
