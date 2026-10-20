package metadb

import (
	"database/sql"
	"testing"
)

// setViaToken records that token via approved token id.
func setViaToken(t *testing.T, db *DB, id, via string) {
	t.Helper()
	err := db.write(func(tx *sql.Tx) error {
		_, err := tx.Exec(`UPDATE tokens SET via_token = ? WHERE id = ?`, nullIfEmpty(via), id)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
}

func viaTokenPair(t *testing.T) (db *DB, a, b Token) {
	t.Helper()
	db = openTest(t)
	if _, err := db.CreateUser("alice", "pw-alice", RoleUser, Settings{}); err != nil {
		t.Fatal(err)
	}
	for _, label := range []string{"desktop", "phone"} {
		if _, err := db.MintToken("alice", label); err != nil {
			t.Fatal(err)
		}
	}
	u, err := db.User("alice")
	if err != nil || len(u.Tokens) != 2 {
		t.Fatalf("tokens: %+v, %v", u.Tokens, err)
	}
	a, b = u.Tokens[0], u.Tokens[1]
	if a.Label != "desktop" {
		a, b = b, a
	}
	setViaToken(t, db, b.ID, a.ID)
	return db, a, b
}

func tokenByLabel(t *testing.T, db *DB, label string) Token {
	t.Helper()
	u, err := db.User("alice")
	if err != nil {
		t.Fatal(err)
	}
	for _, tok := range u.Tokens {
		if tok.Label == label {
			return tok
		}
	}
	t.Fatalf("no token %q in %+v", label, u.Tokens)
	return Token{}
}

func TestTheViaTokenSurvivesAnExportAndImport(t *testing.T) {
	db, a, _ := viaTokenPair(t)
	if got := tokenByLabel(t, db, "phone").ViaToken; got != a.ID {
		t.Fatalf("ViaToken = %q, want %q", got, a.ID)
	}
	recs, err := db.ExportUsers()
	if err != nil {
		t.Fatal(err)
	}
	if err := db.ImportUsers(recs); err != nil {
		t.Fatal(err)
	}
	if got := tokenByLabel(t, db, "phone").ViaToken; got != a.ID {
		t.Fatalf("after import ViaToken = %q, want %q", got, a.ID)
	}
}

func TestRevokingATokenNullsTheTokensItApproved(t *testing.T) {
	db, a, _ := viaTokenPair(t)
	if err := db.RevokeToken("alice", a.ID); err != nil {
		t.Fatal(err)
	}
	if got := tokenByLabel(t, db, "phone").ViaToken; got != "" {
		t.Fatalf("ViaToken = %q after the approver was revoked", got)
	}
}
