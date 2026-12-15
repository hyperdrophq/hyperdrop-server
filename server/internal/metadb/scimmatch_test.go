package metadb

import (
	"errors"
	"reflect"
	"testing"
)

// The SCIM match of a login's live details never changes while a SCIM token
// exists: each write that could change it refuses inside its own
// transaction.

// externalIDPending is samlPending matched by the externalId.
func externalIDPending() PendingCredentials {
	p := samlPending()
	p.Settings.SCIMMatch = ""
	return p
}

// setTokenUnchecked stores a SCIM token for the login id without
// SetSCIMToken's check: a token beside waiting details whose SCIM match
// differs from the live one, which SetSCIMToken itself refuses.
func setTokenUnchecked(t *testing.T, db *DB, id string) {
	t.Helper()
	if _, err := db.w.Exec(`UPDATE login_providers SET scim_token_hash = 'hash-x', scim_token_at = 1 WHERE id = ?`, id); err != nil {
		t.Fatal(err)
	}
}

// tokenHash answers the login id's stored SCIM token hash, "" for none.
func tokenHash(t *testing.T, db *DB, id string) string {
	t.Helper()
	var hash *string
	if err := db.w.QueryRow(`SELECT scim_token_hash FROM login_providers WHERE id = ?`, id).Scan(&hash); err != nil {
		t.Fatal(err)
	}
	if hash == nil {
		return ""
	}
	return *hash
}

func TestAPendingWriteKeepsTheMatchUnderAToken(t *testing.T) {
	db := openTest(t)
	p := adoptedSAML(t, db) // live: userName
	if err := db.SetSCIMToken(p.ID, "hash-1", loginNow); err != nil {
		t.Fatal(err)
	}
	raw, err := db.MintSetupLink(p.ID, loginNow)
	if err != nil {
		t.Fatal(err)
	}
	before := rowState(t, db, p.ID)
	if err := db.SavePendingCredentials(p.ID, externalIDPending()); !errors.Is(err, ErrSCIMMatchFixed) {
		t.Fatalf("a save changing the match under a token = %v, want ErrSCIMMatchFixed", err)
	}
	if err := db.StorePendingCredentials(raw, externalIDPending(), loginNow); !errors.Is(err, ErrSCIMMatchFixed) {
		t.Fatalf("a paste changing the match under a token = %v, want ErrSCIMMatchFixed", err)
	}
	if after := rowState(t, db, p.ID); after != before {
		t.Fatalf("a refused pending write wrote:\nbefore %s\nafter  %s", before, after)
	}
	// The same match is taken, by a save and by the paste link it left unspent.
	if err := db.StorePendingCredentials(raw, samlPending(), loginNow); err != nil {
		t.Fatalf("a paste keeping the match = %v", err)
	}
	if err := db.SavePendingCredentials(p.ID, samlPending()); err != nil {
		t.Fatalf("a save keeping the match = %v", err)
	}

	// Without a token the match may change.
	db2 := openTest(t)
	q := adoptedSAML(t, db2)
	if err := db2.SavePendingCredentials(q.ID, externalIDPending()); err != nil {
		t.Fatalf("a save changing the match with no token = %v", err)
	}
}

func TestATokenWaitsForAMatchChange(t *testing.T) {
	db := openTest(t)
	p := adoptedSAML(t, db) // live: userName
	if err := db.SavePendingCredentials(p.ID, externalIDPending()); err != nil {
		t.Fatal(err)
	}
	if err := db.SetSCIMToken(p.ID, "hash-1", loginNow); !errors.Is(err, ErrSCIMMatchWaiting) {
		t.Fatalf("a token while waiting details change the match = %v, want ErrSCIMMatchWaiting", err)
	}
	if h := tokenHash(t, db, p.ID); h != "" {
		t.Fatalf("a refused token was stored: %q", h)
	}
	if got, _ := db.LoginProvider(p.ID); got.DirectoryState != "" {
		t.Fatalf("a refused token moved the directory to %q", got.DirectoryState)
	}
	// Waiting details keeping the match, and none waiting, take a token.
	if err := db.SavePendingCredentials(p.ID, samlPending()); err != nil {
		t.Fatal(err)
	}
	if err := db.SetSCIMToken(p.ID, "hash-1", loginNow); err != nil {
		t.Fatalf("a token while waiting details keep the match = %v", err)
	}
	db2 := openTest(t)
	q := adoptedSAML(t, db2)
	if err := db2.SetSCIMToken(q.ID, "hash-2", loginNow); err != nil {
		t.Fatalf("a token with nothing waiting = %v", err)
	}

	// A slot that does not open can never be adopted, so it holds no token
	// back.
	db4 := openTest(t)
	u := adoptedSAML(t, db4)
	if _, err := db4.w.Exec(`UPDATE login_providers SET pending_credentials_sealed = x'09' WHERE id = ?`, u.ID); err != nil {
		t.Fatal(err)
	}
	if err := db4.SetSCIMToken(u.ID, "hash-4", loginNow); err != nil {
		t.Fatalf("a token beside a slot that does not open = %v", err)
	}

	// A login with no live details matches by the externalId.
	db3 := openTest(t)
	r := createKind(t, db3, "saml")
	if err := db3.SavePendingCredentials(r.ID, samlPending()); err != nil {
		t.Fatal(err)
	}
	if err := db3.SetSCIMToken(r.ID, "hash-3", loginNow); !errors.Is(err, ErrSCIMMatchWaiting) {
		t.Fatalf("a token on a new login waiting for userName = %v, want ErrSCIMMatchWaiting", err)
	}
}

func TestAnAdoptionKeepsTheMatchUnderAToken(t *testing.T) {
	db := openTest(t)
	p := adoptedSAML(t, db) // live: userName
	if err := db.SavePendingCredentials(p.ID, externalIDPending()); err != nil {
		t.Fatal(err)
	}
	setTokenUnchecked(t, db, p.ID)
	before := rowState(t, db, p.ID)
	proven, err := db.PendingCredentials(p.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AdoptPendingCredentials(p.ID, Adoption{Proven: proven}, loginNow.Add(1)); !errors.Is(err, ErrSCIMMatchFixed) {
		t.Fatalf("an adoption changing the match under a token = %v, want ErrSCIMMatchFixed", err)
	}
	if after := rowState(t, db, p.ID); after != before {
		t.Fatalf("a refused adoption wrote:\nbefore %s\nafter  %s", before, after)
	}

	// Under a token, details keeping the match are adopted.
	if err := db.SavePendingCredentials(p.ID, samlPending()); err != nil {
		t.Fatal(err)
	}
	if proven, err = db.PendingCredentials(p.ID); err != nil {
		t.Fatal(err)
	}
	if err := db.AdoptPendingCredentials(p.ID, Adoption{Proven: proven}, loginNow.Add(2)); err != nil {
		t.Fatalf("an adoption keeping the match under a token = %v", err)
	}

	// With no token the match changes at adoption.
	db2 := openTest(t)
	q := adoptedSAML(t, db2)
	if err := db2.SavePendingCredentials(q.ID, externalIDPending()); err != nil {
		t.Fatal(err)
	}
	if proven, err = db2.PendingCredentials(q.ID); err != nil {
		t.Fatal(err)
	}
	if err := db2.AdoptPendingCredentials(q.ID, Adoption{Proven: proven}, loginNow.Add(3)); err != nil {
		t.Fatalf("an adoption changing the match with no token = %v", err)
	}
	if got, _ := db2.LoginProvider(q.ID); got.Settings.SCIMMatch != "" {
		t.Fatalf("the adopted match = %q, want the externalId's", got.Settings.SCIMMatch)
	}
}

func TestTheSAMLProviderChoiceMovesTheMatchWhereverTheDetailsAre(t *testing.T) {
	db := openTest(t)
	p, err := db.CreateLoginProvider("saml", 0, loginNow)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.SetSAMLProvider(p.ID, "okta", SCIMMatchUserName); err != nil {
		t.Fatalf("choosing okta = %v", err)
	}
	got, err := db.LoginProvider(p.ID)
	if err != nil || got.Settings != (ProviderSettings{SAMLProvider: "okta", SCIMMatch: SCIMMatchUserName}) {
		t.Fatalf("after choosing okta the settings are %+v %v", got.Settings, err)
	}

	// Under a token the match stays; the choice may move with it.
	setTokenUnchecked(t, db, p.ID)
	before := rowState(t, db, p.ID)
	if err := db.SetSAMLProvider(p.ID, "entra", ""); !errors.Is(err, ErrSCIMMatchFixed) {
		t.Fatalf("another match under a token = %v, want ErrSCIMMatchFixed", err)
	}
	if after := rowState(t, db, p.ID); after != before {
		t.Fatalf("a refused choice wrote:\nbefore %s\nafter  %s", before, after)
	}
	if err := db.SetSAMLProvider(p.ID, "other", SCIMMatchUserName); err != nil {
		t.Fatalf("the same match under a token = %v", err)
	}

	// Pasted details waiting take the choice and its match, and stay pasted.
	db2 := openTest(t)
	q, err := db2.CreateLoginProvider("saml", 0, loginNow)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := db2.MintSetupLink(q.ID, loginNow)
	if err != nil {
		t.Fatal(err)
	}
	if err := db2.StorePendingCredentials(raw, samlPending(), loginNow); err != nil {
		t.Fatal(err)
	}
	_, digest, err := db2.PendingSlot(q.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := db2.SetSAMLProvider(q.ID, "entra", ""); err != nil {
		t.Fatalf("a choice with details waiting = %v", err)
	}
	pc, after, err := db2.PendingSlot(q.ID)
	want := samlPending().Settings
	want.SAMLProvider, want.SCIMMatch = "entra", ""
	if err != nil || !pc.Pasted || !reflect.DeepEqual(pc.Settings, want) || pc.Issuer != samlPending().Issuer || after == digest {
		t.Fatalf("the waiting details after the choice = %+v %v (digest moved: %v)", pc, err, after != digest)
	}

	// Details in use take it too.
	db3 := openTest(t)
	r := adoptedSAML(t, db3)
	if err := db3.SetSAMLProvider(r.ID, "google", ""); err != nil {
		t.Fatalf("a choice with details in use = %v", err)
	}
	live, err := db3.LoginProvider(r.ID)
	if err != nil || live.Settings.SAMLProvider != "google" || live.Settings.SCIMMatch != "" || live.Settings.SAML == nil {
		t.Fatalf("the details in use after the choice = %+v %v", live.Settings, err)
	}
}

func TestAPendingWriteTakesTheChoiceAsItsTransactionReadsIt(t *testing.T) {
	db := openTest(t)
	p, err := db.CreateLoginProvider("saml", 0, loginNow)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.SetSAMLProvider(p.ID, "entra", ""); err != nil {
		t.Fatal(err)
	}
	// Details read while the login still said Okta, written after the
	// choice moved to Entra: a paste and a save naming no match.
	stale := samlPending()
	stale.Settings.SAMLProvider, stale.Settings.SCIMMatch, stale.KeepMatch = "okta", SCIMMatchUserName, true
	raw, err := db.MintSetupLink(p.ID, loginNow)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.StorePendingCredentials(raw, stale, loginNow); err != nil {
		t.Fatal(err)
	}
	pc, err := db.PendingCredentials(p.ID)
	if err != nil || pc.Settings.SAMLProvider != "entra" || pc.Settings.SCIMMatch != "" || pc.KeepMatch {
		t.Fatalf("the paste stored %+v (keep %v) %v, want Entra's choice and match", pc.Settings, pc.KeepMatch, err)
	}
	if err := db.SetSAMLProvider(p.ID, "okta", SCIMMatchUserName); err != nil {
		t.Fatal(err)
	}
	stale.Settings.SAMLProvider, stale.Settings.SCIMMatch = "entra", ""
	if err := db.SavePendingCredentials(p.ID, stale); err != nil {
		t.Fatal(err)
	}
	if pc, err := db.PendingCredentials(p.ID); err != nil || pc.Settings.SAMLProvider != "okta" || pc.Settings.SCIMMatch != SCIMMatchUserName {
		t.Fatalf("the save stored %+v %v, want Okta's choice and match", pc.Settings, err)
	}

	// A save naming its match keeps it; the choice is still the stored one.
	named := samlPending()
	named.Settings.SAMLProvider, named.Settings.SCIMMatch = "other", ""
	if err := db.SavePendingCredentials(p.ID, named); err != nil {
		t.Fatal(err)
	}
	if pc, err := db.PendingCredentials(p.ID); err != nil || pc.Settings.SAMLProvider != "okta" || pc.Settings.SCIMMatch != "" {
		t.Fatalf("the save naming externalId stored %+v %v", pc.Settings, err)
	}
}
