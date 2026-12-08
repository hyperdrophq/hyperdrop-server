package metadb

import (
	"errors"
	"testing"
)

// assignedFixture is a microsoft login, verified and on, holding a SCIM
// token, with alice bound at oid-alice, whom the directory pushed active,
// and bob bound at oid-bob, whom it never pushed. Each holds a device token
// signed in with a password, answered by name.
func assignedFixture(t *testing.T) (*DB, LoginProvider, map[string]string) {
	t.Helper()
	db := openTest(t)
	p := scimFixture(t, db)
	approvers := map[string]string{}
	for _, name := range []string{"alice", "bob"} {
		mustUser(t, db, name)
		if err := db.BindIdentity(Identity{ProviderID: p.ID, Subject: "oid-" + name, Username: name}, false, false, scimNow); err != nil {
			t.Fatal(err)
		}
		raw, err := db.MintTokenCreatedAt(name, name+"'s Mac", scimNow)
		if err != nil {
			t.Fatal(err)
		}
		approvers[name] = tokenNamedIn(t, mustUserRow(t, db, name), TokenHash(raw)).ID
	}
	mustSCIMUser(t, db, p.ID, SCIMUserInput{UserName: "alice@acme.example", ExternalID: "oid-alice", Active: scimTrue()}, scimNow)
	return db, p, approvers
}

// signInErrs runs every sign-in mint for name, bound at subject, and
// answers each one's error by the mint's name.
func signInErrs(t *testing.T, db *DB, p LoginProvider, name, subject, approver string) map[string]error {
	t.Helper()
	out := map[string]error{}
	in := IdentitySignIn{ProviderID: p.ID, Subject: subject, Username: name, Label: "Web browser"}
	_, _, out["web session"] = db.MintWebSessionForIdentity(in, scimNow)
	_, _, out["device token"] = db.MintProviderSignInAs(ProviderSignIn{Username: name, ProviderID: p.ID, Subject: subject,
		Label: "Phone", Platform: "ios"}, scimNow)
	in.StartID = "no-such-start"
	_, err := db.PassDeviceCode(in, scimNow)
	if errors.Is(err, ErrLoginExpired) {
		err = nil
	}
	out["device code"] = err
	_, _, out["computer a phone approved"] = db.MintDesktopSignIn(name, approver, "Computer", "macos", "", scimNow)
	_, _, out["browser a phone approved"] = db.MintWebSessionApprovedBy(name, approver, "Browser", scimNow)
	return out
}

// While the pushed directory is active, every sign-in of a person bound at
// the login needs a row the directory pushed that is active and in the OK
// state, read in the transaction that mints: one never pushed, one
// deactivated and one in conflict are refused ErrNotAssigned, an
// ErrNoAccess. A directory connecting or none decides nothing.
func TestAnActivePushedDirectoryAdmitsOnlyItsRows(t *testing.T) {
	db, p, approvers := assignedFixture(t)
	wantAll := func(what, name string, want error) {
		t.Helper()
		for mint, err := range signInErrs(t, db, p, name, "oid-"+name, approvers[name]) {
			if want == nil && err != nil || want != nil && !errors.Is(err, want) {
				t.Errorf("%s: %s's %s = %v, want %v", what, name, mint, err, want)
			}
		}
	}
	wantAll("connecting", "bob", nil)
	// A person the directory pushed while it filled, with no account yet.
	mustSCIMUser(t, db, p.ID, SCIMUserInput{UserName: "dave@acme.example", ExternalID: "oid-dave", Active: scimTrue()}, scimNow)

	if err := db.SetDirectoryState(p.ID, DirectoryActive, scimNow); err != nil {
		t.Fatal(err)
	}
	wantAll("active", "alice", nil)
	wantAll("active", "bob", ErrNotAssigned)
	if !errors.Is(ErrNotAssigned, ErrNoAccess) {
		t.Fatal("ErrNotAssigned is not an ErrNoAccess")
	}
	if _, _, err := db.CreateBoundAccount(NewBoundAccount{ProviderID: p.ID, Identity: Identity{Subject: "oid-carol", Email: "carol@acme.example"},
		Session: &NewWebSession{Label: "x"}}, scimNow); !errors.Is(err, ErrNotAssigned) {
		t.Fatalf("an account for a person never pushed: err = %v, want ErrNotAssigned", err)
	}
	if _, _, err := db.CreateBoundAccount(NewBoundAccount{ProviderID: p.ID, Identity: Identity{Subject: "oid-dave", Email: "dave@acme.example"},
		Session: &NewWebSession{Label: "x"}}, scimNow); err != nil {
		t.Fatalf("an account for a pushed person: %v", err)
	}

	execRaw(t, db, `UPDATE scim_users SET state = ? WHERE provider_id = ? AND subject = 'oid-alice'`, SCIMStateConflict, p.ID)
	wantAll("in conflict", "alice", ErrNotAssigned)
	execRaw(t, db, `UPDATE scim_users SET state = NULL, active = 0 WHERE provider_id = ? AND subject = 'oid-alice'`, p.ID)
	wantAll("deactivated", "alice", ErrNotAssigned)

	if err := db.RevokeSCIMToken(p.ID, scimNow); err != nil {
		t.Fatal(err)
	}
	wantAll("none", "bob", nil)
}

// An administrator signs in with a password whatever the directory says, so
// a phone's approval of an administrator's browser is not refused for a row.
func TestAPhoneApprovalOfAnAdministratorIsNotRefusedForARow(t *testing.T) {
	db, p, _ := assignedFixture(t)
	if _, _, err := db.CreateUser("boss", "pw-boss", RoleAdmin, Settings{}); err != nil {
		t.Fatal(err)
	}
	if err := db.BindIdentity(Identity{ProviderID: p.ID, Subject: "oid-boss", Username: "boss"}, false, false, scimNow); err != nil {
		t.Fatal(err)
	}
	raw, err := db.MintTokenCreatedAt("boss", "Boss's Mac", scimNow)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.SetDirectoryState(p.ID, DirectoryActive, scimNow); err != nil {
		t.Fatal(err)
	}
	approver := tokenNamedIn(t, mustUserRow(t, db, "boss"), TokenHash(raw)).ID
	if _, _, err := db.MintWebSessionApprovedBy("boss", approver, "Browser", scimNow); err != nil {
		t.Fatalf("a browser the administrator's phone approved: %v", err)
	}
	if _, _, err := db.MintWebSessionForIdentity(IdentitySignIn{ProviderID: p.ID, Subject: "oid-boss", Username: "boss",
		Label: "Web browser"}, scimNow); !errors.Is(err, ErrNotAssigned) {
		t.Fatalf("the administrator's sign-in through the login: err = %v, want ErrNotAssigned", err)
	}
}
