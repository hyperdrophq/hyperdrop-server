package metadb

import (
	"errors"
	"testing"
)

// sharingServer is teamsServer with Everyone enabled (root, alice, bob and
// carol in it) and alice's share "report".
func sharingServer(t *testing.T) (*DB, Share) {
	t.Helper()
	db := teamsServer(t, true)
	return db, mustShare(t, db, CreateOptions{Name: "report", Owner: "alice"})
}

func person(name string, r Rights) GrantInput {
	return GrantInput{Kind: GrantUser, Name: name, Rights: r}
}
func toGroup(id string, r Rights) GrantInput {
	return GrantInput{Kind: GrantGroup, Name: id, Rights: r}
}
func by(name string) GrantOpts { return GrantOpts{By: name, Now: at} }
func notifying(name string, slack bool) GrantOpts {
	return GrantOpts{By: name, Notify: true, Slack: slack, Now: at}
}

// put runs PutGrants and fails the test on an error.
func put(t *testing.T, db *DB, shareID string, o GrantOpts, in ...GrantInput) []GrantResult {
	t.Helper()
	_, _, res, err := db.PutGrants(shareID, in, o)
	if err != nil {
		t.Fatalf("PutGrants by %s: %v", o.By, err)
	}
	return res
}

func accessOf(t *testing.T, db *DB, shareID, name string) Access {
	t.Helper()
	a, err := db.AccessOf(shareID, name)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func TestRightsWithin(t *testing.T) {
	all := Rights{Add: true, Edit: true, Delete: true, Share: true}
	cases := []struct {
		r, of Rights
		want  bool
	}{
		{Rights{}, Rights{}, true},
		{Rights{Add: true}, Rights{Add: true, Share: true}, true},
		{Rights{Edit: true}, Rights{Add: true, Share: true}, false},
		{all, all, true},
		{all, Rights{Add: true, Edit: true, Delete: true}, false},
	}
	for _, c := range cases {
		if got := c.r.Within(c.of); got != c.want {
			t.Errorf("%+v.Within(%+v) = %v, want %v", c.r, c.of, got, c.want)
		}
	}
}

func TestRightsAreTheUnionOfPersonAndGroups(t *testing.T) {
	db, s := sharingServer(t)
	put(t, db, s.ID, by("alice"), person("bob", Rights{Add: true}), toGroup(EveryoneID, Rights{Delete: true}))
	if got, want := accessOf(t, db, s.ID, "bob"), (Access{View: true, Rights: Rights{Add: true, Delete: true}}); got != want {
		t.Fatalf("bob = %+v, want %+v", got, want)
	}
	if got, want := accessOf(t, db, s.ID, "carol"), (Access{View: true, Rights: Rights{Delete: true}}); got != want {
		t.Fatalf("carol = %+v, want %+v", got, want)
	}
	if err := db.SetEveryoneEnabled(false, at); err != nil {
		t.Fatal(err)
	}
	if got, want := accessOf(t, db, s.ID, "bob"), (Access{View: true, Rights: Rights{Add: true}}); got != want {
		t.Fatalf("bob with Everyone off = %+v, want %+v", got, want)
	}
	if got := accessOf(t, db, s.ID, "carol"); got != (Access{}) {
		t.Fatalf("carol with Everyone off = %+v, want nothing", got)
	}
	all := Rights{Add: true, Edit: true, Delete: true, Share: true}
	if got := accessOf(t, db, s.ID, "alice"); got != (Access{Owner: true, View: true, Rights: all}) {
		t.Fatalf("owner = %+v, want every right", got)
	}
}

func TestTeamsOffLeavesTheOwnerAlone(t *testing.T) {
	db, s := sharingServer(t)
	put(t, db, s.ID, by("alice"), person("bob", Rights{Add: true, Share: true}))
	if err := db.TurnTeamsOff(at); err != nil {
		t.Fatal(err)
	}
	if got := accessOf(t, db, s.ID, "bob"); got != (Access{}) {
		t.Fatalf("bob with Teams off = %+v, want nothing", got)
	}
	if got := accessOf(t, db, s.ID, "alice"); !got.Owner || !got.View || !got.Rights.Share {
		t.Fatalf("owner with Teams off = %+v, want every right", got)
	}
	if _, _, _, err := db.PutGrants(s.ID, []GrantInput{person("carol", Rights{})}, by("bob")); !errors.Is(err, ErrNotFound) {
		t.Fatalf("bob granting with Teams off: %v, want ErrNotFound", err)
	}
}

func TestAnAdminHasNoRightOnAnotherAccountsShare(t *testing.T) {
	db, s := sharingServer(t)
	if got := accessOf(t, db, s.ID, "root"); got != (Access{}) {
		t.Fatalf("admin = %+v, want nothing", got)
	}
	if _, _, _, err := db.PutGrants(s.ID, []GrantInput{person("bob", Rights{})}, by("root")); !errors.Is(err, ErrNotFound) {
		t.Fatalf("admin granting on a share it does not view: %v, want ErrNotFound", err)
	}
	put(t, db, s.ID, by("alice"), person("bob", Rights{}))
	if _, err := db.UpdateGrant(s.ID, GrantUser, "bob", Rights{Add: true}, "root", at); !errors.Is(err, ErrNotFound) {
		t.Fatalf("admin updating: %v, want ErrNotFound", err)
	}
	if err := db.RemoveGrant(s.ID, GrantUser, "bob", "root", at); !errors.Is(err, ErrNotFound) {
		t.Fatalf("admin removing: %v, want ErrNotFound", err)
	}
	put(t, db, s.ID, by("alice"), person("root", Rights{Add: true}))
	if _, _, _, err := db.PutGrants(s.ID, []GrantInput{person("carol", Rights{})}, by("root")); !errors.Is(err, ErrNotAllowed) {
		t.Fatalf("admin with View but no Share granting: %v, want ErrNotAllowed", err)
	}
	if n := countRows(t, db, `SELECT count(*) FROM share_user_grants WHERE share_id = ? AND username = 'carol'`, s.ID); n != 0 {
		t.Fatalf("carol holds %d grants after a refused call", n)
	}
}
