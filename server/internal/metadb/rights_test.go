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
	all := Rights{Add: true, Edit: true, Share: true}
	cases := []struct {
		r, of Rights
		want  bool
	}{
		{Rights{}, Rights{}, true},
		{Rights{Add: true}, Rights{Add: true, Share: true}, true},
		{Rights{Edit: true}, Rights{Add: true, Share: true}, false},
		{all, all, true},
		{all, Rights{Add: true, Edit: true}, false},
	}
	for _, c := range cases {
		if got := c.r.Within(c.of); got != c.want {
			t.Errorf("%+v.Within(%+v) = %v, want %v", c.r, c.of, got, c.want)
		}
	}
}

func TestRightsAreTheUnionOfPersonAndGroups(t *testing.T) {
	db, s := sharingServer(t)
	put(t, db, s.ID, by("alice"), person("bob", Rights{Add: true}), toGroup(EveryoneID, Rights{Share: true}))
	if got, want := accessOf(t, db, s.ID, "bob"), (Access{View: true, Rights: Rights{Add: true, Share: true}}); got != want {
		t.Fatalf("bob = %+v, want %+v", got, want)
	}
	if got, want := accessOf(t, db, s.ID, "carol"), (Access{View: true, Rights: Rights{Share: true}}); got != want {
		t.Fatalf("carol = %+v, want %+v", got, want)
	}
	if err := db.RemoveGrant(s.ID, GrantGroup, EveryoneID, "alice", at); err != nil {
		t.Fatal(err)
	}
	if got, want := accessOf(t, db, s.ID, "bob"), (Access{View: true, Rights: Rights{Add: true}}); got != want {
		t.Fatalf("bob without the Everyone grant = %+v, want %+v", got, want)
	}
	if got := accessOf(t, db, s.ID, "carol"); got != (Access{}) {
		t.Fatalf("carol without the Everyone grant = %+v, want nothing", got)
	}
	all := Rights{Add: true, Edit: true, Share: true}
	if got := accessOf(t, db, s.ID, "alice"); got != (Access{Owner: true, View: true, Rights: all}) {
		t.Fatalf("owner = %+v, want every right", got)
	}
}

func TestPauseLeavesTheOwnerAlone(t *testing.T) {
	db, s := sharingServer(t)
	put(t, db, s.ID, by("alice"), person("bob", Rights{Add: true, Share: true}))
	if err := db.PauseSharing(at); err != nil {
		t.Fatal(err)
	}
	if got := accessOf(t, db, s.ID, "bob"); got != (Access{}) {
		t.Fatalf("bob while paused = %+v, want nothing", got)
	}
	if got := accessOf(t, db, s.ID, "alice"); !got.Owner || !got.View || !got.Rights.Share {
		t.Fatalf("owner while paused = %+v, want every right", got)
	}
	if _, _, _, err := db.PutGrants(s.ID, []GrantInput{person("carol", Rights{})}, by("bob")); !errors.Is(err, ErrNotFound) {
		t.Fatalf("bob granting while paused: %v, want ErrNotFound", err)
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

// A write held to rights that name their holder reads what the holder holds
// in its own transaction: a grant narrowed or removed after the request
// read it, while the bytes were arriving, writes nothing.
func TestAWriteReadsItsHoldersRightsAgain(t *testing.T) {
	db, s := sharingServer(t)
	all := Rights{Add: true, Edit: true}
	put(t, db, s.ID, by("alice"), person("bob", all))
	captured := all.HeldBy("bob")

	if _, _, err := db.CommitUpload(CommitInput{ShareID: s.ID, Path: "a.txt", Size: 1, Rights: &captured}); err != nil {
		t.Fatalf("a commit while the grant holds: %v", err)
	}
	// Narrowed to View: the captured switches no longer write.
	put(t, db, s.ID, by("alice"), person("bob", Rights{}))
	if _, _, err := db.CommitUpload(CommitInput{ShareID: s.ID, Path: "b.txt", Size: 1, Rights: &captured}); !errors.Is(err, ErrNotAllowed) {
		t.Fatalf("a commit after the grant was narrowed: err = %v, want ErrNotAllowed", err)
	}
	if _, err := db.PublishFilesAs(s.ID, []PublishCommit{pc("c.txt", 1, "c")}, nil, nil, &captured); !errors.Is(err, ErrNotAllowed) {
		t.Fatalf("a publish after the grant was narrowed: err = %v, want ErrNotAllowed", err)
	}
	// Removed: the same.
	if err := db.RemoveGrant(s.ID, GrantUser, "bob", "alice", at); err != nil {
		t.Fatal(err)
	}
	if _, _, err := db.CommitUpload(CommitInput{ShareID: s.ID, Path: "b.txt", Size: 1, Rights: &captured}); !errors.Is(err, ErrNotAllowed) {
		t.Fatalf("a commit after the grant was removed: err = %v, want ErrNotAllowed", err)
	}
	if _, err := db.File(s.ID, "b.txt"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("the refused commit left a row: %v", err)
	}
	// Rights naming nobody stand as given, and the owner's nil reaches all.
	if _, _, err := db.CommitUpload(CommitInput{ShareID: s.ID, Path: "d.txt", Size: 1, Rights: &all}); err != nil {
		t.Fatalf("a commit held to rights naming nobody: %v", err)
	}
	// A wider grant than the one captured widens the write too.
	put(t, db, s.ID, by("alice"), person("bob", all))
	narrow := Rights{}.HeldBy("bob")
	if _, _, err := db.CommitUpload(CommitInput{ShareID: s.ID, Path: "e.txt", Size: 1, Rights: &narrow}); err != nil {
		t.Fatalf("a commit after the grant was widened: %v", err)
	}
}

// A pending row is its declarer's to go on filling with Add: anyone else
// the share is shared with needs Edit to write it, by declaring, committing
// or publishing it, as for a committed file, and a row naming no declarer
// (the owner's) is nobody's but the owner's. A refused declaration writes
// nothing, and the commit clears the declarer.
func TestAPendingRowIsItsDeclarersToFillWithAdd(t *testing.T) {
	db, s := sharingServer(t)
	put(t, db, s.ID, by("alice"), person("bob", Rights{Add: true}), person("carol", Rights{Add: true}))
	bob, carol := Rights{Add: true}.HeldBy("bob"), Rights{Add: true}.HeldBy("carol")
	commit := func(path string, r *Rights) error {
		_, _, err := db.CommitUpload(CommitInput{ShareID: s.ID, Path: path, Size: 1, SHA256: "x", Mime: "text/plain", Rights: r})
		return err
	}

	if _, err := db.DeclareFileAs(s.ID, "b.txt", 1, &bob); err != nil {
		t.Fatalf("bob declaring a new path: %v", err)
	}
	if n := countRows(t, db, `SELECT count(*) FROM files WHERE share_id = ? AND path = 'b.txt' AND declared_by = 'bob'`, s.ID); n != 1 {
		t.Fatalf("b.txt does not name bob as its declarer")
	}
	if _, err := db.DeclareFileAs(s.ID, "b.txt", 1, &carol); !errors.Is(err, ErrNotAllowed) {
		t.Fatalf("carol declaring bob's pending row: %v, want ErrNotAllowed", err)
	}
	if err := commit("b.txt", &carol); !errors.Is(err, ErrNotAllowed) {
		t.Fatalf("carol committing bob's pending row: %v, want ErrNotAllowed", err)
	}
	if _, err := db.PublishFilesAs(s.ID, []PublishCommit{pc("b.txt", 1, "c")}, nil, nil, &carol); !errors.Is(err, ErrNotAllowed) {
		t.Fatalf("carol publishing over bob's pending row: %v, want ErrNotAllowed", err)
	}
	if f, err := db.File(s.ID, "b.txt"); err != nil || !f.PendingDeclaredBy("bob") {
		t.Fatalf("after carol's refusals b.txt = %+v, %v; want bob's pending row", f, err)
	}
	if _, err := db.DeclareFileAs(s.ID, "b.txt", 1, &bob); err != nil {
		t.Fatalf("bob declaring his own pending row again: %v", err)
	}
	if err := commit("b.txt", &bob); err != nil {
		t.Fatalf("bob committing his own pending row: %v", err)
	}
	if n := countRows(t, db, `SELECT count(*) FROM files WHERE share_id = ? AND path = 'b.txt' AND declared_by IS NULL AND pending = 0`, s.ID); n != 1 {
		t.Fatalf("the committed b.txt still names a declarer")
	}

	// The owner's declared slot, which names nobody.
	if _, err := db.DeclareFile(s.ID, "slot.txt", 1); err != nil {
		t.Fatal(err)
	}
	if _, err := db.DeclareFileAs(s.ID, "slot.txt", 1, &bob); !errors.Is(err, ErrNotAllowed) {
		t.Fatalf("bob declaring the owner's slot: %v, want ErrNotAllowed", err)
	}
	if err := commit("slot.txt", &bob); !errors.Is(err, ErrNotAllowed) {
		t.Fatalf("bob committing the owner's slot: %v, want ErrNotAllowed", err)
	}
	put(t, db, s.ID, by("alice"), person("carol", Rights{Add: true, Edit: true}))
	carolEdit := Rights{Add: true, Edit: true}.HeldBy("carol")
	if _, err := db.DeclareFileAs(s.ID, "slot.txt", 1, &carolEdit); err != nil {
		t.Fatalf("carol with Edit declaring the owner's slot: %v", err)
	}
	if err := commit("slot.txt", &carolEdit); err != nil {
		t.Fatalf("carol with Edit committing the owner's slot: %v", err)
	}
	if _, err := db.DeclareFile(s.ID, "owner.txt", 1); err != nil {
		t.Fatal(err)
	}
	if err := commit("owner.txt", nil); err != nil {
		t.Fatalf("the owner filling her own slot: %v", err)
	}
}
