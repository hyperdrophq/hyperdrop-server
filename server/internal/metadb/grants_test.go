package metadb

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

func grantCount(t *testing.T, db *DB, shareID string) int {
	t.Helper()
	return countRows(t, db, `SELECT (SELECT count(*) FROM share_user_grants WHERE share_id = ?1)
		+ (SELECT count(*) FROM share_group_grants WHERE share_id = ?1)`, shareID)
}

func outcomes(res []GrantResult) []string {
	out := make([]string, len(res))
	for i, r := range res {
		out[i] = r.Name + " " + r.Outcome
	}
	return out
}

func eventLines(t *testing.T, db *DB, shareID string) []string {
	t.Helper()
	evs, err := db.ShareEvents(shareID, 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for i := len(evs) - 1; i >= 0; i-- {
		out = append(out, evs[i].Actor+" "+evs[i].Action+" "+evs[i].Detail)
	}
	return out
}

func noticeLines(t *testing.T, db *DB) []string {
	t.Helper()
	ns, err := db.OwedNotices(100)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, n := range ns {
		line := n.Username + " " + n.Kind + " by " + n.Actor + " on " + n.ShareName
		if n.Slack {
			line += " slack"
		}
		out = append(out, line)
	}
	slices.Sort(out)
	return out
}

func TestPutGrantsAnswersEachEntry(t *testing.T) {
	db, s := sharingServer(t)
	mustUser(t, db, "dave") // joins Everyone, the default group
	head := journalHead(t, db)
	added, updated, res, err := db.PutGrants(s.ID, []GrantInput{
		person("bob", Rights{Add: true}),
		person("alice", Rights{}),
		person("nobody", Rights{}),
		toGroup("no-such-group", Rights{}),
		toGroup(EveryoneID, Rights{}),
	}, by("alice"))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"bob added", "alice owner", "nobody not-found", "no-such-group not-found", EveryoneID + " added"}
	if got := outcomes(res); !slices.Equal(got, want) {
		t.Fatalf("results = %v, want %v", got, want)
	}
	if len(added) != 2 || len(updated) != 0 {
		t.Fatalf("added %v, updated %v", added, updated)
	}
	// A grant row for bob, then one per Everyone member but the owner (bob's
	// second row coalesces with his first), and one content row for the call
	// as a whole.
	wantJournal := []string{"* " + s.ID + " content", "bob " + s.ID + " grant", "carol " + s.ID + " grant", "dave " + s.ID + " grant", "root " + s.ID + " grant"}
	got := journal(t, db, head)
	slices.Sort(got)
	if !slices.Equal(got, wantJournal) {
		t.Fatalf("journal = %v, want %v", got, wantJournal)
	}
	if got, want := eventLines(t, db, s.ID), []string{"alice grant bob", "alice grant Everyone"}; !slices.Equal(got, want) {
		t.Fatalf("events = %v, want %v", got, want)
	}
	// Putting bob again updates his grant and keeps who added it.
	put(t, db, s.ID, by("alice"), person("bob", Rights{Share: true}))
	_, _, _, err = db.PutGrants(s.ID, []GrantInput{person("carol", Rights{}), toGroup(EveryoneID, Rights{})}, by("bob"))
	if !errors.Is(err, ErrNotAllowed) {
		t.Fatalf("bob putting a grant alice added: %v, want ErrNotAllowed", err)
	}
	if n := countRows(t, db, `SELECT count(*) FROM share_user_grants WHERE share_id = ? AND username = 'carol'`, s.ID); n != 0 {
		t.Fatal("a refused call granted carol")
	}
	res = put(t, db, s.ID, by("bob"), person("bob", Rights{}), person("carol", Rights{}))
	if got, want := outcomes(res), []string{"bob self", "carol added"}; !slices.Equal(got, want) {
		t.Fatalf("results = %v, want %v", got, want)
	}
	gs, err := db.Grants(s.ID)
	if err != nil {
		t.Fatal(err)
	}
	for _, g := range gs {
		if g.Kind == GrantUser && g.Name == "bob" && (g.GrantedBy != "alice" || g.Rights != (Rights{Share: true})) {
			t.Fatalf("bob's grant = %+v, want alice's with Share", g)
		}
		if g.Kind == GrantUser && g.Name == "carol" && g.GrantedBy != "bob" {
			t.Fatalf("carol's grant = %+v, want bob's", g)
		}
		if g.Kind == GrantGroup && g.DisplayName != "Everyone" {
			t.Fatalf("group grant = %+v, want the group's name", g)
		}
	}
	if _, _, _, err := db.PutGrants(s.ID, []GrantInput{{Kind: "team", Name: "bob"}}, by("alice")); err == nil || errors.Is(err, ErrNotAllowed) {
		t.Fatalf("an unknown kind: %v, want a plain refusal", err)
	}
}

func TestAGranteeGrantsNoWiderThanTheirOwn(t *testing.T) {
	db, s := sharingServer(t)
	put(t, db, s.ID, by("alice"), person("bob", Rights{Add: true, Share: true}))
	put(t, db, s.ID, by("bob"), person("carol", Rights{Add: true}))
	if _, _, _, err := db.PutGrants(s.ID, []GrantInput{person("root", Rights{Edit: true})}, by("bob")); !errors.Is(err, ErrNotAllowed) {
		t.Fatalf("bob granting Edit: %v, want ErrNotAllowed", err)
	}
	if _, err := db.UpdateGrant(s.ID, GrantUser, "carol", Rights{Add: true, Edit: true}, "bob", at); !errors.Is(err, ErrNotAllowed) {
		t.Fatalf("bob widening carol: %v, want ErrNotAllowed", err)
	}
	if g, err := db.UpdateGrant(s.ID, GrantUser, "carol", Rights{Share: true}, "bob", at); err != nil || g.Rights != (Rights{Share: true}) {
		t.Fatalf("bob changing carol within his own: %+v, %v", g, err)
	}
	if got := accessOf(t, db, s.ID, "carol").Rights; got != (Rights{Share: true}) {
		t.Fatalf("carol = %+v, want Share", got)
	}
	if err := db.RemoveGrant(s.ID, GrantUser, "carol", "alice", at); err != nil {
		t.Fatal(err)
	}
	put(t, db, s.ID, by("alice"), person("bob", Rights{Add: true}))
	if _, _, _, err := db.PutGrants(s.ID, []GrantInput{person("carol", Rights{})}, by("bob")); !errors.Is(err, ErrNotAllowed) {
		t.Fatalf("bob without Share granting: %v, want ErrNotAllowed", err)
	}
	if n := countRows(t, db, `SELECT count(*) FROM share_user_grants WHERE share_id = ? AND username IN ('carol', 'root')`, s.ID); n != 0 {
		t.Fatalf("%d grants written by refused calls", n)
	}
}

func TestAGranteeRemovesOnlyGrantsTheyAdded(t *testing.T) {
	db, s := sharingServer(t)
	mustUser(t, db, "dave")
	put(t, db, s.ID, by("alice"), person("bob", Rights{Share: true}), person("carol", Rights{}))
	put(t, db, s.ID, by("bob"), person("dave", Rights{}))
	if err := db.RemoveGrant(s.ID, GrantUser, "carol", "bob", at); !errors.Is(err, ErrNotAllowed) {
		t.Fatalf("bob removing alice's grant: %v, want ErrNotAllowed", err)
	}
	if _, err := db.UpdateGrant(s.ID, GrantUser, "carol", Rights{}, "bob", at); !errors.Is(err, ErrNotAllowed) {
		t.Fatalf("bob changing alice's grant: %v, want ErrNotAllowed", err)
	}
	if _, err := db.UpdateGrant(s.ID, GrantUser, "bob", Rights{}, "alice", at); err != nil {
		t.Fatal(err)
	}
	if err := db.RemoveGrant(s.ID, GrantUser, "dave", "bob", at); !errors.Is(err, ErrNotAllowed) {
		t.Fatalf("bob without Share removing his own grant: %v, want ErrNotAllowed", err)
	}
	if _, err := db.UpdateGrant(s.ID, GrantUser, "bob", Rights{Share: true}, "alice", at); err != nil {
		t.Fatal(err)
	}
	if err := db.RemoveGrant(s.ID, GrantUser, "dave", "bob", at); err != nil {
		t.Fatalf("bob removing his own grant: %v", err)
	}
	if err := db.RemoveGrant(s.ID, GrantUser, "dave", "bob", at); !errors.Is(err, ErrNotFound) {
		t.Fatalf("removing a grant that is gone: %v, want ErrNotFound", err)
	}
	if err := db.RemoveGrant(s.ID, GrantUser, "carol", "alice", at); err != nil {
		t.Fatalf("the owner removing any grant: %v", err)
	}
	if got := eventLines(t, db, s.ID); !slices.Equal(got[len(got)-2:], []string{"bob remove dave", "alice remove carol"}) {
		t.Fatalf("events = %v", got)
	}
}

func TestAGroupGrantNeedsMembership(t *testing.T) {
	db := teamsServer(t, false)
	s := mustShare(t, db, CreateOptions{Name: "report", Owner: "alice"})
	design := mustGroup(t, db, "Design", "alice", "bob", "root")
	ops := mustGroup(t, db, "Ops", "alice", "carol")
	put(t, db, s.ID, by("alice"), person("bob", Rights{Share: true}))
	res := put(t, db, s.ID, by("bob"), toGroup(ops.ID, Rights{}), person("carol", Rights{}), toGroup(design.ID, Rights{}))
	if got, want := outcomes(res), []string{ops.ID + " not-found", "carol not-found", design.ID + " added"}; !slices.Equal(got, want) {
		t.Fatalf("results = %v, want %v", got, want)
	}
	if n := countRows(t, db, `SELECT count(*) FROM share_group_grants WHERE share_id = ? AND group_id = ?`, s.ID, ops.ID); n != 0 {
		t.Fatal("a group bob is not in was granted")
	}
	// An admin grants to any group and any account.
	put(t, db, s.ID, by("alice"), person("root", Rights{Share: true}))
	res = put(t, db, s.ID, by("root"), toGroup(ops.ID, Rights{}))
	if got, want := outcomes(res), []string{ops.ID + " added"}; !slices.Equal(got, want) {
		t.Fatalf("admin results = %v, want %v", got, want)
	}
}

func TestALinkedShareStoresViewOnly(t *testing.T) {
	db := teamsServer(t, true)
	s := mustShare(t, db, CreateOptions{Name: "nas", Owner: "alice", Sources: []string{"photos"}})
	all := Rights{Add: true, Edit: true, Share: true}
	_, _, res, err := db.PutGrants(s.ID, []GrantInput{person("bob", all), toGroup(EveryoneID, all)}, by("alice"))
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range res {
		if r.Rights != (Rights{}) {
			t.Fatalf("result %+v, want no switch on", r)
		}
	}
	if n := countRows(t, db, `SELECT (SELECT coalesce(sum(can_add + can_edit + can_share), 0) FROM share_user_grants WHERE share_id = ?1)
		+ (SELECT coalesce(sum(can_add + can_edit + can_share), 0) FROM share_group_grants WHERE share_id = ?1)`, s.ID); n != 0 {
		t.Fatalf("%d switches stored on a linked share", n)
	}
	if got := accessOf(t, db, s.ID, "bob"); got != (Access{View: true}) {
		t.Fatalf("bob = %+v, want View alone", got)
	}
	if g, err := db.UpdateGrant(s.ID, GrantUser, "bob", all, "alice", at); err != nil || g.Rights != (Rights{}) {
		t.Fatalf("update on a linked share = %+v, %v; want no switch on", g, err)
	}
	// A share that gains a source after a grant answers View alone too.
	plain := mustShare(t, db, CreateOptions{Name: "plain", Owner: "alice"})
	put(t, db, plain.ID, by("alice"), person("bob", all))
	execRaw(t, db, `INSERT INTO share_sources(share_id, source, position, fixed) VALUES(?, 'docs', 0, 0)`, plain.ID)
	if got := accessOf(t, db, plain.ID, "bob"); got != (Access{View: true}) {
		t.Fatalf("bob on a share that became linked = %+v, want View alone", got)
	}
	gs, err := db.Grants(plain.ID)
	if err != nil || len(gs) != 1 || gs[0].Rights != (Rights{}) {
		t.Fatalf("grants of a share that became linked = %+v, %v", gs, err)
	}
}

func TestAnInboxTakesNoGrant(t *testing.T) {
	db := teamsServer(t, true)
	in := mustShare(t, db, CreateOptions{Name: "in", Owner: "alice", Inbox: true})
	_, _, _, err := db.PutGrants(in.ID, []GrantInput{person("bob", Rights{})}, by("alice"))
	if !errors.Is(err, ErrGrantInbox) || !errors.Is(err, ErrNotAllowed) {
		t.Fatalf("granting on an inbox: %v, want ErrGrantInbox", err)
	}
	if err.Error() != "A Receive Inbox can't be shared with people." {
		t.Fatalf("message = %q", err.Error())
	}
	if _, _, _, err := db.PutGrants(in.ID, []GrantInput{person("carol", Rights{})}, by("bob")); !errors.Is(err, ErrNotFound) {
		t.Fatalf("a non-owner granting on an inbox: %v, want ErrNotFound", err)
	}
	if n := grantCount(t, db, in.ID); n != 0 {
		t.Fatalf("%d grants on an inbox", n)
	}
	if _, _, _, err := db.PutGrants("0123456789abcdef0123456789abcdef", []GrantInput{person("bob", Rights{})}, by("alice")); !errors.Is(err, ErrNotFound) {
		t.Fatalf("granting on no share: %v, want ErrNotFound", err)
	}
}

// TestRemovingAGrantBumpsTheGeneration pins which changes move a share's
// grant_gen: a change to the share's own grants does; a change to an account
// or a group does not, since a grant cookie's session and the access rule
// are checked on each request, and a bump would end every other viewer's
// cookie of every share the account or group reaches.
func TestRemovingAGrantBumpsTheGeneration(t *testing.T) {
	type setup struct {
		db *DB
		s  Share
		g  Group
	}
	fresh := func(t *testing.T) setup {
		db, s := sharingServer(t)
		g := mustGroup(t, db, "Design", "alice", "carol")
		put(t, db, s.ID, by("alice"), person("bob", Rights{Add: true}), toGroup(g.ID, Rights{}))
		return setup{db, s, g}
	}
	cases := []struct {
		name string
		do   func(t *testing.T, x setup) error
		// lost is the grantee whose remove row the change writes, "" for none.
		lost string
		// bumps says whether the change moves the share's grant_gen.
		bumps bool
	}{
		{"a user grant removed", func(t *testing.T, x setup) error {
			return x.db.RemoveGrant(x.s.ID, GrantUser, "bob", "alice", at)
		}, "bob", true},
		{"a group grant removed", func(t *testing.T, x setup) error {
			return x.db.RemoveGrant(x.s.ID, GrantGroup, x.g.ID, "alice", at)
		}, "carol", true},
		{"a grant narrowed", func(t *testing.T, x setup) error {
			_, err := x.db.UpdateGrant(x.s.ID, GrantUser, "bob", Rights{}, "alice", at)
			return err
		}, "", true},
		{"a member leaving the group", func(t *testing.T, x setup) error {
			return x.db.RemoveGroupMember(x.g.ID, "carol", at)
		}, "", false},
		{"the group deleted", func(t *testing.T, x setup) error {
			return x.db.DeleteGroup(x.g.ID, "root", at)
		}, "", false},
		{"the grantee suspended", func(t *testing.T, x setup) error {
			yes := true
			_, err := x.db.UpdateUser("bob", Settings{Disabled: &yes})
			return err
		}, "", false},
		{"the grantee expired", func(t *testing.T, x setup) error {
			past := time.Now().Add(-time.Hour)
			_, err := x.db.UpdateUser("bob", Settings{AccountExpiresAt: &past})
			return err
		}, "", false},
		{"the grantee's sign-in turned off", func(t *testing.T, x setup) error {
			return x.db.SetSignInOff("bob", true, at)
		}, "", false},
		{"the grantee's sign-in turned off with an edit", func(t *testing.T, x setup) error {
			yes := true
			_, err := x.db.UpdateUser("bob", Settings{SignInOff: &yes})
			return err
		}, "", false},
		{"the grantee revoked by the company login", func(t *testing.T, x setup) error {
			p := newProvider(t, x.db)
			execRaw(t, x.db, `INSERT INTO user_identities(provider_id, subject, username, bound_at) VALUES(?, 'U-bob', 'bob', 1)`, p.ID)
			// A revoke ends something only when the account is signed in somewhere.
			if _, err := x.db.MintWebSession("bob", "Safari", false, time.Now()); err != nil {
				return err
			}
			return x.db.RecordCheck(p.ID, "U-bob", "deactivated", true, at)
		}, "", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			x := fresh(t)
			if c.name == "a group disabled" {
				put(t, x.db, x.s.ID, by("alice"), toGroup(EveryoneID, Rights{}))
			}
			before := grantGen(t, x.db, x.s.ID)
			head := journalHead(t, x.db)
			if err := c.do(t, x); err != nil {
				t.Fatal(err)
			}
			want := before
			if c.bumps {
				want++
			}
			if got := grantGen(t, x.db, x.s.ID); got != want {
				t.Fatalf("grant_gen = %d, want %d", got, want)
			}
			if d, err := x.db.Share(x.s.ID); err != nil || d.GrantGen != want {
				t.Fatalf("Share.GrantGen = %d, %v; want %d", d.GrantGen, err, want)
			}
			if c.lost != "" {
				want := c.lost + " " + x.s.ID + " remove"
				if got := journal(t, x.db, head); !slices.Contains(got, want) {
					t.Fatalf("journal = %v, want %q", got, want)
				}
			}
		})
	}
	t.Run("a grant widened", func(t *testing.T) {
		x := fresh(t)
		before := grantGen(t, x.db, x.s.ID)
		if _, err := x.db.UpdateGrant(x.s.ID, GrantUser, "bob", Rights{Add: true, Edit: true}, "alice", at); err != nil {
			t.Fatal(err)
		}
		if got := grantGen(t, x.db, x.s.ID); got != before {
			t.Fatalf("grant_gen = %d after a widening, want %d", got, before)
		}
	})
	t.Run("a suspended grantee keeps the grant", func(t *testing.T) {
		x := fresh(t)
		yes := true
		if _, err := x.db.UpdateUser("bob", Settings{Disabled: &yes}); err != nil {
			t.Fatal(err)
		}
		if n := countRows(t, x.db, `SELECT count(*) FROM share_user_grants WHERE share_id = ? AND username = 'bob'`, x.s.ID); n != 1 {
			t.Fatalf("bob holds %d grants after a suspension, want 1", n)
		}
	})
	t.Run("bob still viewing through Everyone keeps it", func(t *testing.T) {
		x := fresh(t)
		put(t, x.db, x.s.ID, by("alice"), toGroup(EveryoneID, Rights{}))
		head := journalHead(t, x.db)
		if err := x.db.RemoveGrant(x.s.ID, GrantUser, "bob", "alice", at); err != nil {
			t.Fatal(err)
		}
		for _, l := range journal(t, x.db, head) {
			if strings.HasSuffix(l, " remove") {
				t.Fatalf("journal = %v, want no remove row: bob still views it", journal(t, x.db, head))
			}
		}
	})
}

func TestAGroupGrantOwesEachMemberANotice(t *testing.T) {
	db, s := sharingServer(t)
	mustUser(t, db, "dave")
	put(t, db, s.ID, by("alice"), person("bob", Rights{Share: true}), person("carol", Rights{}))
	if got := noticeLines(t, db); len(got) != 0 {
		t.Fatalf("notices without Notify = %v, want none", got)
	}
	put(t, db, s.ID, notifying("bob", true), toGroup(EveryoneID, Rights{}))
	// Not bob (the granter), not alice (the owner), not carol (who already
	// views it); root and dave are reached for the first time.
	want := []string{"dave added by bob on report slack", "root added by bob on report slack"}
	if got := noticeLines(t, db); !slices.Equal(got, want) {
		t.Fatalf("notices = %v, want %v", got, want)
	}
	if err := db.DropNotice(s.ID, "root", NoticeAdded); err != nil {
		t.Fatal(err)
	}
	if got := noticeLines(t, db); !slices.Equal(got, want[:1]) {
		t.Fatalf("after a drop = %v, want %v", got, want[:1])
	}
	// A grantee who loses View before the notice went out is owed nothing.
	if err := db.RemoveGrant(s.ID, GrantGroup, EveryoneID, "bob", at); err != nil {
		t.Fatal(err)
	}
	if got := noticeLines(t, db); len(got) != 0 {
		t.Fatalf("notices after the grant went = %v, want none", got)
	}
	if got := eventLines(t, db, s.ID); got[len(got)-1] != "bob remove Everyone" {
		t.Fatalf("events = %v, want the group named last", got)
	}
	put(t, db, s.ID, notifying("alice", false), person("dave", Rights{}))
	if got, want := noticeLines(t, db), []string{"dave added by alice on report"}; !slices.Equal(got, want) {
		t.Fatalf("a person's notice = %v, want %v", got, want)
	}
}

func TestDeletingAShareTakesItsGrantsEventsAndNotices(t *testing.T) {
	db, s := sharingServer(t)
	put(t, db, s.ID, notifying("alice", false), person("bob", Rights{}), toGroup(EveryoneID, Rights{}))
	if err := db.RecordShareEvent(s.ID, "bob", "upload", "a.txt", at); err != nil {
		t.Fatal(err)
	}
	if err := db.DeleteShare(s.ID); err != nil {
		t.Fatal(err)
	}
	for _, table := range []string{"share_user_grants", "share_group_grants", "share_events", "share_notices"} {
		if n := countRows(t, db, `SELECT count(*) FROM `+table+` WHERE share_id = ?`, s.ID); n != 0 {
			t.Fatalf("%s holds %d rows of a deleted share", table, n)
		}
	}
}

func TestAPatchChangesOnlyTheSwitchesItNames(t *testing.T) {
	db, s := sharingServer(t)
	put(t, db, s.ID, by("alice"), person("bob", Rights{Add: true, Edit: true}))
	off, on := false, true
	g, err := db.PatchGrant(s.ID, GrantUser, "bob", RightsPatch{Edit: &off, Share: &on}, "alice", at)
	if err != nil {
		t.Fatal(err)
	}
	if want := (Rights{Add: true, Share: true}); g.Rights != want {
		t.Fatalf("patched = %+v, want %+v", g.Rights, want)
	}
	if g, err = db.PatchGrant(s.ID, GrantUser, "bob", RightsPatch{}, "alice", at); err != nil || g.Rights != (Rights{Add: true, Share: true}) {
		t.Fatalf("an empty patch = %+v, %v; want the grant as it was", g.Rights, err)
	}
	// A granter other than the owner sets nothing beyond their own.
	mustUser(t, db, "dave")
	put(t, db, s.ID, by("alice"), person("carol", Rights{Share: true}))
	put(t, db, s.ID, by("carol"), person("dave", Rights{}))
	if _, err := db.PatchGrant(s.ID, GrantUser, "dave", RightsPatch{Add: &on}, "carol", at); !errors.Is(err, ErrNotAllowed) {
		t.Fatalf("carol widening dave past her own: %v, want ErrNotAllowed", err)
	}
	if _, err := db.PatchGrant(s.ID, GrantUser, "nobody", RightsPatch{}, "alice", at); !errors.Is(err, ErrNotFound) {
		t.Fatalf("a patch of no grant: %v, want ErrNotFound", err)
	}
}

func TestAlsoThroughNamesTheGroupGrantsThatReachAPerson(t *testing.T) {
	db := teamsServer(t, false)
	s := mustShare(t, db, CreateOptions{Name: "report", Owner: "alice"})
	design := mustGroup(t, db, "Design", "alice", "bob", "carol")
	ops := mustGroup(t, db, "Ops", "alice", "bob", "carol")
	put(t, db, s.ID, by("alice"), person("bob", Rights{Share: true}), person("carol", Rights{}), toGroup(design.ID, Rights{}))
	// A group grant bob made gives bob nothing, so it is not a way in for him.
	put(t, db, s.ID, by("bob"), toGroup(ops.ID, Rights{}))
	got, err := db.AlsoThrough(s.ID)
	if err != nil {
		t.Fatal(err)
	}
	if b := got["bob"]; !slices.Equal(b, []GroupRef{{design.ID, "Design"}}) {
		t.Fatalf("bob also through %v, want [Design]", b)
	}
	if c := got["carol"]; !slices.Equal(c, []GroupRef{{design.ID, "Design"}, {ops.ID, "Ops"}}) {
		t.Fatalf("carol also through %v, want [Design Ops]", c)
	}
	if _, ok := got["alice"]; ok || len(got) != 2 {
		t.Fatalf("also through = %v, want bob and carol alone", got)
	}
}

func TestAGranterKeepsTheGrantsTheyAddedAfterLosingSightOfThePerson(t *testing.T) {
	db := teamsServer(t, false)
	s := mustShare(t, db, CreateOptions{Name: "report", Owner: "alice"})
	design := mustGroup(t, db, "Design", "alice", "bob", "carol")
	mustUser(t, db, "dave")
	mustGroup(t, db, "Ops", "alice", "dave")
	put(t, db, s.ID, by("alice"), person("bob", Rights{Share: true, Add: true}), person("dave", Rights{Share: true}))
	put(t, db, s.ID, by("bob"), person("carol", Rights{Add: true}))
	if err := db.RemoveGroupMember(design.ID, "carol", at); err != nil {
		t.Fatal(err)
	}
	// bob no longer sees carol, and still changes and removes the grant he made.
	if _, err := db.PatchGrant(s.ID, GrantUser, "carol", RightsPatch{Add: new(bool)}, "bob", at); err != nil {
		t.Fatalf("bob changing his own grant to carol: %v", err)
	}
	// dave never saw carol: her grant is not found for him, as no grant is.
	if _, err := db.PatchGrant(s.ID, GrantUser, "carol", RightsPatch{}, "dave", at); !errors.Is(err, ErrNotFound) {
		t.Fatalf("dave changing carol's grant: %v, want ErrNotFound", err)
	}
	if err := db.RemoveGrant(s.ID, GrantUser, "carol", "dave", at); !errors.Is(err, ErrNotFound) {
		t.Fatalf("dave removing carol's grant: %v, want ErrNotFound", err)
	}
	if err := db.RemoveGrant(s.ID, GrantUser, "carol", "bob", at); err != nil {
		t.Fatalf("bob removing his own grant to carol: %v", err)
	}
	if err := db.RemoveGrant(s.ID, GrantUser, "carol", "dave", at); !errors.Is(err, ErrNotFound) {
		t.Fatalf("dave removing a grant that is gone: %v, want ErrNotFound", err)
	}
}

// Edit includes Add: a grant asked with Edit stores Add with it, a change
// that would leave Edit without Add is refused with nothing written, and
// taking Edit away leaves Add as it is.
func TestEditIncludesAdd(t *testing.T) {
	db, s := sharingServer(t)
	_, _, res, err := db.PutGrants(s.ID, []GrantInput{person("bob", Rights{Edit: true}), toGroup(EveryoneID, Rights{Edit: true, Share: true})}, by("alice"))
	if err != nil {
		t.Fatal(err)
	}
	if res[0].Rights != (Rights{Add: true, Edit: true}) || res[1].Rights != (Rights{Add: true, Edit: true, Share: true}) {
		t.Fatalf("stored = %+v, %+v; want Add with every Edit", res[0].Rights, res[1].Rights)
	}
	gs, err := db.Grants(s.ID)
	if err != nil {
		t.Fatal(err)
	}
	for _, g := range gs {
		if !g.Rights.Add || !g.Rights.Edit {
			t.Fatalf("grant %s %s = %+v, want Add and Edit", g.Kind, g.Name, g.Rights)
		}
	}
	on, off := true, false
	if _, err := db.PatchGrant(s.ID, GrantUser, "bob", RightsPatch{Add: &off}, "alice", at); !errors.Is(err, ErrEditWithoutAdd) || !errors.Is(err, ErrBadRequest) {
		t.Fatalf("taking Add from an Edit grant: %v, want ErrEditWithoutAdd", err)
	}
	if got := accessOf(t, db, s.ID, "bob").Rights; got != (Rights{Add: true, Edit: true, Share: true}) {
		t.Fatalf("bob after a refused change = %+v", got)
	}
	g, err := db.PatchGrant(s.ID, GrantUser, "bob", RightsPatch{Edit: &off}, "alice", at)
	if err != nil || g.Rights != (Rights{Add: true}) {
		t.Fatalf("taking Edit away = %+v, %v; want Add kept", g.Rights, err)
	}
	if _, err := db.PatchGrant(s.ID, GrantUser, "bob", RightsPatch{Add: &off, Edit: &on}, "alice", at); !errors.Is(err, ErrEditWithoutAdd) {
		t.Fatalf("Edit without Add: %v, want ErrEditWithoutAdd", err)
	}
	if g, err := db.PatchGrant(s.ID, GrantUser, "bob", RightsPatch{Add: &off}, "alice", at); err != nil || g.Rights != (Rights{}) {
		t.Fatalf("down to View = %+v, %v", g.Rights, err)
	}
	if _, err := db.PatchGrant(s.ID, GrantUser, "bob", RightsPatch{Edit: &on}, "alice", at); !errors.Is(err, ErrEditWithoutAdd) {
		t.Fatalf("Edit alone on a View grant: %v, want ErrEditWithoutAdd", err)
	}
	if g, err := db.PatchGrant(s.ID, GrantUser, "bob", RightsPatch{Add: &on, Edit: &on}, "alice", at); err != nil || g.Rights != (Rights{Add: true, Edit: true}) {
		t.Fatalf("up to Edit = %+v, %v", g.Rights, err)
	}
}

func TestAGranterNarrowsAGrantAfterTheirOwnSwitchesNarrowed(t *testing.T) {
	db, s := sharingServer(t)
	mustUser(t, db, "dave")
	on, off := true, false
	put(t, db, s.ID, by("alice"), person("bob", Rights{Share: true, Add: true, Edit: true}))
	put(t, db, s.ID, by("bob"), person("carol", Rights{Add: true, Edit: true}))
	if _, err := db.UpdateGrant(s.ID, GrantUser, "bob", Rights{Share: true}, "alice", at); err != nil {
		t.Fatal(err)
	}
	if g, err := db.PatchGrant(s.ID, GrantUser, "carol", RightsPatch{Edit: &off}, "bob", at); err != nil || g.Rights != (Rights{Add: true}) {
		t.Fatalf("bob narrowing carol = %+v, %v; want Add alone", g.Rights, err)
	}
	if _, err := db.PatchGrant(s.ID, GrantUser, "carol", RightsPatch{Edit: &on}, "bob", at); !errors.Is(err, ErrNotAllowed) {
		t.Fatalf("bob widening carol past his own: %v, want ErrNotAllowed", err)
	}
}

func TestAnAddSaysWhetherItIsThePersonsFirstWayIn(t *testing.T) {
	db, s := sharingServer(t)
	design := mustGroup(t, db, "Design", "alice", "bob")
	put(t, db, s.ID, by("alice"), toGroup(design.ID, Rights{}))
	res := put(t, db, s.ID, by("alice"), person("bob", Rights{}), person("carol", Rights{}))
	if res[0].FirstView || !res[1].FirstView {
		t.Fatalf("first view: bob %v (views through Design), carol %v", res[0].FirstView, res[1].FirstView)
	}
}

func TestGrantCountCountsEveryRow(t *testing.T) {
	db, s := sharingServer(t)
	count := func() int {
		t.Helper()
		n, err := db.GrantCount(s.ID)
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	if n := count(); n != 0 {
		t.Fatalf("a share with no grant counts %d", n)
	}
	put(t, db, s.ID, by("alice"), person("bob", Rights{}), person("carol", Rights{Add: true}), toGroup(EveryoneID, Rights{}))
	if n := count(); n != 3 {
		t.Fatalf("two people and a group count %d, want 3", n)
	}
}

// The pusher asks for the owed notices on every pass: the read takes the
// oldest notice of each act, then the oldest of the rest, from the
// share_notices_at index, in its order, and neither reads every notice nor
// sorts.
func TestOwedNoticesReadsTheOldestFromTheirIndex(t *testing.T) {
	db, s := sharingServer(t)
	rows, err := db.r.Query(`EXPLAIN QUERY PLAN `+owedNotices, 200)
	if err != nil {
		t.Fatal(err)
	}
	var plan []string
	if err := eachRow(rows, func() error {
		var id, parent, unused int
		var detail string
		if err := rows.Scan(&id, &parent, &unused, &detail); err != nil {
			return err
		}
		plan = append(plan, detail)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if want := []string{"SCAN n USING INDEX share_notices_at", "SEARCH s USING PRIMARY KEY (id=?)"}; !slices.Equal(plan, want) {
		t.Fatalf("the plan of OwedNotices = %q, want %q", plan, want)
	}
	rows, err = db.r.Query(`EXPLAIN QUERY PLAN `+owedNoticeAfter, 0, "")
	if err != nil {
		t.Fatal(err)
	}
	plan = nil
	if err := eachRow(rows, func() error {
		var id, parent, unused int
		var detail string
		if err := rows.Scan(&id, &parent, &unused, &detail); err != nil {
			return err
		}
		plan = append(plan, detail)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if want := []string{"SEARCH n USING INDEX share_notices_at ((at,share_id)>(?,?))", "SEARCH s USING PRIMARY KEY (id=?)"}; !slices.Equal(plan, want) {
		t.Fatalf("the plan of the next act's notice = %q, want %q", plan, want)
	}
	// The oldest notice of each act (a time and a share), oldest act first,
	// then the rest oldest first, then by account and kind, at most the limit.
	other := mustShare(t, db, CreateOptions{Name: "second", Owner: "alice"})
	execRaw(t, db, `INSERT INTO share_notices(share_id, username, kind, actor, slack, at) VALUES
		(?1, 'carol', 'added', 'alice', 0, 30), (?1, 'bob', 'added', 'alice', 1, 30), (?2, 'bob', 'owner', 'root', 0, 20),
		(?2, 'bob', 'added', 'alice', 0, 20), (?1, 'bob', 'owner', 'alice', 0, 10)`, s.ID, other.ID)
	line := func(n Notice) string { return fmt.Sprintf("%d %s %s %s", toNS(n.At), n.ShareName, n.Username, n.Kind) }
	want := []string{"10 report bob owner", "20 second bob added", "30 report bob added", "20 second bob owner", "30 report carol added"}
	for _, limit := range []int{0, 3} {
		got, err := db.OwedNotices(limit)
		if err != nil {
			t.Fatal(err)
		}
		var lines []string
		for _, n := range got {
			lines = append(lines, line(n))
		}
		w := want
		if limit > 0 {
			w = want[:limit]
		}
		if !slices.Equal(lines, w) {
			t.Fatalf("OwedNotices(%d) = %q, want %q", limit, lines, w)
		}
	}
}

// A grant to a large group owes a notice to each member under one act; a
// later act's notice is among the first the pusher takes, not behind them.
func TestALargeActsNoticesDoNotHoldBackAnotherAct(t *testing.T) {
	db, s := sharingServer(t)
	other := mustShare(t, db, CreateOptions{Name: "second", Owner: "alice"})
	execRaw(t, db, `WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i < 300)
		INSERT INTO users(username, password_hash, role, created_at) SELECT 'm' || i, 'x', 'user', 1 FROM n`)
	execRaw(t, db, `INSERT INTO share_notices(share_id, username, kind, actor, slack, at)
		SELECT ?, username, 'added', 'alice', 0, 10 FROM users WHERE username LIKE 'm%'`, s.ID)
	execRaw(t, db, `INSERT INTO share_notices(share_id, username, kind, actor, slack, at) VALUES(?, 'bob', 'added', 'alice', 0, 20)`, other.ID)
	got, err := db.OwedNotices(50)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 50 {
		t.Fatalf("%d notices, want 50", len(got))
	}
	if got[1].ShareID != other.ID || got[1].Username != "bob" {
		t.Fatalf("the second notice = %+v, want bob's of the later act", got[1])
	}
}

// The counts of a page of 500 share ids agree with GrantCount for every id:
// people and groups both counted, a share with no grant absent, an id naming
// no share absent, and an empty page answers nothing.
func TestGrantCountsAgreesWithGrantCountForEveryShareOfAPage(t *testing.T) {
	db, s := sharingServer(t)
	put(t, db, s.ID, by("alice"), person("bob", Rights{}), person("carol", Rights{Add: true}), toGroup(EveryoneID, Rights{}))
	ids := []string{s.ID}
	for i := 0; i < 499; i++ {
		other := mustShare(t, db, CreateOptions{Name: "n", Owner: "alice"})
		if i%3 == 0 {
			put(t, db, other.ID, by("alice"), person("bob", Rights{}))
		}
		ids = append(ids, other.ID)
	}
	ids = append(ids, "0123456789abcdef0123456789abcdef")
	got, err := db.GrantCounts(ids)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range ids {
		want, err := db.GrantCount(id)
		if err != nil {
			t.Fatal(err)
		}
		if got[id] != want {
			t.Fatalf("GrantCounts[%s] = %d, GrantCount = %d", id, got[id], want)
		}
		if _, present := got[id]; present == (want == 0) {
			t.Fatalf("share %s with %d grants: present = %v", id, want, present)
		}
	}
	if got[s.ID] != 3 {
		t.Fatalf("the first share counts %d, want 3", got[s.ID])
	}
	if none, err := db.GrantCounts(nil); err != nil || len(none) != 0 {
		t.Fatalf("an empty page = %v, %v", none, err)
	}
}

// The page's count reads each grants table by its primary key on the share
// id, never scanning the table.
func TestGrantCountsReadsTheGrantIndexes(t *testing.T) {
	db, _ := sharingServer(t)
	rows, err := db.r.Query(`EXPLAIN QUERY PLAN `+grantCountsQuery(3), "a", "b", "c", "a", "b", "c")
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var plan string
	for rows.Next() {
		var id, parent, unused int
		var detail string
		if err := rows.Scan(&id, &parent, &unused, &detail); err != nil {
			t.Fatal(err)
		}
		plan += detail + "\n"
	}
	if strings.Contains(plan, "SCAN share_user_grants") || strings.Contains(plan, "SCAN share_group_grants") {
		t.Fatalf("the page's count scans a grants table:\n%s", plan)
	}
	t.Logf("plan:\n%s", plan)
}
