package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	companylogin "hyperdrop/server/internal/login"
	"hyperdrop/server/internal/login/slacktest"
	"hyperdrop/server/internal/metadb"
)

// The daily sync: when a run is due, what a run does with the directory's
// whole listing, the guard against a listing that cannot be right, and what
// the administrator sees of it.

// syncFlow is a server with a company login reaching a fake Slack
// whose paced reads run on a clock that never sleeps.
func syncFlow(t *testing.T) (slackFlow, *slacktest.Clock) {
	t.Helper()
	s := newSlackFlow(t, false)
	c := slacktest.NewClock(time.Now())
	s.f.hd.logins.clock = c
	return s, c
}

// person makes the account name bound to subject at the login id, signed
// in on a device when signedIn, and answers that device's token ("" for
// none).
func person(t *testing.T, f webFixture, id, name, subject string, signedIn bool) string {
	t.Helper()
	if _, _, err := f.db.CreateUser(name, name+"-pw", metadb.RoleUser, metadb.Settings{}); err != nil {
		t.Fatal(err)
	}
	bindTo(t, f, id, name, subject)
	if !signedIn {
		return ""
	}
	tok, err := f.db.MintToken(name, "test")
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

// sync runs the login id's sync at now and fails unless it recorded a run.
func (s slackFlow) sync(t *testing.T, now time.Time) metadb.SyncRun {
	t.Helper()
	run := s.f.hd.syncProvider(context.Background(), s.id, now)
	if run.StartedAt.IsZero() || run.FinishedAt == nil {
		t.Fatalf("no run was recorded: %+v", run)
	}
	return run
}

// runs is the login id's kept runs, newest first.
func runs(t *testing.T, f webFixture, id string) []metadb.SyncRun {
	t.Helper()
	rs, err := f.db.SyncRuns(id, 0)
	if err != nil {
		t.Fatal(err)
	}
	return rs
}

// wantRun fails unless run is complete or not as complete, with the error
// syncErr.
func wantRun(t *testing.T, run metadb.SyncRun, complete bool, syncErr string) {
	t.Helper()
	if run.Complete != complete || run.Error != syncErr {
		t.Fatalf("run complete %v, error %q; want %v, %q (%+v)", run.Complete, run.Error, complete, syncErr, run)
	}
}

// emptyDirectory points the login at a new fake Slack that lists nobody.
func emptyDirectory(t *testing.T, s slackFlow, c *slacktest.Clock) *slacktest.Fake {
	t.Helper()
	other := slacktest.New(t)
	s.f.hd.logins = newLoginRegistry(s.f.db, other.Endpoints())
	s.f.hd.logins.clock = c
	return other
}

func TestTheSlotIsBetweenTwoAndFive(t *testing.T) {
	day := time.Date(2026, 11, 20, 13, 45, 0, 0, time.Local)
	minutes := map[int]bool{}
	for i := range 1000 {
		slot := syncSlot(fmt.Sprintf("server-%d", i), day)
		y, m, d := slot.Date()
		if y != 2026 || m != 11 || d != 20 || slot.Hour() < 2 || slot.Hour() > 4 || slot.Location() != time.Local {
			t.Fatalf("server-%d's slot %v is not 02:00-04:59 on the day", i, slot)
		}
		if again := syncSlot(fmt.Sprintf("server-%d", i), day.Add(9*time.Hour)); !again.Equal(slot) {
			t.Fatalf("server-%d's slot moves within the day: %v, %v", i, slot, again)
		}
		minutes[slot.Hour()*60+slot.Minute()] = true
	}
	if len(minutes) < 100 {
		t.Fatalf("1000 servers share %d minutes, want at least 100", len(minutes))
	}
}

func TestSyncDueOncePerDay(t *testing.T) {
	slot := time.Date(2026, 11, 20, 3, 17, 0, 0, time.Local)
	if syncDue(metadb.SyncRun{}, false, slot, slot.Add(-time.Minute)) {
		t.Fatal("due before the slot")
	}
	if !syncDue(metadb.SyncRun{}, false, slot, slot) || !syncDue(metadb.SyncRun{}, false, slot, slot.Add(20*time.Hour)) {
		t.Fatal("not due after the slot with no run")
	}
	yesterday := metadb.SyncRun{StartedAt: slot.Add(-24 * time.Hour), Complete: true}
	if !syncDue(yesterday, true, slot, slot.Add(time.Minute)) {
		t.Fatal("yesterday's run makes today's not due")
	}
	done := metadb.SyncRun{StartedAt: slot.Add(time.Minute), Complete: true}
	if syncDue(done, true, slot, slot.Add(23*time.Hour)) {
		t.Fatal("due again on the day of a complete run")
	}
	if !syncDue(done, true, slot.Add(24*time.Hour), slot.Add(24*time.Hour)) {
		t.Fatal("not due at tomorrow's slot")
	}
	failed := metadb.SyncRun{StartedAt: slot.Add(time.Minute), Error: syncErrUnreachable}
	if syncDue(failed, true, slot, failed.StartedAt.Add(59*time.Minute)) {
		t.Fatal("an incomplete run is retried within the hour")
	}
	if !syncDue(failed, true, slot, failed.StartedAt.Add(time.Hour)) {
		t.Fatal("an incomplete run is not retried after an hour")
	}
	unfinished := metadb.SyncRun{StartedAt: slot.Add(time.Minute)}
	if !syncDue(unfinished, true, slot, unfinished.StartedAt.Add(time.Hour)) {
		t.Fatal("a run that never finished is not retried after an hour")
	}
}

// Before today's slot the slot that counts is yesterday's, so a run that
// ended incomplete is retried after an hour until the next day's slot.
func TestTheSlotThatCountsIsTheLastOneReached(t *testing.T) {
	s, _ := syncFlow(t)
	id := s.f.hd.fs.ServerID()
	today := syncSlot(id, time.Now())
	if got := s.f.hd.syncSlotAt(today); !got.Equal(today) {
		t.Fatalf("at the slot = %v, want %v", got, today)
	}
	before := today.Add(-time.Minute)
	if got, want := s.f.hd.syncSlotAt(before), syncSlot(id, today.AddDate(0, 0, -1)); !got.Equal(want) {
		t.Fatalf("before today's slot = %v, want yesterday's %v", got, want)
	}
	s.f.hd.dep.RosterRecheckEvery = 2 * time.Second
	if got := s.f.hd.syncSlotAt(today); !got.Equal(today.Add(-2 * time.Second)) {
		t.Fatalf("with the test interval = %v, want the interval ago", got)
	}
}

func TestTheSyncSignsOutALeaverWithoutASession(t *testing.T) {
	s, _ := syncFlow(t)
	f := s.f
	bindTo(t, f, s.id, "alice", anna.ID)
	person(t, f, s.id, "carol", bob.ID, false)
	gusTok := person(t, f, s.id, "gus", guest.ID, true)
	gone := bob
	gone.Deleted = true
	s.fake.AddUser(gone)
	now := time.Now()
	run := s.sync(t, now)
	wantRun(t, run, true, "")
	// anna and the admin's own Slack account; bob left, gus is a guest.
	if run.Members != 2 || run.SignedOut != 1 || run.PicksLeft != 0 {
		t.Fatalf("run %+v: want 2 members and 1 signed out", run)
	}
	checkedAt(t, f, s.id, bob.ID, "deactivated", now)
	checkedAt(t, f, s.id, guest.ID, "guest", now)
	checkedAt(t, f, s.id, anna.ID, "member", now)
	if meCode(t, f, gusTok) != http.StatusUnauthorized || meCode(t, f, f.aliceDevice) != http.StatusOK {
		t.Fatal("the guest is not signed out, or the member is")
	}

	// The next day the leavers are recorded again and nobody is counted.
	if again := s.sync(t, now.Add(24*time.Hour)); again.SignedOut != 0 || again.Error != "" {
		t.Fatalf("the next run %+v: want nobody signed out", again)
	}
}

func TestAbsentFromEveryWorkspaceIsNotAMember(t *testing.T) {
	s, _ := syncFlow(t)
	f := s.f
	bindTo(t, f, s.id, "alice", anna.ID)
	tok := person(t, f, s.id, "dave", "U7", true)
	now := time.Now()
	run := s.sync(t, now)
	wantRun(t, run, true, "")
	checkedAt(t, f, s.id, "U7", "not_in_tenant", now)
	if meCode(t, f, tok) != http.StatusUnauthorized || run.SignedOut != 1 {
		t.Fatalf("someone no workspace lists is not signed out: %+v", run)
	}
}

// One person a guest in one ticked workspace and a member of the other is
// a member; a guest in both is not.
func TestSweepMergesTwoWorkspaces(t *testing.T) {
	s, _ := syncFlow(t)
	f := s.f
	s.fake.SetEnterprise("E1", "T1", "T2")
	if err := f.db.SetProviderCredentials(s.id, slacktest.ClientID, providerLabel, "E1",
		[]metadb.LoginTenant{{ID: "T1", Label: "One"}, {ID: "T2", Label: "Two"}},
		metadb.ProviderSecrets{ClientSecret: slacktest.ClientSecret, RosterToken: slacktest.BotToken}, "", time.Now()); err != nil {
		t.Fatal(err)
	}
	f.hd.logins.forget(s.id)
	s.fake.AddUser(slacktest.User{ID: "W1", TeamID: "T1", Name: "ann", EnterpriseTeams: []string{"T1"}})
	s.fake.AddUser(slacktest.User{ID: "W2", TeamID: "T2", Name: "ben", EnterpriseTeams: []string{"T2"}})
	s.fake.AddUser(slacktest.User{ID: "W3", TeamID: "T1", Name: "pat", EnterpriseTeams: []string{"T1", "T2"}, GuestIn: []string{"T1"}})
	s.fake.AddUser(slacktest.User{ID: "W4", TeamID: "T1", Name: "gil", EnterpriseTeams: []string{"T1", "T2"}, GuestIn: []string{"T1", "T2"}})
	patTok := person(t, f, s.id, "pat", "W3", true)
	gilTok := person(t, f, s.id, "gil", "W4", true)
	now := time.Now()
	run := s.sync(t, now)
	wantRun(t, run, true, "")
	checkedAt(t, f, s.id, "W3", "member", now)
	checkedAt(t, f, s.id, "W4", "guest", now)
	if meCode(t, f, patTok) != http.StatusOK || meCode(t, f, gilTok) != http.StatusUnauthorized {
		t.Fatal("member did not win across the two workspaces")
	}
	if run.Members != 3 {
		t.Fatalf("members = %d, want ann, ben and pat once each", run.Members)
	}
}

// A listing that stops part way judges nobody: nothing is recorded, nobody
// is signed out, no pick is marked, and the run says why it stopped.
func TestAnIncompleteRunChangesNothing(t *testing.T) {
	s, _ := syncFlow(t)
	f := s.f
	for i := range 250 {
		s.fake.AddUser(slacktest.User{ID: fmt.Sprintf("UX%03d", i), TeamID: slacktest.Team, Name: fmt.Sprintf("x%d", i)})
	}
	bindTo(t, f, s.id, "alice", anna.ID)
	gusTok := person(t, f, s.id, "gus", guest.ID, true)
	daveTok := person(t, f, s.id, "dave", "U7", true)
	if _, err := f.db.PutPick(metadb.Pick{ProviderID: s.id, Subject: "U8", PickedBy: metadb.DefaultAdminName, PickedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	s.fake.FailPage("users.list", 2)
	run := s.sync(t, time.Now())
	wantRun(t, run, false, syncErrUnreachable)
	if run.SignedOut != 0 || run.PicksLeft != 0 || run.Members != 200-1 {
		t.Fatalf("run %+v: want nobody signed out and the first page's 199 members read", run)
	}
	for _, subject := range []string{anna.ID, guest.ID, "U7"} {
		checkedAt(t, f, s.id, subject, "", time.Time{})
	}
	if meCode(t, f, gusTok) != http.StatusOK || meCode(t, f, daveTok) != http.StatusOK {
		t.Fatal("an incomplete run signed someone out")
	}
	if p, err := f.db.PickOf(s.id, "U8"); err != nil || p.LeftAt != nil {
		t.Fatalf("the pick after an incomplete run: %+v, %v", p, err)
	}
}

func TestRetryAfterIsHonoured(t *testing.T) {
	s, c := syncFlow(t)
	s.fake.RateLimit("users.list", 1, 3*time.Second)
	run := s.sync(t, time.Now())
	wantRun(t, run, true, "")
	if got := c.Slept(); !slices.Equal(got, []time.Duration{3 * time.Second}) {
		t.Fatalf("the sync waited %v, want the 3 s Slack asked for", got)
	}
}

func TestALongRetryAfterEndsTheRun(t *testing.T) {
	s, c := syncFlow(t)
	tok := person(t, s.f, s.id, "dave", "U7", true)
	s.fake.RateLimit("users.list", 1, 200*time.Second)
	run := s.sync(t, time.Now())
	wantRun(t, run, false, syncErrRateLimited)
	if len(c.Slept()) != 0 || meCode(t, s.f, tok) != http.StatusOK {
		t.Fatalf("the sync waited %v or signed someone out", c.Slept())
	}
}

// Review Focus 4: a workspace answering an empty listing (the app removed
// from it, another workspace's id) would sign everyone out: nothing is
// written and the administrator sees why. A listing that does hold members
// but would end the sign-ins of most of the people last known as members
// leaves those people signed in and unrecorded.
func TestTooManyLeaversChangesNothing(t *testing.T) {
	s, c := syncFlow(t)
	f := s.f
	toks := map[string]string{}
	for i := range 12 {
		name := fmt.Sprintf("p%02d", i)
		toks[name] = person(t, f, s.id, name, fmt.Sprintf("UP%02d", i), true)
	}
	if _, err := f.db.PutPick(metadb.Pick{ProviderID: s.id, Subject: "U8", PickedBy: metadb.DefaultAdminName, PickedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	signedIn := func() {
		t.Helper()
		for name, tok := range toks {
			if meCode(t, f, tok) != http.StatusOK {
				t.Fatalf("%s was signed out", name)
			}
		}
		for i := range 12 {
			checkedAt(t, f, s.id, fmt.Sprintf("UP%02d", i), "", time.Time{})
		}
		if p, err := f.db.PickOf(s.id, "U8"); err != nil || p.LeftAt != nil {
			t.Fatalf("the pick: %+v, %v", p, err)
		}
	}

	// The workspace lists nobody.
	fake := s.fake
	emptyDirectory(t, s, c)
	run := s.sync(t, time.Now())
	wantRun(t, run, true, syncErrNoMembers)
	if run.SignedOut != 0 || run.PicksLeft != 0 || run.Members != 0 {
		t.Fatalf("run %+v", run)
	}
	signedIn()

	// The workspace lists its members (anna, bob, the admin's own account)
	// and none of the twelve, every one of whom is signed in.
	f.hd.logins = newLoginRegistry(f.db, fake.Endpoints())
	f.hd.logins.clock = c
	for day := range 2 {
		run = s.sync(t, time.Now().Add(time.Duration(day+1)*24*time.Hour))
		wantRun(t, run, true, syncErrTooManyLeavers)
		if run.SignedOut != 0 || run.PicksLeft != 0 || run.Members != 3 {
			t.Fatalf("day %d: run %+v", day+1, run)
		}
		signedIn()
	}
}

// When the guard trips, only the signed-in people the listing calls gone
// are left alone: everyone else's answer is recorded, so people who are
// simply gone stop counting, and the guard trips again the next day only
// for the signed-in ones.
func TestATrippedGuardRecordsWhatEndsNothing(t *testing.T) {
	s, _ := syncFlow(t)
	f := s.f
	toks := map[string]string{}
	for i := range 12 {
		subject := fmt.Sprintf("UM%02d", i)
		name := fmt.Sprintf("m%02d", i)
		// 0-7 gone and signed in, 8-9 gone and signed in nowhere, 10-11 members and signed in.
		s.fake.AddUser(slacktest.User{ID: subject, TeamID: slacktest.Team, Name: name, Deleted: i < 10})
		toks[subject] = person(t, f, s.id, name, subject, i < 8 || i >= 10)
	}
	now := time.Now()
	for day := range 2 {
		at := now.Add(time.Duration(day) * 24 * time.Hour)
		run := s.sync(t, at)
		wantRun(t, run, true, syncErrTooManyLeavers)
		if run.SignedOut != 0 || run.PicksLeft != 0 {
			t.Fatalf("day %d: run %+v", day+1, run)
		}
		for i := range 12 {
			subject := fmt.Sprintf("UM%02d", i)
			switch {
			case i < 8:
				checkedAt(t, f, s.id, subject, "", time.Time{})
				if meCode(t, f, toks[subject]) != http.StatusOK {
					t.Fatalf("day %d: %s was signed out", day+1, subject)
				}
			case i < 10:
				checkedAt(t, f, s.id, subject, "deactivated", at)
			default:
				checkedAt(t, f, s.id, subject, "member", at)
			}
		}
	}
}

// Thirty people last known as members, sixteen of them gone and signed in
// nowhere: the listing ends nothing, so the guard has nothing to weigh, and
// the sixteen are recorded gone.
func TestSessionlessLeaversNeverTripTheGuard(t *testing.T) {
	s, _ := syncFlow(t)
	f := s.f
	long := time.Now().Add(-48 * time.Hour)
	for i := range 30 {
		subject := fmt.Sprintf("US%02d", i)
		name := fmt.Sprintf("s%02d", i)
		s.fake.AddUser(slacktest.User{ID: subject, TeamID: slacktest.Team, Name: name, Deleted: i < 16})
		person(t, f, s.id, name, subject, i >= 16)
		if err := f.db.RecordCheck(s.id, subject, "member", false, long); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Now()
	run := s.sync(t, now)
	wantRun(t, run, true, "")
	if run.SignedOut != 0 {
		t.Fatalf("run %+v: want nothing ended", run)
	}
	for i := range 30 {
		want := "member"
		if i < 16 {
			want = "deactivated"
		}
		checkedAt(t, f, s.id, fmt.Sprintf("US%02d", i), want, now)
	}
}

// Twelve people last known as members, seven gone, two of those signed in:
// two is not more than half of twelve, so the five are recorded and the two
// signed out.
func TestAFewSignedInLeaversAreSignedOut(t *testing.T) {
	s, _ := syncFlow(t)
	f := s.f
	toks := map[string]string{}
	for i := range 12 {
		subject := fmt.Sprintf("UF%02d", i)
		name := fmt.Sprintf("f%02d", i)
		s.fake.AddUser(slacktest.User{ID: subject, TeamID: slacktest.Team, Name: name, Deleted: i < 7})
		toks[subject] = person(t, f, s.id, name, subject, i < 2 || i >= 7)
	}
	now := time.Now()
	run := s.sync(t, now)
	wantRun(t, run, true, "")
	if run.SignedOut != 2 {
		t.Fatalf("signed out %d, want the two signed-in leavers", run.SignedOut)
	}
	for i := range 12 {
		subject := fmt.Sprintf("UF%02d", i)
		if i < 7 {
			checkedAt(t, f, s.id, subject, "deactivated", now)
		} else {
			checkedAt(t, f, s.id, subject, "member", now)
		}
		if tok := toks[subject]; tok != "" {
			want := http.StatusOK
			if i < 2 {
				want = http.StatusUnauthorized
			}
			if code := meCode(t, f, tok); code != want {
				t.Fatalf("%s's device = %d, want %d", subject, code, want)
			}
		}
	}
}

// A listing whose only person is Slack's own bot holds no member.
func TestAListingOfSlackbotAloneHasNoMember(t *testing.T) {
	s, c := syncFlow(t)
	f := s.f
	tok := person(t, f, s.id, "dave", "U7", true)
	other := emptyDirectory(t, s, c)
	other.AddUser(slacktest.User{ID: "USLACKBOT", TeamID: slacktest.Team, Name: "slackbot"})
	run := s.sync(t, time.Now())
	wantRun(t, run, true, syncErrNoMembers)
	if run.Members != 0 || meCode(t, f, tok) != http.StatusOK {
		t.Fatalf("run %+v signed someone out, or counted the bot", run)
	}
	checkedAt(t, f, s.id, "U7", "", time.Time{})
}

// Of two ticked workspaces, one listing Slack's own bot alone has no
// member: the run believes none of the listing and signs nobody out.
func TestAWorkspaceOfSlackbotAloneChangesNothing(t *testing.T) {
	s, _ := syncFlow(t)
	f := s.f
	s.fake.SetEnterprise("E1", "T1", "T2")
	if err := f.db.SetProviderCredentials(s.id, slacktest.ClientID, providerLabel, "E1",
		[]metadb.LoginTenant{{ID: "T1", Label: "One"}, {ID: "T2", Label: "Two"}},
		metadb.ProviderSecrets{ClientSecret: slacktest.ClientSecret, RosterToken: slacktest.BotToken}, "", time.Now()); err != nil {
		t.Fatal(err)
	}
	f.hd.logins.forget(s.id)
	s.fake.AddUser(slacktest.User{ID: "W1", TeamID: "T1", Name: "ann", EnterpriseTeams: []string{"T1"}})
	s.fake.AddUser(slacktest.User{ID: "USLACKBOT", TeamID: "T2", Name: "slackbot", EnterpriseTeams: []string{"T2"}})
	tok := person(t, f, s.id, "dave", "W7", true)
	run := s.sync(t, time.Now())
	wantRun(t, run, true, syncErrNoMembers)
	if meCode(t, f, tok) != http.StatusOK || run.SignedOut != 0 {
		t.Fatalf("run %+v signed someone out", run)
	}
	checkedAt(t, f, s.id, "W7", "", time.Time{})
}

// A complete listing in which a ticked workspace has no member at all is
// not believed, however few people are bound: nothing is written, the run
// is complete (not retried within the day) and says so.
func TestAWorkspaceWithNoMemberChangesNothing(t *testing.T) {
	s, c := syncFlow(t)
	f := s.f
	tok := person(t, f, s.id, "dave", "U7", true)
	other := emptyDirectory(t, s, c)
	run := s.sync(t, time.Now())
	wantRun(t, run, true, syncErrNoMembers)
	if meCode(t, f, tok) != http.StatusOK || run.SignedOut != 0 {
		t.Fatal("an empty listing signed someone out")
	}
	checkedAt(t, f, s.id, "U7", "", time.Time{})

	// Listing only people of another workspace is the same.
	other.AddUser(slacktest.User{ID: "U7", TeamID: "T9", Name: "dave"})
	run = s.sync(t, time.Now().Add(time.Hour))
	wantRun(t, run, true, syncErrNoMembers)
	if meCode(t, f, tok) != http.StatusOK {
		t.Fatal("a listing with no member signed someone out")
	}
}

// The guard counts the people whose membership the run would end, out of
// those last known as members: people recorded as gone long ago neither
// trip it nor dilute it.
func TestTheGuardCountsOnlyPeopleItWouldEnd(t *testing.T) {
	for _, c := range []struct {
		current, leaving int
		trips            bool
	}{
		{10, 6, true}, {10, 5, false}, {12, 12, true}, {9, 9, false}, {20, 5, false}, {20, 11, true}, {0, 0, false},
	} {
		if got := tooManyLeavers(c.current, c.leaving); got != c.trips {
			t.Errorf("%d of %d leaving: trips = %v, want %v", c.leaving, c.current, got, c.trips)
		}
	}

	s, _ := syncFlow(t)
	f := s.f
	long := time.Now().Add(-30 * 24 * time.Hour)
	for i := range 40 {
		subject := fmt.Sprintf("UL%02d", i)
		person(t, f, s.id, fmt.Sprintf("l%02d", i), subject, false)
		if err := f.db.RecordCheck(s.id, subject, "deactivated", true, long); err != nil {
			t.Fatal(err)
		}
	}
	var toks []string
	for i := range 20 {
		subject := fmt.Sprintf("UC%02d", i)
		u := slacktest.User{ID: subject, TeamID: slacktest.Team, Name: fmt.Sprintf("c%02d", i)}
		u.Deleted = i < 5
		s.fake.AddUser(u)
		toks = append(toks, person(t, f, s.id, u.Name, subject, true))
		if err := f.db.RecordCheck(s.id, subject, "member", false, long); err != nil {
			t.Fatal(err)
		}
	}
	run := s.sync(t, time.Now())
	wantRun(t, run, true, "")
	if run.SignedOut != 5 {
		t.Fatalf("signed out %d, want the 5 new leavers alone", run.SignedOut)
	}
	for i, tok := range toks {
		want := http.StatusOK
		if i < 5 {
			want = http.StatusUnauthorized
		}
		if code := meCode(t, f, tok); code != want {
			t.Fatalf("c%02d's device = %d, want %d", i, code, want)
		}
	}

	// Ten people last known as members, six of them gone now: too many.
	s2, _ := syncFlow(t)
	var toks2 []string
	for i := range 10 {
		subject := fmt.Sprintf("UT%02d", i)
		u := slacktest.User{ID: subject, TeamID: slacktest.Team, Name: fmt.Sprintf("t%02d", i), Deleted: i < 6}
		s2.fake.AddUser(u)
		toks2 = append(toks2, person(t, s2.f, s2.id, u.Name, subject, true))
	}
	run = s2.sync(t, time.Now())
	wantRun(t, run, true, syncErrTooManyLeavers)
	for _, tok := range toks2 {
		if meCode(t, s2.f, tok) != http.StatusOK {
			t.Fatal("a run the guard stopped signed someone out")
		}
	}
}

func TestPicksWhoLeftAreMarked(t *testing.T) {
	s, _ := syncFlow(t)
	f := s.f
	now := time.Now()
	for _, subject := range []string{anna.ID, bob.ID, guest.ID, "U7"} {
		if _, err := f.db.PutPick(metadb.Pick{ProviderID: s.id, Subject: subject, PickedBy: metadb.DefaultAdminName, PickedAt: now}); err != nil {
			t.Fatal(err)
		}
	}
	gone := bob
	gone.Deleted = true
	s.fake.AddUser(gone)
	run := s.sync(t, now)
	wantRun(t, run, true, "")
	if run.PicksLeft != 3 {
		t.Fatalf("picks left = %d, want bob, the guest and the one no workspace lists", run.PicksLeft)
	}
	for subject, left := range map[string]bool{anna.ID: false, bob.ID: true, guest.ID: true, "U7": true} {
		p, err := f.db.PickOf(s.id, subject)
		if err != nil || (p.LeftAt != nil) != left || (left && !p.LeftAt.Equal(now)) {
			t.Fatalf("the pick of %s: %+v, %v; want left %v", subject, p, err, left)
		}
	}
}

func TestPicksWhoCameBackAreCleared(t *testing.T) {
	s, _ := syncFlow(t)
	f := s.f
	now := time.Now()
	if _, err := f.db.PutPick(metadb.Pick{ProviderID: s.id, Subject: bob.ID, PickedBy: metadb.DefaultAdminName, PickedAt: now}); err != nil {
		t.Fatal(err)
	}
	gone := bob
	gone.Deleted = true
	s.fake.AddUser(gone)
	s.sync(t, now)
	if p, err := f.db.PickOf(s.id, bob.ID); err != nil || p.LeftAt == nil {
		t.Fatalf("the pick was not marked: %+v, %v", p, err)
	}
	s.fake.AddUser(bob)
	run := s.sync(t, now.Add(24*time.Hour))
	if p, err := f.db.PickOf(s.id, bob.ID); err != nil || p.LeftAt != nil || run.PicksLeft != 0 {
		t.Fatalf("the pick of someone back: %+v, %v (run %+v)", p, err, run)
	}
}

func TestTheProviderShowsTheDailyCheck(t *testing.T) {
	s, _ := syncFlow(t)
	f := s.f
	if v := s.adminView(t); v.DailyCheck != nil || v.Syncs != nil {
		t.Fatalf("before any run: dailyCheck %+v, syncs %+v", v.DailyCheck, v.Syncs)
	}
	raw := doReq(t, f.h, "GET", providerPath(s.id, ""), testToken, "").Body.String()
	if strings.Contains(raw, `"dailyCheck"`) || strings.Contains(raw, `"syncs"`) {
		t.Fatalf("before any run the login names the daily check: %s", raw)
	}
	person(t, f, s.id, "dave", "U7", true)
	first := time.Now().Add(-24 * time.Hour)
	s.fake.FailPage("users.list", 1)
	s.sync(t, first)
	s.fake.FailPage("users.list", 0)
	s.sync(t, first.Add(24*time.Hour))
	v := s.adminView(t)
	d := v.DailyCheck
	if d == nil || !d.Complete || d.Members != 3 || d.SignedOut != 1 || d.PicksLeft != 0 || d.Error != "" ||
		d.At.Before(first.Add(24*time.Hour)) {
		t.Fatalf("dailyCheck = %+v", d)
	}
	if len(v.Syncs) != 2 || !v.Syncs[0].StartedAt.After(v.Syncs[1].StartedAt) || v.Syncs[1].Error != syncErrUnreachable ||
		v.Syncs[1].Complete || v.Syncs[1].FinishedAt == nil {
		t.Fatalf("syncs = %+v, want the two runs newest first", v.Syncs)
	}
	for range 40 {
		first = first.Add(-time.Hour)
		s.sync(t, first)
	}
	if v := s.adminView(t); len(v.Syncs) != syncHistoryShown {
		t.Fatalf("%d runs shown, want %d", len(v.Syncs), syncHistoryShown)
	}
}

func TestAProviderTurnedOffIsNotSynced(t *testing.T) {
	s, _ := syncFlow(t)
	if _, err := s.f.db.SetProviderEnabled(s.id, false, false, time.Time{}); err != nil {
		t.Fatal(err)
	}
	s.f.hd.syncDuePass(context.Background(), time.Now())
	if run := s.f.hd.syncProvider(context.Background(), s.id, time.Now()); !run.StartedAt.IsZero() {
		t.Fatalf("a login turned off ran: %+v", run)
	}
	if rs := runs(t, s.f, s.id); len(rs) != 0 {
		t.Fatalf("runs of a login turned off: %+v", rs)
	}
	if _, err := s.f.db.SetProviderEnabled(s.id, true, false, time.Time{}); err != nil {
		t.Fatal(err)
	}
	s.f.hd.syncDuePass(context.Background(), time.Now())
	if rs := runs(t, s.f, s.id); len(rs) != 1 {
		t.Fatalf("%d runs once the login is on, want 1", len(rs))
	}
}

// A pass runs a login whose sync is due and not one that ran today.
func TestThePassRunsWhatIsDue(t *testing.T) {
	s, _ := syncFlow(t)
	now := syncSlot(s.f.hd.fs.ServerID(), time.Now()).Add(time.Hour)
	s.f.hd.syncDuePass(context.Background(), now)
	s.f.hd.syncDuePass(context.Background(), now.Add(5*time.Minute))
	if rs := runs(t, s.f, s.id); len(rs) != 1 || !rs[0].Complete {
		t.Fatalf("runs = %+v, want one complete run", rs)
	}
}

// The incomplete reasons the run stores.
func TestTheSyncErrorNamesWhyAListingStopped(t *testing.T) {
	limited := fmt.Errorf("slack: reading T1, page 1: %w", &companylogin.RateLimited{RetryAfter: 200 * time.Second})
	for _, c := range []struct {
		err, ctxErr error
		want        string
	}{
		{limited, nil, syncErrRateLimited},
		{errors.New("slack: users.list: HTTP 500"), nil, syncErrUnreachable},
		{companylogin.ErrForeignCredentials, nil, syncErrWrongWorkspace},
		{fmt.Errorf("slack: %w", companylogin.ErrForeignCredentials), nil, syncErrWrongWorkspace},
		{companylogin.ErrNoTenants, nil, syncErrUnreachable},
		{fmt.Errorf("slack: users.list: %w", context.DeadlineExceeded), nil, syncErrUnreachable},
		{fmt.Errorf("slack: users.list: %w", context.DeadlineExceeded), context.DeadlineExceeded, syncErrTimedOut},
		{fmt.Errorf("slack: users.list: %w", context.Canceled), context.Canceled, syncErrStopped},
	} {
		if got := syncErrorOf(c.err, c.ctxErr); got != c.want {
			t.Errorf("syncErrorOf(%v, %v) = %q, want %q", c.err, c.ctxErr, got, c.want)
		}
	}
}

// A run is held to its budget: the sweep's waits end with it.
func TestARunEndsAtItsTimeLimit(t *testing.T) {
	s, c := syncFlow(t)
	s.f.hd.syncBudget = 100 * time.Millisecond
	c.Hold(10 * time.Second)
	s.fake.RateLimit("users.list", 1, 60*time.Second)
	run := s.sync(t, time.Now())
	wantRun(t, run, false, syncErrTimedOut)
}

// Two runs of one login never overlap: a second asked while one runs does
// nothing, and the login runs again once the first ends.
func TestOneLoginNeverSyncsTwiceAtOnce(t *testing.T) {
	s, c := syncFlow(t)
	held := c.Hold(10 * time.Second)
	s.fake.RateLimit("users.list", 1, 60*time.Second)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan metadb.SyncRun)
	now := time.Now()
	go func() { done <- s.f.hd.syncProvider(ctx, s.id, now) }()
	select {
	case <-held:
	case <-time.After(10 * time.Second):
		t.Fatal("the first run never waited")
	}
	if run := s.f.hd.syncProvider(context.Background(), s.id, now.Add(time.Second)); !run.StartedAt.IsZero() {
		t.Fatalf("a second run started beside the first: %+v", run)
	}
	cancel()
	first := <-done
	wantRun(t, first, false, syncErrStopped)
	if rs := runs(t, s.f, s.id); len(rs) != 1 {
		t.Fatalf("%d runs, want 1", len(rs))
	}
	c.Hold(time.Hour * 1000)
	s.sync(t, now.Add(2*time.Second))
}

// panicky is a directory whose sweep panics.
type panicky struct{}

func (panicky) Sweep(context.Context) companylogin.SweepResult { panic("the directory broke") }

// A panic in a run is recorded as a failed run and frees the login for the
// next one.
func TestAPanicIsRecordedAsAFailedRun(t *testing.T) {
	s, _ := syncFlow(t)
	p, err := s.f.db.LoginProvider(s.id)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	run := s.f.hd.syncDirectory(context.Background(), p, panicky{}, now)
	wantRun(t, run, false, syncErrFailed)
	if rs := runs(t, s.f, s.id); len(rs) != 1 || rs[0].Error != syncErrFailed || rs[0].FinishedAt == nil {
		t.Fatalf("runs = %+v, want the failed run recorded", rs)
	}
	s.sync(t, now.Add(time.Second))
}

// The loop stops with the server, a run in flight included.
func TestTheSyncLoopStopsWithTheServer(t *testing.T) {
	s, c := syncFlow(t)
	s.f.hd.dep.RosterRecheckEvery = 10 * time.Millisecond
	held := c.Hold(10 * time.Second)
	s.fake.RateLimit("users.list", 1, 60*time.Second)
	s.f.hd.startSyncs()
	select {
	case <-held:
	case <-time.After(10 * time.Second):
		t.Fatal("the loop never ran")
	}
	stopped := make(chan struct{})
	go func() {
		s.f.hd.stopSyncs()
		close(stopped)
	}()
	select {
	case <-stopped:
	case <-time.After(10 * time.Second):
		t.Fatal("the sync loop did not stop")
	}
	s.f.hd.stopSyncs()
	if rs := runs(t, s.f, s.id); len(rs) != 1 || rs[0].Error != syncErrStopped {
		t.Fatalf("runs = %+v, want the run the stop ended", rs)
	}
}

// The recheck counts the people it signed out, not every leaver it
// recorded: a leaver holding nothing is recorded and not counted.
func TestTheRecheckCountsWhatItEnded(t *testing.T) {
	s := newSlackFlow(t, false)
	f := s.f
	person(t, f, s.id, "carol", bob.ID, false)
	p, err := f.db.LoginProvider(s.id)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	checked, revoked := f.hd.recordAnswers(p, []recheckAnswer{{subject: bob.ID, status: companylogin.StatusDeactivated}}, now)
	if checked != 1 || revoked != 0 {
		t.Fatalf("recordAnswers = %d checked, %d revoked; want 1 and 0", checked, revoked)
	}
	checkedAt(t, f, s.id, bob.ID, "deactivated", now)
}

// An administrator who left the workspace keeps their password sessions,
// so the recheck asks about them only while the login signed them in
// somewhere, and then once.
func TestTheRecheckAsksAboutAnAdministratorOnlyWithALoginSession(t *testing.T) {
	s := newSlackFlow(t, false)
	f := s.f
	if err := f.db.BindIdentity(metadb.Identity{ProviderID: s.id, Subject: boss.ID, Username: metadb.DefaultAdminName}, false, false, time.Now()); err != nil {
		t.Fatal(err)
	}
	gone := boss
	gone.Deleted = true
	s.fake.AddUser(gone)
	now := time.Now()
	if checked, revoked := f.hd.recheckDue(context.Background(), now); checked != 0 || revoked != 0 {
		t.Fatalf("an administrator signed in by password alone was asked about: %d, %d", checked, revoked)
	}
	_, loginTok, err := f.db.MintProviderSignInAs(metadb.ProviderSignIn{Username: metadb.DefaultAdminName,
		ProviderID: s.id, Subject: boss.ID, Label: "Laptop", Platform: "macos", FactorPassed: true}, now)
	if err != nil {
		t.Fatal(err)
	}
	if checked, revoked := f.hd.recheckDue(context.Background(), now); checked != 1 || revoked != 1 {
		t.Fatalf("recheck = %d checked, %d revoked; want 1 and 1", checked, revoked)
	}
	if meCode(t, f, loginTok) != http.StatusUnauthorized || meCode(t, f, testToken) != http.StatusOK {
		t.Fatal("the administrator lost the wrong sign-in")
	}
	if checked, _ := f.hd.recheckDue(context.Background(), now.Add(5*time.Hour)); checked != 0 {
		t.Fatalf("the administrator is asked about again: %d", checked)
	}
}

// An administrator who left keeps the password sessions they hold and loses
// what the company login signed in.
func TestTheSyncKeepsAnAdministratorsPasswordSessions(t *testing.T) {
	s, _ := syncFlow(t)
	f := s.f
	bindTo(t, f, s.id, "alice", anna.ID)
	if err := f.db.BindIdentity(metadb.Identity{ProviderID: s.id, Subject: "U8", Username: metadb.DefaultAdminName}, false, false, time.Now()); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	_, loginTok, err := f.db.MintProviderSignInAs(metadb.ProviderSignIn{Username: metadb.DefaultAdminName,
		ProviderID: s.id, Subject: "U8", Label: "Laptop", Platform: "macos", FactorPassed: true}, now)
	if err != nil {
		t.Fatal(err)
	}
	run := s.sync(t, now)
	wantRun(t, run, true, "")
	checkedAt(t, f, s.id, "U8", "not_in_tenant", now)
	if run.SignedOut != 1 || meCode(t, f, loginTok) != http.StatusUnauthorized || meCode(t, f, testToken) != http.StatusOK {
		t.Fatalf("run %+v: the administrator lost the wrong sign-in", run)
	}
	if again := s.sync(t, now.Add(24*time.Hour)); again.SignedOut != 0 || meCode(t, f, testToken) != http.StatusOK {
		t.Fatalf("the next run %+v signed the administrator's password session out", again)
	}
}

// The mass-leaver guard is judged among the people who are signed in and
// last known as members: it trips when they are at least ten and the
// listing calls more than half of them gone; people signed in nowhere are
// always recorded.
func TestTheGuardIsJudgedAmongTheSignedIn(t *testing.T) {
	for _, c := range []struct {
		name                  string
		known, signedIn, gone int // people 0..gone-1 are gone; 0..signedIn-1 are signed in
		trips                 bool
		signedOut             int
	}{
		{"10 of 30 signed in, all 10 dropped", 30, 10, 10, true, 0},
		{"10 of 30 signed in, 5 of them gone", 30, 10, 5, false, 5},
		{"9 of 30 signed in, all 9 dropped", 30, 9, 9, false, 9},
		{"12 signed in, 7 gone", 12, 12, 7, true, 0},
		{"16 of 30 gone, none signed in", 30, 0, 16, false, 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			s, _ := syncFlow(t)
			f := s.f
			long := time.Now().Add(-48 * time.Hour)
			toks := map[string]string{}
			for i := range c.known {
				subject := fmt.Sprintf("UG%02d", i)
				name := fmt.Sprintf("g%02d", i)
				s.fake.AddUser(slacktest.User{ID: subject, TeamID: slacktest.Team, Name: name, Deleted: i < c.gone})
				toks[subject] = person(t, f, s.id, name, subject, i < c.signedIn)
				if err := f.db.RecordCheck(s.id, subject, "member", false, long); err != nil {
					t.Fatal(err)
				}
			}
			now := time.Now()
			run := s.sync(t, now)
			want := ""
			if c.trips {
				want = syncErrTooManyLeavers
			}
			wantRun(t, run, true, want)
			if run.SignedOut != c.signedOut {
				t.Fatalf("signed out %d, want %d", run.SignedOut, c.signedOut)
			}
			for i := range c.known {
				subject := fmt.Sprintf("UG%02d", i)
				gone, in := i < c.gone, i < c.signedIn
				switch {
				case gone && in && c.trips:
					checkedAt(t, f, s.id, subject, "member", long)
					if meCode(t, f, toks[subject]) != http.StatusOK {
						t.Fatalf("%s was signed out by a tripped guard", subject)
					}
				case gone:
					checkedAt(t, f, s.id, subject, "deactivated", now)
					if in && meCode(t, f, toks[subject]) != http.StatusUnauthorized {
						t.Fatalf("%s left and is still signed in", subject)
					}
				default:
					checkedAt(t, f, s.id, subject, "member", now)
				}
			}
		})
	}
}

// staleDirectory is a directory that, while it is read, lets the person
// subject sign in (a member's answer recorded after the read began, and a
// device), then lists everyone but them.
type staleDirectory struct {
	t       *testing.T
	f       webFixture
	id      string
	subject string
	at      time.Time
	tok     *string
}

func (d staleDirectory) Sweep(context.Context) companylogin.SweepResult {
	if err := d.f.db.RecordCheck(d.id, d.subject, "member", false, d.at); err != nil {
		d.t.Error(err)
	}
	tok, err := d.f.db.MintToken("dave", "test")
	if err != nil {
		d.t.Error(err)
	}
	*d.tok = tok
	return companylogin.SweepResult{
		People:  []companylogin.Seen{{Subject: anna.ID, Status: companylogin.StatusMember}},
		Tenants: []companylogin.TenantCount{{Tenant: slacktest.Team, Pages: 1, Listed: 1, Members: 1, Complete: true}},
	}
}

// Someone who signs in while the sync reads the directory was just found a
// member by their own sign-in: the listing, older, neither records them
// gone nor ends the sign-in.
func TestASignInDuringTheReadOutlivesTheListing(t *testing.T) {
	s, _ := syncFlow(t)
	f := s.f
	person(t, f, s.id, "dave", "U7", false)
	p, err := f.db.LoginProvider(s.id)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	var tok string
	run := f.hd.syncDirectory(context.Background(), p, staleDirectory{t, f, s.id, "U7", now.Add(time.Second), &tok}, now)
	wantRun(t, run, true, "")
	if run.SignedOut != 0 || meCode(t, f, tok) != http.StatusOK {
		t.Fatalf("run %+v ended the sign-in made during the read", run)
	}
	checkedAt(t, f, s.id, "U7", "member", now.Add(time.Second))
}

// funcDirectory is a directory whose sweep runs during before answering
// listing.
type funcDirectory struct {
	during  func()
	listing companylogin.SweepResult
}

func (d funcDirectory) Sweep(context.Context) companylogin.SweepResult {
	d.during()
	return d.listing
}

// A web sign-in through the company login while a sync reads the directory
// records the member answer it got, so the sync's older listing, which
// lacks that person, signs nothing of theirs out.
func TestAWebSignInDuringASweepKeepsItsSession(t *testing.T) {
	s := boundSlackFlow(t)
	f := s.f
	p, err := f.db.LoginProvider(s.id)
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now().Add(-time.Millisecond)
	var session string
	dir := funcDirectory{
		during: func() {
			rec, _ := s.signIn(t, anna.ID, false)
			landsOn(t, rec, "/app/")
			session = webCookieOf(t, rec)
		},
		listing: companylogin.SweepResult{
			People:  []companylogin.Seen{{Subject: bob.ID, Status: companylogin.StatusMember}},
			Tenants: []companylogin.TenantCount{{Tenant: slacktest.Team, Pages: 1, Listed: 1, Members: 1, Complete: true}},
		},
	}
	run := f.hd.syncDirectory(context.Background(), p, dir, start)
	wantRun(t, run, true, "")
	if run.SignedOut != 0 {
		t.Fatalf("run %+v signed someone out", run)
	}
	if rec := f.req(t, "GET", "/api/web/session", session, ""); rec.Code != http.StatusOK {
		t.Fatalf("the session made during the sweep = %d %s", rec.Code, rec.Body)
	}
	if idn := identityOf(t, f, s.id, anna.ID); idn.LastCheck != "member" || idn.LastCheckAt == nil || !idn.LastCheckAt.After(start) {
		t.Fatalf("anna's check = %q at %v, want the sign-in's member answer", idn.LastCheck, idn.LastCheckAt)
	}
}

// The callback of an app's sign-in records the member answer it got, so the
// confirm's Yes within deviceRecheckAge does not ask the directory again.
func TestTheConfirmDoesNotAskAgainRightAfterTheCallback(t *testing.T) {
	s := boundSlackFlow(t)
	req := newBrowserSignIn(t, s, loopbackReturn)
	cookie := s.atConfirm(t, req, anna.ID)
	asked := len(s.fake.InfoAsked())
	s.yes(t, cookie, `{"approve":true}`)
	if n := len(s.fake.InfoAsked()) - asked; n != 0 {
		t.Fatalf("the Yes asked the directory %d times right after the callback", n)
	}
}

// A sign-in the directory refuses records nothing and ends nothing.
func TestARefusedSignInRecordsNothing(t *testing.T) {
	s := newSlackFlow(t, false)
	f := s.f
	tok := person(t, f, s.id, "gus", guest.ID, true)
	rec, _ := s.signIn(t, guest.ID, false)
	landsOn(t, rec, "/app/sign-in?login=not-a-member")
	checkedAt(t, f, s.id, guest.ID, "", time.Time{})
	if meCode(t, f, tok) != http.StatusOK {
		t.Fatal("a refused sign-in signed the person out")
	}
	bindTo(t, f, s.id, "alice", anna.ID)
	rec, cookie := s.start(t, false)
	back := s.atSlack(t, rec, anna.ID)
	s.fake.Down(true)
	landsOn(t, s.callback(t, back, cookie), "/app/sign-in?login=provider-unavailable")
	checkedAt(t, f, s.id, anna.ID, "", time.Time{})
}

// A sign-in that makes the identity (a pick's first sign-in, an account
// made by choice, a connect) records the member answer with it.
func TestASignInThatBindsRecordsTheAnswer(t *testing.T) {
	member := func(t *testing.T, s slackFlow, subject string, since time.Time) {
		t.Helper()
		idn := identityOf(t, s.f, s.id, subject)
		if idn.LastCheck != "member" || idn.LastCheckAt == nil || idn.LastCheckAt.Before(since) {
			t.Fatalf("%s's check = %q at %v, want a member answer from the sign-in", subject, idn.LastCheck, idn.LastCheckAt)
		}
	}
	t.Run("pick", func(t *testing.T) {
		s := newSlackFlow(t, false)
		if _, err := s.f.db.PutPick(metadb.Pick{ProviderID: s.id, Subject: bob.ID, PickedBy: metadb.DefaultAdminName, PickedAt: time.Now()}); err != nil {
			t.Fatal(err)
		}
		since := time.Now()
		rec, _ := s.signIn(t, bob.ID, false)
		landsOn(t, rec, "/app/")
		member(t, s, bob.ID, since)
	})
	t.Run("create", func(t *testing.T) {
		s := newSlackFlow(t, true)
		since := time.Now()
		_, cookie := s.signIn(t, anna.ID, false)
		if rec := s.post(t, "/api/web/login/choose", cookie, `{"create":true}`); rec.Code != http.StatusOK {
			t.Fatalf("choose create = %d %s", rec.Code, rec.Body)
		}
		member(t, s, anna.ID, since)
	})
	t.Run("connect", func(t *testing.T) {
		s := newSlackFlow(t, false)
		session := s.f.signIn(t, false)
		since := time.Now()
		landsOn(t, s.connect(t, session, aliceConnect, anna.ID), "/app/account?connected="+s.id)
		member(t, s, anna.ID, since)
	})
}
