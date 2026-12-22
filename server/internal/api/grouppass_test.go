package api

import (
	"context"
	"net/http"
	"slices"
	"testing"
	"time"

	"hyperdrop/server/internal/login/slacktest"
	"hyperdrop/server/internal/metadb"
)

// The group pass: every 15 minutes each group following a user group takes
// its members from the directory, through the sync Sync now runs.

// A person taken out of the user group leaves the group on the next pass
// and loses the access it gave at once.
func TestTheGroupPassRemovesAMemberAndTheirAccess(t *testing.T) {
	p, eng := newFollowFix(t)
	if err := p.f.db.BindIdentity(metadb.Identity{ProviderID: p.login, Subject: boss.ID, Username: "alice"}, false, nil, time.Now()); err != nil {
		t.Fatal(err)
	}
	p.fake.AddUserGroup(slacktest.Team, "S1", "eng", "Engineering", anna.ID, bob.ID, boss.ID)
	p.follow(t, eng.ID, "T1/S1")
	if got := statuses(p.add(t, "alice", `{"people":[{"kind":"group","name":"`+eng.ID+`"}]}`)); !slices.Equal(got, []string{eng.ID + " added"}) {
		t.Fatalf("grant = %v", got)
	}
	share := "/api/shares/" + p.share
	if rec := p.do(t, "GET", share, "bob", ""); rec.Code != http.StatusOK {
		t.Fatalf("bob's open through the group = %d %s", rec.Code, rec.Body)
	}
	before := p.readFollows(t, eng.ID).SyncedAt
	p.fake.AddUserGroup(slacktest.Team, "S1", "eng", "Engineering", anna.ID, boss.ID)
	p.f.hd.groupPass(context.Background(), time.Now().Add(time.Minute))
	if got := p.membersOf(t, eng.ID); !slices.Equal(got, []string{"alice", "carol"}) {
		t.Fatalf("members after the pass = %v", got)
	}
	if rec := p.do(t, "GET", share, "bob", ""); rec.Code != http.StatusNotFound {
		t.Fatalf("bob's open after the pass removed him = %d %s", rec.Code, rec.Body)
	}
	if rec := p.do(t, "GET", share, "carol", ""); rec.Code != http.StatusOK {
		t.Fatalf("carol's open = %d %s", rec.Code, rec.Body)
	}
	if f := p.readFollows(t, eng.ID); f == nil || f.SyncError != "" || f.SyncedAt == nil || !f.SyncedAt.After(*before) {
		t.Fatalf("follows = %+v, want a new sync after %v", f, before)
	}
}

// A login its daily run holds is left to that run: the pass asks its
// directory nothing and writes nothing, and the next pass syncs it.
func TestTheGroupPassSkipsALoginItsDailyRunHolds(t *testing.T) {
	p, eng := newFollowFix(t)
	p.follow(t, eng.ID, "T1/S1")
	p.fake.AddUserGroup(slacktest.Team, "S1", "eng", "Engineering", bob.ID)
	lists := p.fake.Calls("usergroups.list")
	if !p.f.hd.syncs.claim(p.login) {
		t.Fatal("the login is held already")
	}
	p.f.hd.groupPass(context.Background(), time.Now())
	if got := p.membersOf(t, eng.ID); !slices.Equal(got, []string{"bob", "carol"}) {
		t.Fatalf("members while the daily run holds the login = %v", got)
	}
	if n := p.fake.Calls("usergroups.list"); n != lists {
		t.Fatalf("the pass listed the user groups %d times while the login was held", n-lists)
	}
	p.f.hd.syncs.release(p.login)
	p.f.hd.groupPass(context.Background(), time.Now())
	if got := p.membersOf(t, eng.ID); !slices.Equal(got, []string{"bob"}) {
		t.Fatalf("members after the next pass = %v", got)
	}
}

// While the pass holds a login its daily run does not start: no run is
// recorded, and the run is due again at the loop's next pass.
func TestTheDailyRunWaitsForTheGroupPass(t *testing.T) {
	p, eng := newFollowFix(t)
	p.follow(t, eng.ID, "T1/S1")
	var during metadb.SyncRun
	asked := false
	p.f.hd.groupSyncHook = func(step string) {
		if step == "claim" && !asked {
			asked = true
			during = p.f.hd.syncProvider(context.Background(), p.login, time.Now())
		}
	}
	p.f.hd.groupPass(context.Background(), time.Now())
	if !asked || during.ProviderID != "" || !during.StartedAt.IsZero() {
		t.Fatalf("a daily run during the pass = %+v (asked %v), want none", during, asked)
	}
	if rs := runs(t, p.f, p.login); len(rs) != 0 {
		t.Fatalf("runs = %+v, want none", rs)
	}
}

// A directory that answers nothing positive keeps the members and records
// why, as Sync now does.
func TestTheGroupPassKeepsTheMembersOfAFailingDirectory(t *testing.T) {
	for _, c := range []struct {
		what, want string
		fail       func(*slacktest.Fake)
	}{
		{"down", groupSyncUnavailable, func(f *slacktest.Fake) { f.Down(true) }},
		{"a free plan", groupSyncPlan, func(f *slacktest.Fake) { f.SetPlan("free") }},
		{"without the scope", groupSyncScope, func(f *slacktest.Fake) { f.SetScopes("users:read", "users:read.email", "chat:write", "team:read") }},
		{"the user group deleted", groupSyncGone, func(f *slacktest.Fake) { f.RemoveUserGroup("S1") }},
		{"a members read Slack refuses", groupSyncUnavailable, func(f *slacktest.Fake) {
			f.Refuse("usergroups.users.list", "fatal_error")
		}},
	} {
		t.Run(c.what, func(t *testing.T) {
			p, eng := newFollowFix(t)
			p.follow(t, eng.ID, "T1/S1")
			before := p.readFollows(t, eng.ID)
			c.fail(p.fake)
			p.f.hd.groupPass(context.Background(), time.Now().Add(time.Minute))
			p.fake.Down(false)
			if got := p.membersOf(t, eng.ID); !slices.Equal(got, []string{"bob", "carol"}) {
				t.Fatalf("members = %v", got)
			}
			if f := p.readFollows(t, eng.ID); f == nil || f.SyncError != c.want || f.SyncedAt == nil || !f.SyncedAt.Equal(*before.SyncedAt) {
				t.Fatalf("follows = %+v, want %q recorded and the last sync kept", f, c.want)
			}
		})
	}
}

// One pass asks a login's directory for its list of user groups once and
// for the people of each followed user group once, however many groups
// follow it, and asks nothing of a login no group follows.
func TestTheGroupPassReadsEachUserGroupOnce(t *testing.T) {
	p, eng := newFollowFix(t)
	p.fake.AddUserGroup(slacktest.Team, "S2", "leads", "Leads", bob.ID)
	p.follow(t, eng.ID, "T1/S1")
	p.follow(t, p.design.ID, "T1/S1")
	p.follow(t, p.ops.ID, "T1/S2")
	lists, people := p.fake.Calls("usergroups.list"), p.fake.Calls("usergroups.users.list")
	p.fake.AddUserGroup(slacktest.Team, "S1", "eng", "Engineering", anna.ID)
	p.f.hd.groupPass(context.Background(), time.Now().Add(time.Minute))
	if n := p.fake.Calls("usergroups.list") - lists; n != 1 {
		t.Fatalf("the pass listed the user groups %d times, want 1", n)
	}
	if n := p.fake.Calls("usergroups.users.list") - people; n != 2 {
		t.Fatalf("the pass read user groups' people %d times, want 2", n)
	}
	for _, g := range []string{eng.ID, p.design.ID} {
		if got := p.membersOf(t, g); !slices.Equal(got, []string{"carol"}) {
			t.Fatalf("members of %s = %v", g, got)
		}
	}
	// With nothing following, the pass asks the directory nothing.
	for _, g := range []string{eng.ID, p.design.ID, p.ops.ID} {
		if rec := p.do(t, "PATCH", "/api/groups/"+g, "admin", `{"follows":null}`); rec.Code != http.StatusOK {
			t.Fatalf("unlink = %d %s", rec.Code, rec.Body)
		}
	}
	lists = p.fake.Calls("usergroups.list")
	p.f.hd.groupPass(context.Background(), time.Now().Add(2*time.Minute))
	if n := p.fake.Calls("usergroups.list"); n != lists {
		t.Fatalf("a pass with no group following listed the user groups")
	}
}

// A rate limit the paced call does not wait out ends the login's pass: the
// group it hit records unavailable, the rest are left as they were, and
// the next pass syncs them, the one synced longest ago first.
func TestARateLimitEndsTheGroupPass(t *testing.T) {
	p, eng := newFollowFix(t)
	p.fake.AddUserGroup(slacktest.Team, "S2", "leads", "Leads", bob.ID)
	p.follow(t, eng.ID, "T1/S1")
	time.Sleep(2 * time.Millisecond)
	p.follow(t, p.ops.ID, "T1/S2")
	opsBefore := p.readFollows(t, p.ops.ID)
	p.fake.AddUserGroup(slacktest.Team, "S1", "eng", "Engineering", bob.ID)
	p.fake.AddUserGroup(slacktest.Team, "S2", "leads", "Leads", anna.ID)
	p.fake.RateLimit("usergroups.users.list", 3, 200*time.Second)
	people := p.fake.Calls("usergroups.users.list")
	p.f.hd.groupPass(context.Background(), time.Now().Add(time.Minute))
	if n := p.fake.Calls("usergroups.users.list") - people; n != 1 {
		t.Fatalf("the pass read people %d times after the limit, want 1", n)
	}
	if f := p.readFollows(t, eng.ID); f == nil || f.SyncError != groupSyncUnavailable {
		t.Fatalf("the limited group's follows = %+v", f)
	}
	if got := p.membersOf(t, eng.ID); !slices.Equal(got, []string{"bob", "carol"}) {
		t.Fatalf("the limited group's members = %v", got)
	}
	if f := p.readFollows(t, p.ops.ID); f == nil || f.SyncError != "" || !f.SyncedAt.Equal(*opsBefore.SyncedAt) {
		t.Fatalf("the group after the limit = %+v, want it untouched", f)
	}
	p.fake.RateLimit("usergroups.users.list", 0, 0)
	p.f.hd.groupPass(context.Background(), time.Now().Add(2*time.Minute))
	if got := p.membersOf(t, eng.ID); !slices.Equal(got, []string{"bob"}) {
		t.Fatalf("members after the next pass = %v", got)
	}
	if got := p.membersOf(t, p.ops.ID); !slices.Equal(got, []string{"carol"}) {
		t.Fatalf("members after the next pass = %v", got)
	}
}

// A login that is off is not synced by the pass.
func TestTheGroupPassSkipsALoginThatIsOff(t *testing.T) {
	p, eng := newFollowFix(t)
	p.follow(t, eng.ID, "T1/S1")
	p.fake.AddUserGroup(slacktest.Team, "S1", "eng", "Engineering", bob.ID)
	if _, err := p.f.db.SetProviderEnabled(p.login, false, nil, time.Time{}); err != nil {
		t.Fatal(err)
	}
	lists := p.fake.Calls("usergroups.list")
	p.f.hd.groupPass(context.Background(), time.Now())
	if got := p.membersOf(t, eng.ID); !slices.Equal(got, []string{"bob", "carol"}) || p.fake.Calls("usergroups.list") != lists {
		t.Fatalf("members of an off login's group = %v", got)
	}
}

// A pass is bounded: a directory that does not answer ends it at its limit.
func TestTheGroupPassIsBounded(t *testing.T) {
	p, eng := newFollowFix(t)
	p.follow(t, eng.ID, "T1/S1")
	p.f.hd.groupPassBudget = 50 * time.Millisecond
	p.fake.Slow(5 * time.Second)
	began := time.Now()
	p.f.hd.groupPass(context.Background(), time.Now())
	if d := time.Since(began); d > 3*time.Second {
		t.Fatalf("the pass took %v", d)
	}
	if got := p.membersOf(t, eng.ID); !slices.Equal(got, []string{"bob", "carol"}) {
		t.Fatalf("members = %v", got)
	}
}

// The loop runs passes and stops with the server.
func TestTheGroupPassLoopRunsAndStops(t *testing.T) {
	p, eng := newFollowFix(t)
	p.follow(t, eng.ID, "T1/S1")
	p.fake.AddUserGroup(slacktest.Team, "S1", "eng", "Engineering", bob.ID)
	p.f.hd.dep.RosterRecheckEvery = 10 * time.Millisecond
	p.f.hd.startGroupPasses()
	deadline := time.Now().Add(10 * time.Second)
	for !slices.Equal(p.membersOf(t, eng.ID), []string{"bob"}) {
		if time.Now().After(deadline) {
			t.Fatal("the loop never synced the group")
		}
		time.Sleep(10 * time.Millisecond)
	}
	stopped := make(chan struct{})
	go func() {
		p.f.hd.stopGroupPasses()
		close(stopped)
	}()
	select {
	case <-stopped:
	case <-time.After(10 * time.Second):
		t.Fatal("the group pass loop did not stop")
	}
	p.f.hd.stopGroupPasses()
}
