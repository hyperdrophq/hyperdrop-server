package slack_test

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"hyperdrop/server/internal/login"
	"hyperdrop/server/internal/login/slack"
	"hyperdrop/server/internal/login/slacktest"
)

// clocked is the provider of the fake's one workspace on the test clock c.
func clocked(f *slacktest.Fake, c *slacktest.Clock) *slack.Slack {
	return slack.New(slack.Config{
		ClientID: slacktest.ClientID, ClientSecret: slacktest.ClientSecret, RosterToken: slacktest.BotToken,
		Tenants: []string{slacktest.Team}, Endpoints: f.Endpoints(), Clock: c,
	})
}

// enterpriseOn is the provider of the fake's organisation E1 admitting tenants, on the clock c.
func enterpriseOn(f *slacktest.Fake, c *slacktest.Clock, tenants ...string) *slack.Slack {
	return slack.New(slack.Config{
		ClientID: slacktest.ClientID, ClientSecret: slacktest.ClientSecret, RosterToken: slacktest.BotToken,
		EnterpriseID: "E1", Tenants: tenants, Endpoints: f.Endpoints(), Clock: c,
	})
}

func newClock() *slacktest.Clock {
	return slacktest.NewClock(time.Date(2026, 11, 20, 2, 30, 0, 0, time.UTC))
}

func statuses(r login.SweepResult) map[string]login.Status {
	out := map[string]login.Status{}
	for _, p := range r.People {
		if _, dup := out[p.Subject]; dup {
			panic("a person is listed twice: " + p.Subject)
		}
		out[p.Subject] = p.Status
	}
	return out
}

func TestSweepPagesAndClassifies(t *testing.T) {
	f := slacktest.New(t)
	special := []slacktest.User{
		{ID: "UGONE", TeamID: slacktest.Team, Name: "gone", Deleted: true},
		{ID: "UGUEST", TeamID: slacktest.Team, Name: "guest", IsRestricted: true},
		{ID: "USINGLE", TeamID: slacktest.Team, Name: "single", IsRestricted: true, IsUltraRestricted: true},
		{ID: "UINVITED", TeamID: slacktest.Team, Name: "invited", IsInvitedUser: true},
		{ID: "UBOT", TeamID: slacktest.Team, Name: "bot", IsBot: true},
		{ID: "UOTHER", TeamID: "T-OTHER", Name: "other"},
	}
	// The special people sit on each of the three pages: one on the first, one on the second,
	// the rest at the end.
	for i := range 444 {
		f.AddUser(slacktest.User{ID: fmt.Sprintf("U%03d", i), TeamID: slacktest.Team, Name: fmt.Sprintf("person%d", i)})
		switch i {
		case 10:
			f.AddUser(special[0])
		case 250:
			f.AddUser(special[1])
		}
	}
	for _, u := range special[2:] {
		f.AddUser(u)
	}
	c := newClock()
	s := clocked(f, c)
	r := s.Sweep(context.Background())
	if !r.Complete() {
		t.Fatalf("the sweep is incomplete: %v", r.Incomplete)
	}
	got := statuses(r)
	if len(got) != 450 {
		t.Fatalf("%d people read, want 450", len(got))
	}
	if r.Members() != 444 {
		t.Fatalf("%d members, want 444", r.Members())
	}
	want := []login.TenantCount{{Tenant: slacktest.Team, Pages: 3, Listed: 450, Members: 444, Complete: true}}
	if !slices.Equal(r.Tenants, want) {
		t.Fatalf("tenants %+v, want %+v", r.Tenants, want)
	}
	// Each person's status is the one the one-person check gives them.
	for _, id := range []string{"U000", "U443", "UGONE", "UGUEST", "USINGLE", "UINVITED", "UBOT", "UOTHER"} {
		check, err := s.Check(context.Background(), login.Identity{Subject: id})
		if err != nil {
			t.Fatalf("Check(%s): %v", id, err)
		}
		if got[id] != check {
			t.Errorf("the sweep calls %s %q, Check calls them %q", id, got[id], check)
		}
	}
	if got["UGUEST"] != login.StatusGuest || got["UGONE"] != login.StatusDeactivated || got["UBOT"] != login.StatusNotInTenant {
		t.Fatalf("statuses %v", got)
	}
	// Three calls, three seconds apart.
	if slept := c.Slept(); !slices.Equal(slept, []time.Duration{3 * time.Second, 3 * time.Second}) {
		t.Fatalf("the sweep waited %v", slept)
	}
}

func TestSweepSendsTeamIDOnEnterprise(t *testing.T) {
	f := slacktest.New(t)
	f.SetEnterprise("E1", "T1", "T2")
	f.AddUser(slacktest.User{ID: "W1", TeamID: "T1", Name: "one", EnterpriseTeams: []string{"T1"}})
	f.AddUser(slacktest.User{ID: "W2", TeamID: "T2", Name: "two", EnterpriseTeams: []string{"T2"}})
	f.AddUser(slacktest.User{ID: "W3", TeamID: "T1", Name: "both", EnterpriseTeams: []string{"T1", "T2"}})
	f.AddUser(slacktest.User{ID: "W4", TeamID: "T3", Name: "unticked", EnterpriseTeams: []string{"T3"}})
	r := enterpriseOn(f, newClock(), "T1", "T2").Sweep(context.Background())
	if !r.Complete() {
		t.Fatalf("the sweep is incomplete: %v", r.Incomplete)
	}
	want := []login.TenantCount{
		{Tenant: "T1", Pages: 1, Listed: 2, Members: 2, Complete: true},
		{Tenant: "T2", Pages: 1, Listed: 2, Members: 2, Complete: true},
	}
	if !slices.Equal(r.Tenants, want) {
		t.Fatalf("tenants %+v, want %+v", r.Tenants, want)
	}
	got := statuses(r)
	if len(got) != 3 || got["W1"] != login.StatusMember || got["W2"] != login.StatusMember || got["W3"] != login.StatusMember {
		t.Fatalf("statuses %v", got)
	}
}

// One person seen in two ticked workspaces, a guest in one and a member in the other, is a
// member whichever workspace is read first.
func TestSweepMemberWinsAcrossWorkspaces(t *testing.T) {
	for _, guestIn := range []string{"T1", "T2"} {
		t.Run("guest in "+guestIn, func(t *testing.T) {
			f := slacktest.New(t)
			f.SetEnterprise("E1", "T1", "T2")
			f.AddUser(slacktest.User{ID: "W1", TeamID: "T1", Name: "pat", EnterpriseTeams: []string{"T1", "T2"}, GuestIn: []string{guestIn}})
			f.AddUser(slacktest.User{ID: "W2", TeamID: "T1", Name: "guest", EnterpriseTeams: []string{"T1", "T2"}, GuestIn: []string{"T1", "T2"}})
			r := enterpriseOn(f, newClock(), "T1", "T2").Sweep(context.Background())
			if !r.Complete() {
				t.Fatalf("the sweep is incomplete: %v", r.Incomplete)
			}
			got := statuses(r)
			if got["W1"] != login.StatusMember || got["W2"] != login.StatusGuest {
				t.Fatalf("statuses %v", got)
			}
			if r.Members() != 1 {
				t.Fatalf("%d members, want 1", r.Members())
			}
		})
	}
}

// A workspace that lists nobody is a complete answer, and its counts say so.
func TestAnEmptyWorkspaceIsACompleteSweep(t *testing.T) {
	f := slacktest.New(t)
	r := clocked(f, newClock()).Sweep(context.Background())
	if !r.Complete() || len(r.People) != 0 {
		t.Fatalf("sweep %+v", r)
	}
	if want := []login.TenantCount{{Tenant: slacktest.Team, Pages: 1, Complete: true}}; !slices.Equal(r.Tenants, want) {
		t.Fatalf("tenants %+v, want %+v", r.Tenants, want)
	}
}

// Slackbot, which users.list lists in every workspace without marking it a
// bot, is no member: a workspace listing it alone counts no member.
func TestSlackbotIsNoMemberOfAWorkspace(t *testing.T) {
	f := slacktest.New(t)
	f.AddUser(slacktest.User{ID: "USLACKBOT", TeamID: slacktest.Team, Name: "slackbot"})
	r := clocked(f, newClock()).Sweep(context.Background())
	if !r.Complete() || r.Members() != 0 {
		t.Fatalf("sweep %+v, want complete with no member", r)
	}
	if want := []login.TenantCount{{Tenant: slacktest.Team, Pages: 1, Listed: 1, Complete: true}}; !slices.Equal(r.Tenants, want) {
		t.Fatalf("tenants %+v, want %+v", r.Tenants, want)
	}
	if got := statuses(r)["USLACKBOT"]; got != login.StatusNotInTenant {
		t.Fatalf("Slackbot's status = %q, want %q", got, login.StatusNotInTenant)
	}
}

func TestASweepOfNoTenantIsIncomplete(t *testing.T) {
	f := slacktest.New(t)
	f.AddUser(anna)
	s := slack.New(slack.Config{RosterToken: slacktest.BotToken, Endpoints: f.Endpoints(), Clock: newClock()})
	if r := s.Sweep(context.Background()); r.Complete() || !errors.Is(r.Incomplete, login.ErrNoTenants) {
		t.Fatalf("sweep %+v", r)
	}
}

func fill(f *slacktest.Fake, n int) {
	for i := range n {
		f.AddUser(slacktest.User{ID: fmt.Sprintf("U%03d", i), TeamID: slacktest.Team, Name: fmt.Sprintf("person%d", i)})
	}
}

func TestAFailedPageMakesTheSweepIncomplete(t *testing.T) {
	f := slacktest.New(t)
	fill(f, 450)
	f.FailPage("users.list", 2)
	r := clocked(f, newClock()).Sweep(context.Background())
	if r.Complete() {
		t.Fatal("a sweep with a failed page is complete")
	}
	var rl *login.RateLimited
	if errors.As(r.Incomplete, &rl) || errors.Is(r.Incomplete, context.Canceled) {
		t.Fatalf("the failure reads as %v", r.Incomplete)
	}
	// What the first page read is counted, but nobody is judged from it.
	if r.People != nil {
		t.Fatalf("an incomplete sweep reports %d people", len(r.People))
	}
	if want := []login.TenantCount{{Tenant: slacktest.Team, Pages: 1, Listed: 200, Members: 200}}; !slices.Equal(r.Tenants, want) {
		t.Fatalf("tenants %+v, want %+v", r.Tenants, want)
	}
	if strings.Contains(r.Incomplete.Error(), slacktest.BotToken) {
		t.Fatalf("the error names the token: %v", r.Incomplete)
	}
}

// A guest in the first workspace may be a member of a second the sweep never finished, so an
// unfinished sweep of two workspaces reports nobody; finished, it reports the member.
func TestAnUnfinishedSweepOfTwoWorkspacesJudgesNobody(t *testing.T) {
	f := slacktest.New(t)
	f.SetEnterprise("E1", "T1", "T2")
	// T2 lists 200 people before pat, so pat is on T2's second page, the one that fails; T1
	// lists pat alone, as a guest.
	for i := range 200 {
		f.AddUser(slacktest.User{ID: fmt.Sprintf("W%03d", i), TeamID: "T2", Name: fmt.Sprintf("person%d", i), EnterpriseTeams: []string{"T2"}})
	}
	f.AddUser(slacktest.User{ID: "WPAT", TeamID: "T1", Name: "pat", EnterpriseTeams: []string{"T1", "T2"}, GuestIn: []string{"T1"}})
	f.FailPage("users.list", 2)
	r := enterpriseOn(f, newClock(), "T1", "T2").Sweep(context.Background())
	if r.Complete() || r.People != nil {
		t.Fatalf("sweep %+v", r)
	}
	want := []login.TenantCount{
		{Tenant: "T1", Pages: 1, Listed: 1, Complete: true},
		{Tenant: "T2", Pages: 1, Listed: 200, Members: 200},
	}
	if !slices.Equal(r.Tenants, want) {
		t.Fatalf("tenants %+v, want %+v", r.Tenants, want)
	}
	f.FailPage("users.list", 0)
	r = enterpriseOn(f, newClock(), "T1", "T2").Sweep(context.Background())
	if got := statuses(r); !r.Complete() || len(got) != 201 || got["WPAT"] != login.StatusMember {
		t.Fatalf("sweep complete %v, %d people, pat %q", r.Complete(), len(got), got["WPAT"])
	}
}

// An answer without a members list is not an empty page.
func TestAPageWithoutMembersIsMalformed(t *testing.T) {
	f := slacktest.New(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Write([]byte(`{"ok":true,"response_metadata":{"next_cursor":""}}`))
	}))
	t.Cleanup(srv.Close)
	e := f.Endpoints()
	e.APIBase = srv.URL + "/"
	s := slack.New(slack.Config{RosterToken: slacktest.BotToken, Tenants: []string{slacktest.Team}, Endpoints: e, Clock: newClock()})
	if r := s.Sweep(context.Background()); r.Complete() || r.People != nil {
		t.Fatalf("sweep %+v", r)
	}
}

func TestSweepWaitsOutARateLimit(t *testing.T) {
	f := slacktest.New(t)
	fill(f, 10)
	f.RateLimit("users.list", 2, 7*time.Second)
	c := newClock()
	r := clocked(f, c).Sweep(context.Background())
	if !r.Complete() || len(r.People) != 10 {
		t.Fatalf("sweep %+v", r)
	}
	if slept := c.Slept(); !slices.Equal(slept, []time.Duration{7 * time.Second, 7 * time.Second}) {
		t.Fatalf("the sweep waited %v", slept)
	}
}

func TestSweepStopsAfterThreeRateLimits(t *testing.T) {
	f := slacktest.New(t)
	fill(f, 10)
	f.RateLimit("users.list", 3, 7*time.Second)
	c := newClock()
	r := clocked(f, c).Sweep(context.Background())
	var rl *login.RateLimited
	if r.Complete() || !errors.As(r.Incomplete, &rl) || rl.RetryAfter != 7*time.Second {
		t.Fatalf("sweep %+v", r)
	}
	if slept := c.Slept(); !slices.Equal(slept, []time.Duration{7 * time.Second, 7 * time.Second}) {
		t.Fatalf("the sweep waited %v", slept)
	}
	if len(r.People) != 0 || r.Tenants[0].Complete {
		t.Fatalf("sweep %+v", r)
	}
}

// A Retry-After of up to 120 seconds is waited out; a longer one ends the sweep at once.
func TestSweepStopsAtALongRetryAfter(t *testing.T) {
	f := slacktest.New(t)
	fill(f, 10)
	f.RateLimit("users.list", 1, 120*time.Second)
	c := newClock()
	if r := clocked(f, c).Sweep(context.Background()); !r.Complete() {
		t.Fatalf("a 120 s Retry-After ended the sweep: %v", r.Incomplete)
	}
	if slept := c.Slept(); !slices.Equal(slept, []time.Duration{120 * time.Second}) {
		t.Fatalf("the sweep waited %v", slept)
	}

	f.RateLimit("users.list", 1, 200*time.Second)
	c = newClock()
	r := clocked(f, c).Sweep(context.Background())
	var rl *login.RateLimited
	if r.Complete() || !errors.As(r.Incomplete, &rl) || rl.RetryAfter != 200*time.Second {
		t.Fatalf("sweep %+v", r)
	}
	if slept := c.Slept(); len(slept) != 0 {
		t.Fatalf("the sweep waited %v", slept)
	}
}

// A sweep cancelled while it waits, for a rate limit or for its pace, ends at once.
func TestASweepEndsWhenCancelledDuringAWait(t *testing.T) {
	for _, c := range []struct {
		name string
		wait time.Duration
		set  func(f *slacktest.Fake)
	}{
		{"during a Retry-After", 100 * time.Second, func(f *slacktest.Fake) { fill(f, 10); f.RateLimit("users.list", 1, 100*time.Second) }},
		{"during the pace between pages", 3 * time.Second, func(f *slacktest.Fake) { fill(f, 450) }},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := slacktest.New(t)
			c.set(f)
			clock := newClock()
			held := clock.Hold(c.wait)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			done := make(chan login.SweepResult, 1)
			go func() { done <- clocked(f, clock).Sweep(ctx) }()
			select {
			case <-held:
			case r := <-done:
				t.Fatalf("the sweep ended without waiting: %+v", r)
			case <-time.After(10 * time.Second):
				t.Fatal("the sweep never waited")
			}
			cancel()
			select {
			case r := <-done:
				if r.Complete() || !errors.Is(r.Incomplete, context.Canceled) {
					t.Fatalf("sweep %+v", r)
				}
			case <-time.After(10 * time.Second):
				t.Fatal("the cancelled sweep did not end")
			}
		})
	}
}

// A one-person check made while a sweep waits, between pages or out a rate limit, answers at
// once.
func TestACheckDuringASweepDoesNotWait(t *testing.T) {
	for _, c := range []struct {
		name string
		wait time.Duration
		set  func(f *slacktest.Fake)
	}{
		{"between pages", 3 * time.Second, func(f *slacktest.Fake) { fill(f, 450) }},
		{"out a rate limit", 100 * time.Second, func(f *slacktest.Fake) { fill(f, 10); f.RateLimit("users.list", 1, 100*time.Second) }},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := slacktest.New(t)
			c.set(f)
			clock := newClock()
			held := clock.Hold(c.wait)
			s := clocked(f, clock)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			done := make(chan login.SweepResult, 1)
			go func() { done <- s.Sweep(ctx) }()
			select {
			case <-held:
			case <-time.After(10 * time.Second):
				t.Fatal("the sweep never waited")
			}
			checked := make(chan error, 1)
			go func() {
				status, err := s.Check(context.Background(), login.Identity{Subject: "U001"})
				if err == nil && status != login.StatusMember {
					err = fmt.Errorf("Check = %q", status)
				}
				checked <- err
			}()
			select {
			case err := <-checked:
				if err != nil {
					t.Fatal(err)
				}
			case <-time.After(10 * time.Second):
				t.Fatal("the check waited for the sweep")
			}
			cancel()
			<-done
		})
	}
}

// The one-person check a sign-in makes is never paced, retried or held back by a sweep.
func TestTheSignInCheckIsNotPaced(t *testing.T) {
	f := slacktest.New(t)
	fill(f, 450)
	c := newClock()
	s := clocked(f, c)
	if r := s.Sweep(context.Background()); !r.Complete() {
		t.Fatal(r.Incomplete)
	}
	before := len(c.Slept())
	for range 3 {
		if status, err := s.Check(context.Background(), login.Identity{Subject: "U001"}); err != nil || status != login.StatusMember {
			t.Fatalf("Check = %q, %v", status, err)
		}
	}
	f.RateLimit("users.info", 1, 7*time.Second)
	status, err := s.Check(context.Background(), login.Identity{Subject: "U001"})
	var rl *login.RateLimited
	if status != login.StatusUnknown || !errors.As(err, &rl) || rl.RetryAfter != 7*time.Second {
		t.Fatalf("a rate-limited Check = %q, %v", status, err)
	}
	if after := len(c.Slept()); after != before {
		t.Fatalf("Check waited: %v", c.Slept()[before:])
	}
}

func TestRateLimitIsReported(t *testing.T) {
	f := slacktest.New(t)
	s := clocked(f, newClock())
	f.RateLimit("usergroups.list", 1, 7*time.Second)
	_, err := s.UserGroups(context.Background(), []string{slacktest.Team})
	var rl *login.RateLimited
	if !errors.As(err, &rl) || rl.RetryAfter != 7*time.Second {
		t.Fatalf("UserGroups = %v, want RateLimited{7s}", err)
	}
	// A 429 without Retry-After asks for 30 seconds.
	f.RateLimit("usergroups.list", 1, 0)
	if _, err := s.UserGroups(context.Background(), []string{slacktest.Team}); !errors.As(err, &rl) || rl.RetryAfter != 30*time.Second {
		t.Fatalf("UserGroups = %v, want RateLimited{30s}", err)
	}
}

// A bot token installed in another workspace is not at home, whoever it
// finds: its sweep reads no page and reports nobody.
func TestATokenOfAnotherWorkspaceIsNotAtHome(t *testing.T) {
	f := slacktest.New(t)
	f.AddUser(slacktest.User{ID: "U1", TeamID: slacktest.Team, Name: "anna"})
	s := clocked(f, newClock())
	if err := s.Home(context.Background()); err != nil {
		t.Fatalf("Home in the provider's workspace: %v", err)
	}
	f.SetTeam("T-OTHER", "Other")
	if err := s.Home(context.Background()); !errors.Is(err, login.ErrForeignCredentials) {
		t.Fatalf("Home in another workspace: err = %v, want ErrForeignCredentials", err)
	}
	if status, err := s.Check(context.Background(), login.Identity{Subject: "U1"}); status != login.StatusMember || err != nil {
		t.Fatalf("the foreign token's answer about a person it sees = %q, %v; want member", status, err)
	}
	r := s.Sweep(context.Background())
	if !errors.Is(r.Incomplete, login.ErrForeignCredentials) || r.People != nil {
		t.Fatalf("a foreign token's sweep = %+v, want it incomplete with nobody", r)
	}
	f.Down(true)
	if err := s.Home(context.Background()); err == nil || errors.Is(err, login.ErrForeignCredentials) {
		t.Fatalf("Home while Slack is down: err = %v, want Slack's failure", err)
	}
}

func TestAnOrganisationInstallIsAtHomeInItsOrganisation(t *testing.T) {
	f := slacktest.New(t)
	f.SetEnterprise("E1", "T1")
	if err := enterpriseOn(f, newClock(), "T1").Home(context.Background()); err != nil {
		t.Fatalf("Home in the provider's organisation: %v", err)
	}
	f.SetEnterprise("E2", "T1")
	if err := enterpriseOn(f, newClock(), "T1").Home(context.Background()); !errors.Is(err, login.ErrForeignCredentials) {
		t.Fatalf("Home in another organisation: err = %v, want ErrForeignCredentials", err)
	}
}
