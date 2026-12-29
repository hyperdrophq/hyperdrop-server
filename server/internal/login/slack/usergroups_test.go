package slack_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"hyperdrop/server/internal/login"
	"hyperdrop/server/internal/login/slacktest"
)

// An organisation-wide user group is listed by every workspace that sees it, and appears once,
// under the first tenant that listed it.
func TestUserGroupsListedOnce(t *testing.T) {
	f := slacktest.New(t)
	f.SetEnterprise("E1", "T1", "T2")
	f.AddUserGroup("E1", "S1", "design", "Design", "W1", "W2")
	f.AddUserGroup("T2", "S2", "admins", "Admins", "W2")
	f.AddUserGroup("T1", "S3", "backend", "Backend", "W1", "W3", "W4")
	f.AddUserGroup("T3", "S4", "unticked", "Unticked")
	s := enterpriseOn(f, newClock(), "T1", "T2")
	got, err := s.UserGroups(context.Background(), []string{"T1", "T2"})
	if err != nil {
		t.Fatal(err)
	}
	want := []login.UserGroup{
		{ID: "S2", Tenant: "T2", Handle: "admins", Name: "Admins", Members: 1},
		{ID: "S3", Tenant: "T1", Handle: "backend", Name: "Backend", Members: 3},
		{ID: "S1", Tenant: "T1", Handle: "design", Name: "Design", Members: 2},
	}
	if !slices.Equal(got, want) {
		t.Fatalf("user groups %+v, want %+v", got, want)
	}
	if got[2].ExternalID() != "T1/S1" || got[2].Label() != "@design" {
		t.Fatalf("external id %q, label %q", got[2].ExternalID(), got[2].Label())
	}
	if tenant, id, ok := login.SplitUserGroupID("T1/S1"); !ok || tenant != "T1" || id != "S1" {
		t.Fatalf("SplitUserGroupID = %q, %q, %v", tenant, id, ok)
	}
	for _, bad := range []string{"", "T1", "/S1", "T1/", "T1/S1/x"} {
		if _, _, ok := login.SplitUserGroupID(bad); ok {
			t.Errorf("SplitUserGroupID(%q) splits", bad)
		}
	}
}

func TestADisabledUserGroupIsNotListed(t *testing.T) {
	f := slacktest.New(t)
	f.AddUserGroup(slacktest.Team, "S1", "design", "Design", "U1")
	f.AddUserGroup(slacktest.Team, "S2", "old", "Old", "U1")
	f.DisableUserGroup("S2")
	got, err := clocked(f, newClock()).UserGroups(context.Background(), []string{slacktest.Team})
	if err != nil || len(got) != 1 || got[0].ID != "S1" {
		t.Fatalf("user groups %+v, %v", got, err)
	}
}

func TestFreePlanHasNoUserGroups(t *testing.T) {
	f := slacktest.New(t)
	f.AddUserGroup(slacktest.Team, "S1", "design", "Design", "U1")
	s := clocked(f, newClock())
	f.SetPlan("free")
	if _, err := s.UserGroups(context.Background(), []string{slacktest.Team}); !errors.Is(err, login.ErrGroupsPlan) {
		t.Fatalf("UserGroups on a free plan = %v", err)
	}
	if _, err := s.UserGroupMembers(context.Background(), slacktest.Team, "S1"); !errors.Is(err, login.ErrGroupsPlan) {
		t.Fatalf("UserGroupMembers on a free plan = %v", err)
	}
	f.SetPlan("")
	f.Refuse("usergroups.list", "paid_teams_only")
	if _, err := s.UserGroups(context.Background(), []string{slacktest.Team}); !errors.Is(err, login.ErrGroupsPlan) {
		t.Fatalf("UserGroups answering paid_teams_only = %v", err)
	}
	f.Refuse("usergroups.list", "")
	if _, err := s.UserGroups(context.Background(), []string{slacktest.Team}); err != nil {
		t.Fatalf("UserGroups on a paid plan = %v", err)
	}
}

// Slack answers a group call ok while the token's scopes, in the x-oauth-scopes header, lack
// usergroups:read: the app was installed without the scope.
func TestMissingScopeFromTheHeader(t *testing.T) {
	f := slacktest.New(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("X-OAuth-Scopes", "users:read, users:read.email,chat:write")
		w.Write([]byte(`{"ok":true,"usergroups":[],"users":[]}`))
	}))
	t.Cleanup(srv.Close)
	e := f.Endpoints()
	e.APIBase = srv.URL + "/"
	s := provider(f, e)
	if _, err := s.UserGroups(context.Background(), []string{slacktest.Team}); !errors.Is(err, login.ErrGroupsScope) {
		t.Fatalf("UserGroups = %v", err)
	}
	if _, err := s.UserGroupMembers(context.Background(), slacktest.Team, "S1"); !errors.Is(err, login.ErrGroupsScope) {
		t.Fatalf("UserGroupMembers = %v", err)
	}
}

func TestMissingScopeFromTheError(t *testing.T) {
	f := slacktest.New(t)
	s := clocked(f, newClock())
	f.Refuse("usergroups.list", "missing_scope")
	if _, err := s.UserGroups(context.Background(), []string{slacktest.Team}); !errors.Is(err, login.ErrGroupsScope) {
		t.Fatalf("UserGroups = %v", err)
	}
	f.Refuse("usergroups.users.list", "missing_scope")
	if _, err := s.UserGroupMembers(context.Background(), slacktest.Team, "S1"); !errors.Is(err, login.ErrGroupsScope) {
		t.Fatalf("UserGroupMembers = %v", err)
	}
}

// An app installed without usergroups:read signs people in, checks them and
// sweeps the workspace; only the user groups say the scope is missing.
func TestAnAppWithoutTheGroupScopeKeepsWorking(t *testing.T) {
	f, _ := setUp(t)
	f.AddUserGroup(slacktest.Team, "S1", "design", "Design", anna.ID)
	f.SetScopes("users:read", "users:read.email", "chat:write", "team:read")
	s := clocked(f, newClock())
	if idn, res := signIn(t, f, s); res != login.ResultOK || idn.Subject != anna.ID {
		t.Fatalf("sign-in %v, %+v", res, idn)
	}
	if status, err := s.Check(context.Background(), login.Identity{Subject: anna.ID}); err != nil || status != login.StatusMember {
		t.Fatalf("Check = %q, %v", status, err)
	}
	if r := s.Sweep(context.Background()); !r.Complete() || r.Members() != 1 {
		t.Fatalf("sweep %+v", r)
	}
	if _, err := s.UserGroups(context.Background(), []string{slacktest.Team}); !errors.Is(err, login.ErrGroupsScope) {
		t.Fatalf("UserGroups = %v", err)
	}
	if _, err := s.UserGroupMembers(context.Background(), slacktest.Team, "S1"); !errors.Is(err, login.ErrGroupsScope) {
		t.Fatalf("UserGroupMembers = %v", err)
	}
}

func TestUserGroupsOfNoTenant(t *testing.T) {
	f := slacktest.New(t)
	f.AddUserGroup(slacktest.Team, "S1", "design", "Design", "U1")
	if got, err := clocked(f, newClock()).UserGroups(context.Background(), nil); !errors.Is(err, login.ErrNoTenants) || got != nil {
		t.Fatalf("UserGroups(nil) = %v, %v", got, err)
	}
}

func TestAGoneUserGroup(t *testing.T) {
	f := slacktest.New(t)
	f.AddUserGroup(slacktest.Team, "S1", "design", "Design", "U1")
	s := clocked(f, newClock())
	if _, err := s.UserGroupMembers(context.Background(), slacktest.Team, "S404"); !errors.Is(err, login.ErrGroupGone) {
		t.Fatalf("UserGroupMembers of no group = %v", err)
	}
	f.RemoveUserGroup("S1")
	if _, err := s.UserGroupMembers(context.Background(), slacktest.Team, "S1"); !errors.Is(err, login.ErrGroupGone) {
		t.Fatalf("UserGroupMembers of a removed group = %v", err)
	}
}

func TestUserGroupMembersSendsTheTeam(t *testing.T) {
	f := slacktest.New(t)
	f.SetEnterprise("E1", "T1", "T2")
	f.AddUserGroup("T2", "S2", "admins", "Admins", "W2", "W5")
	s := enterpriseOn(f, newClock(), "T1", "T2")
	got, err := s.UserGroupMembers(context.Background(), "T2", "S2")
	if err != nil || !slices.Equal(got, []string{"W2", "W5"}) {
		t.Fatalf("UserGroupMembers = %v, %v", got, err)
	}
	// T1 does not see T2's group: the team asked is the one sent.
	if _, err := s.UserGroupMembers(context.Background(), "T1", "S2"); !errors.Is(err, login.ErrGroupGone) {
		t.Fatalf("UserGroupMembers through T1 = %v", err)
	}
	// A plain workspace sends no team.
	p := slacktest.New(t)
	p.AddUserGroup(slacktest.Team, "S1", "design", "Design", "U1")
	if got, err := clocked(p, newClock()).UserGroupMembers(context.Background(), slacktest.Team, "S1"); err != nil || !slices.Equal(got, []string{"U1"}) {
		t.Fatalf("UserGroupMembers = %v, %v", got, err)
	}
}

// Under login.Paced, the group calls keep the sweep's pace and wait out a rate limit; without
// it each is one call that answers a rate limit at once.
func TestPacedGroupCallsKeepThePace(t *testing.T) {
	f := slacktest.New(t)
	f.AddUserGroup(slacktest.Team, "S1", "design", "Design", "U1")
	c := newClock()
	s := clocked(f, c)
	for range 2 {
		if _, err := s.UserGroupMembers(context.Background(), slacktest.Team, "S1"); err != nil {
			t.Fatal(err)
		}
	}
	if slept := c.Slept(); len(slept) != 0 {
		t.Fatalf("unpaced calls waited %v", slept)
	}
	ctx := login.Paced(context.Background())
	f.RateLimit("usergroups.users.list", 1, 5*time.Second)
	for range 2 {
		if _, err := s.UserGroupMembers(ctx, slacktest.Team, "S1"); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.UserGroups(ctx, []string{slacktest.Team}); err != nil {
		t.Fatal(err)
	}
	if slept := c.Slept(); !slices.Equal(slept, []time.Duration{5 * time.Second, 3 * time.Second, 3 * time.Second}) {
		t.Fatalf("paced calls waited %v", slept)
	}
}

// No error a provider answers carries the bot token.
func TestTheBotTokenStaysOutOfErrors(t *testing.T) {
	f := slacktest.New(t)
	s := clocked(f, newClock())
	var errs []error
	f.Refuse("usergroups.list", "invalid_auth")
	_, err := s.UserGroups(context.Background(), []string{slacktest.Team})
	errs = append(errs, err)
	f.Down(true)
	_, err = s.UserGroupMembers(context.Background(), slacktest.Team, "S1")
	errs = append(errs, err, s.Sweep(context.Background()).Incomplete)
	_, err = s.Check(context.Background(), login.Identity{Subject: "U1"})
	errs = append(errs, err)
	for _, err := range errs {
		if err == nil {
			t.Fatal("a failure answered no error")
		}
		if strings.Contains(err.Error(), slacktest.BotToken) || strings.Contains(err.Error(), "xoxb") {
			t.Fatalf("the error names the token: %v", err)
		}
	}
}
