package slack_test

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"hyperdrop/server/internal/login"
	"hyperdrop/server/internal/login/slack"
	"hyperdrop/server/internal/login/slacktest"
)

func TestCheckAppliesTheMembershipRule(t *testing.T) {
	f := slacktest.New(t)
	f.SetEnterprise("E1", "T1", "T2")
	t1 := slacktest.Team
	for _, u := range []slacktest.User{
		{ID: "UMEMBER", TeamID: t1, Name: "member"},
		{ID: "UGUEST", TeamID: t1, Name: "guest", IsRestricted: true},
		{ID: "USINGLE", TeamID: t1, Name: "single", IsRestricted: true, IsUltraRestricted: true},
		{ID: "UGONE", TeamID: t1, Name: "gone", Deleted: true},
		{ID: "UINVITED", TeamID: t1, Name: "invited", IsInvitedUser: true},
		{ID: "UBOT", TeamID: t1, Name: "bot", IsBot: true},
		{ID: "USLACKBOT", TeamID: t1, Name: "slackbot"},
		{ID: "UCONNECT", TeamID: "T-OTHER", Name: "connect", IsStranger: false},
		{ID: "WUNTICKED", TeamID: "T2", Name: "unticked", EnterpriseTeams: []string{"T2"}},
		{ID: "WTICKED", TeamID: "T2", Name: "ticked", EnterpriseTeams: []string{"T2", "T1"}},
		{ID: "UNOTEAM", Name: "noteam"},
	} {
		f.AddUser(u)
	}
	plain := provider(f, f.Endpoints())
	enterprise := slack.New(slack.Config{
		ClientID: slacktest.ClientID, ClientSecret: slacktest.ClientSecret, RosterToken: slacktest.BotToken,
		EnterpriseID: "E1", Tenants: []string{"T1"}, Endpoints: f.Endpoints(),
	})
	junkJSON := f.Endpoints()
	junkJSON.APIBase = junk(t, "this is not JSON").URL + "/"
	badFields := f.Endpoints()
	badFields.APIBase = junk(t, `{"ok":true,"user":{"id":"UMEMBER","team_id":"`+t1+`","deleted":"no"}}`).URL + "/"

	for _, c := range []struct {
		name    string
		s       *slack.Slack
		subject string
		down    bool
		want    login.Status
		err     bool
	}{
		{"member", plain, "UMEMBER", false, login.StatusMember, false},
		{"guest", plain, "UGUEST", false, login.StatusGuest, false},
		{"single-channel guest", plain, "USINGLE", false, login.StatusGuest, false},
		{"deactivated", plain, "UGONE", false, login.StatusDeactivated, false},
		{"no such user", plain, "UNOBODY", false, login.StatusDeactivated, true},
		{"invited", plain, "UINVITED", false, login.StatusNotInTenant, false},
		{"bot", plain, "UBOT", false, login.StatusNotInTenant, false},
		{"Slackbot, which Slack does not mark a bot", plain, "USLACKBOT", false, login.StatusNotInTenant, false},
		{"Slack Connect user", plain, "UCONNECT", false, login.StatusNotInTenant, false},
		{"Enterprise user of an unticked workspace", enterprise, "WUNTICKED", false, login.StatusNotInTenant, false},
		{"Enterprise user of a ticked workspace", enterprise, "WTICKED", false, login.StatusMember, false},
		{"a user without a team_id", plain, "UNOTEAM", false, login.StatusUnknown, true},
		{"Slack down", plain, "UMEMBER", true, login.StatusUnknown, true},
		{"junk JSON", provider(f, junkJSON), "UMEMBER", false, login.StatusUnknown, true},
		{"fields of the wrong type", provider(f, badFields), "UMEMBER", false, login.StatusUnknown, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			f.Down(c.down)
			defer f.Down(false)
			got, err := c.s.Check(context.Background(), login.Identity{Subject: c.subject})
			if got != c.want || (err != nil) != c.err {
				t.Fatalf("Check(%s) = %q, %v; want %q, error %v", c.subject, got, err, c.want, c.err)
			}
			// Only a person the directory does not find at all carries
			// login.ErrNotFound beside its deactivated answer.
			if notFound := errors.Is(err, login.ErrNotFound); notFound != (c.subject == "UNOBODY") {
				t.Fatalf("Check(%s): error %v, want login.ErrNotFound only for a person Slack does not find", c.subject, err)
			}
		})
	}
}

func TestListPagesAndFilters(t *testing.T) {
	f := slacktest.New(t)
	for i := range 500 {
		u := slacktest.User{ID: fmt.Sprintf("U%03d", i), TeamID: slacktest.Team, Name: fmt.Sprintf("person%d", i),
			RealName: fmt.Sprintf("Person %d", i), Email: fmt.Sprintf("person%d@example.com", i)}
		switch {
		case i%25 == 1:
			u.IsBot = true
		case i%10 == 2:
			u.IsRestricted = true
		}
		f.AddUser(u)
	}
	f.AddUser(slacktest.User{ID: "USLACKBOT", TeamID: slacktest.Team, Name: "slackbot"})
	s := provider(f, f.Endpoints())
	seen := map[string]login.Member{}
	pages, cursor := 0, ""
	for {
		members, next, err := s.List(context.Background(), slacktest.Team, cursor)
		if err != nil {
			t.Fatal(err)
		}
		pages++
		for _, m := range members {
			seen[m.Subject] = m
		}
		if next == "" {
			break
		}
		cursor = next
	}
	if pages != 3 {
		t.Errorf("%d pages, want 3", pages)
	}
	if len(seen) != 430 {
		t.Errorf("%d members, want 430", len(seen))
	}
	if _, ok := seen["U001"]; ok {
		t.Error("a bot is listed")
	}
	if _, ok := seen["U002"]; ok {
		t.Error("a guest is listed")
	}
	if _, ok := seen["USLACKBOT"]; ok {
		t.Error("Slackbot is listed")
	}
	want := login.Member{Subject: "U000", DisplayName: "person0", RealName: "Person 0", Email: "person0@example.com", Tenant: slacktest.Team}
	if seen["U000"] != want {
		t.Errorf("member %+v, want %+v", seen["U000"], want)
	}
}

// Person answers who the directory says the person is beside the membership
// Check answers, so an administrator's pick can be named and messaged.
func TestPersonNamesTheMember(t *testing.T) {
	f := slacktest.New(t)
	f.AddUser(anna)
	f.AddUser(slacktest.User{ID: "UGUEST", TeamID: slacktest.Team, Name: "guest", IsRestricted: true})
	s := provider(f, f.Endpoints())
	m, status, err := s.Person(context.Background(), anna.ID)
	if err != nil || status != login.StatusMember {
		t.Fatalf("Person(anna) = %q, %v", status, err)
	}
	if m.Subject != anna.ID || m.DisplayName != anna.Name || m.RealName != anna.RealName || m.Email != anna.Email || m.Tenant != slacktest.Team {
		t.Fatalf("Person(anna) = %+v", m)
	}
	if _, status, err := s.Person(context.Background(), "UGUEST"); err != nil || status != login.StatusGuest {
		t.Fatalf("Person(guest) = %q, %v", status, err)
	}
	f.Down(true)
	if _, status, err := s.Person(context.Background(), anna.ID); err == nil || status != login.StatusUnknown {
		t.Fatalf("Person while down = %q, %v", status, err)
	}
}
