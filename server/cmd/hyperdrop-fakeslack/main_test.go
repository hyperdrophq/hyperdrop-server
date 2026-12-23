package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"hyperdrop/server/internal/login"
	"hyperdrop/server/internal/login/slack"
	"hyperdrop/server/internal/login/slacktest"
)

// start runs the fake with args on a loopback port of its own and answers
// its base URL; it stops when the test ends.
func start(t *testing.T, args ...string) string {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	ready := make(chan *slacktest.Fake, 1)
	done := make(chan error, 1)
	go func() {
		done <- run(ctx, append([]string{"-listen", "127.0.0.1:0"}, args...), io.Discard, func(f *slacktest.Fake) { ready <- f })
	}()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	})
	select {
	case f := <-ready:
		return f.URL()
	case err := <-done:
		t.Fatalf("run: %v", err)
	case <-time.After(10 * time.Second):
		t.Fatal("the fake did not start")
	}
	return ""
}

func get[T any](t *testing.T, url string) T {
	t.Helper()
	resp, err := http.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET %s = %d", url, resp.StatusCode)
	}
	var v T
	if err := json.NewDecoder(resp.Body).Decode(&v); err != nil {
		t.Fatal(err)
	}
	return v
}

func post(t *testing.T, url, body string) int {
	t.Helper()
	resp, err := http.Post(url, "application/json", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	return resp.StatusCode
}

func TestTheFlagsSeedTheDirectory(t *testing.T) {
	base := start(t, "-user", "U0001,anna.park,Anna Park,anna@fake.example", "-user", "U0002,chris.lee,Chris Lee,chris@fake.example")
	users := get[[]userView](t, base+"/fake/users")
	want := []userView{
		{ID: "U0001", Name: "anna.park", RealName: "Anna Park", Email: "anna@fake.example"},
		{ID: "U0002", Name: "chris.lee", RealName: "Chris Lee", Email: "chris@fake.example"},
	}
	if len(users) != 2 || users[0] != want[0] || users[1] != want[1] {
		t.Fatalf("users %+v, want %+v", users, want)
	}
	app := get[map[string]string](t, base+"/fake/app")
	if app["clientId"] != slacktest.ClientID || app["clientSecret"] != slacktest.ClientSecret || app["botToken"] != slacktest.BotToken ||
		app["team"] != slacktest.Team || app["teamName"] != slacktest.TeamName {
		t.Fatalf("app %v", app)
	}
	// The directory is Slack's too: users.list answers the seeded people.
	e := slack.Endpoints{APIBase: base + "/api/"}
	ws, _, err := slack.Verify(context.Background(), e, slacktest.BotToken)
	if err != nil || ws.Name != slacktest.TeamName {
		t.Fatalf("verify: %+v, %v", ws, err)
	}
}

func TestAMalformedUserIsRefused(t *testing.T) {
	for _, v := range []string{"U1,anna", "U1,anna,Anna,", "U1,anna,Anna,a@x,extra"} {
		if _, err := parseFlags([]string{"-user", v}, io.Discard); err == nil {
			t.Errorf("-user %q parsed", v)
		}
	}
	if _, err := parseFlags([]string{"stray"}, io.Discard); err == nil {
		t.Error("a stray argument parsed")
	}
}

// The URL flag names the fake as its callers reach it: the issuer of its ID
// tokens and the base of its endpoints, whatever it listens on.
func TestTheURLFlagNamesTheFake(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ready := make(chan *slacktest.Fake, 1)
	done := make(chan error, 1)
	go func() {
		done <- run(ctx, []string{"-listen", "127.0.0.1:0", "-url", "http://fake-slack:18086/"}, io.Discard, func(f *slacktest.Fake) { ready <- f })
	}()
	select {
	case f := <-ready:
		if f.URL() != "http://fake-slack:18086" || f.Endpoints().Issuer != "http://fake-slack:18086" {
			t.Fatalf("URL %q, issuer %q", f.URL(), f.Endpoints().Issuer)
		}
	case err := <-done:
		t.Fatalf("run: %v", err)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

// The control API shapes what the daily sync meets: user groups, the plan, the token's scopes,
// rate limits and a failing page.
func TestTheControlRoutesShapeTheSync(t *testing.T) {
	base := start(t, "-user", "U0001,anna.park,Anna Park,anna@fake.example", "-user", "U0002,chris.lee,Chris Lee,chris@fake.example")
	s := slack.New(slack.Config{ClientID: slacktest.ClientID, ClientSecret: slacktest.ClientSecret, RosterToken: slacktest.BotToken,
		Tenants: []string{slacktest.Team}, Endpoints: slack.Endpoints{APIBase: base + "/api/"}, Clock: slacktest.NewClock(time.Now())})
	ctx := context.Background()

	if code := post(t, base+"/fake/user-groups", `{"id":"S1","handle":"design","name":"Design","members":["U0001","U0002"]}`); code != http.StatusNoContent {
		t.Fatalf("user-groups = %d", code)
	}
	groups, err := s.UserGroups(ctx, []string{slacktest.Team})
	if err != nil || len(groups) != 1 || groups[0] != (login.UserGroup{ID: "S1", Tenant: slacktest.Team, Handle: "design", Name: "Design", Members: 2}) {
		t.Fatalf("user groups %+v, %v", groups, err)
	}
	if members, err := s.UserGroupMembers(ctx, slacktest.Team, "S1"); err != nil || len(members) != 2 {
		t.Fatalf("members %v, %v", members, err)
	}
	if code := post(t, base+"/fake/user-groups", `{"id":"S1","handle":"design","bogus":1}`); code != http.StatusBadRequest {
		t.Fatalf("a malformed user group = %d", code)
	}
	if code := del(t, base+"/fake/user-groups/S1"); code != http.StatusNoContent {
		t.Fatalf("delete user group = %d", code)
	}
	if _, err := s.UserGroupMembers(ctx, slacktest.Team, "S1"); !errors.Is(err, login.ErrGroupGone) {
		t.Fatalf("a deleted group's members = %v", err)
	}

	if code := post(t, base+"/fake/plan", `{"plan":"free"}`); code != http.StatusNoContent {
		t.Fatalf("plan = %d", code)
	}
	if _, err := s.UserGroups(ctx, []string{slacktest.Team}); !errors.Is(err, login.ErrGroupsPlan) {
		t.Fatalf("user groups on a free plan = %v", err)
	}
	post(t, base+"/fake/plan", `{"plan":""}`)

	if code := post(t, base+"/fake/scopes", `{"scopes":["users:read","users:read.email","chat:write","team:read"]}`); code != http.StatusNoContent {
		t.Fatalf("scopes = %d", code)
	}
	if _, err := s.UserGroups(ctx, []string{slacktest.Team}); !errors.Is(err, login.ErrGroupsScope) {
		t.Fatalf("user groups without the scope = %v", err)
	}
	post(t, base+"/fake/scopes", `{"scopes":["users:read","users:read.email","chat:write","usergroups:read","team:read"]}`)

	if code := post(t, base+"/fake/rate-limit", `{"method":"usergroups.list","times":1,"retryAfterSeconds":7}`); code != http.StatusNoContent {
		t.Fatalf("rate-limit = %d", code)
	}
	var rl *login.RateLimited
	if _, err := s.UserGroups(ctx, []string{slacktest.Team}); !errors.As(err, &rl) || rl.RetryAfter != 7*time.Second {
		t.Fatalf("a rate-limited call = %v", err)
	}
	if _, err := s.UserGroups(ctx, []string{slacktest.Team}); err != nil {
		t.Fatalf("the call after the rate limit = %v", err)
	}

	if code := post(t, base+"/fake/fail-page", `{"method":"users.list","page":1}`); code != http.StatusNoContent {
		t.Fatalf("fail-page = %d", code)
	}
	if r := s.Sweep(ctx); r.Complete() {
		t.Fatal("a sweep over a failing page is complete")
	}
	post(t, base+"/fake/fail-page", `{"method":"users.list","page":0}`)
	if r := s.Sweep(ctx); !r.Complete() || r.Members() != 2 {
		t.Fatalf("sweep %+v", r)
	}

	if code := post(t, base+"/fake/refuse", `{"method":"usergroups.list","code":"paid_teams_only"}`); code != http.StatusNoContent {
		t.Fatalf("refuse = %d", code)
	}
	if _, err := s.UserGroups(ctx, []string{slacktest.Team}); !errors.Is(err, login.ErrGroupsPlan) {
		t.Fatalf("a refused call = %v", err)
	}
}

// The control API disables a user group and makes a person a guest of a workspace.
func TestTheControlRoutesDisableAGroupAndMakeAGuest(t *testing.T) {
	base := start(t, "-user", "U0001,anna.park,Anna Park,anna@fake.example")
	s := slack.New(slack.Config{ClientID: slacktest.ClientID, ClientSecret: slacktest.ClientSecret, RosterToken: slacktest.BotToken,
		Tenants: []string{slacktest.Team}, Endpoints: slack.Endpoints{APIBase: base + "/api/"}, Clock: slacktest.NewClock(time.Now())})
	ctx := context.Background()

	post(t, base+"/fake/user-groups", `{"id":"S1","handle":"design","name":"Design","members":["U0001"]}`)
	if code := post(t, base+"/fake/user-groups/S1/disable", ""); code != http.StatusNoContent {
		t.Fatalf("disable = %d", code)
	}
	if code := post(t, base+"/fake/user-groups/S9/disable", ""); code != http.StatusNotFound {
		t.Fatalf("disable of no group = %d", code)
	}
	if groups, err := s.UserGroups(ctx, []string{slacktest.Team}); err != nil || len(groups) != 0 {
		t.Fatalf("user groups after the disable %+v, %v", groups, err)
	}

	if code := post(t, base+"/fake/users/U0001/guest-in", `{"teams":["`+slacktest.Team+`"]}`); code != http.StatusNoContent {
		t.Fatalf("guest-in = %d", code)
	}
	if code := post(t, base+"/fake/users/U9/guest-in", `{"teams":["`+slacktest.Team+`"]}`); code != http.StatusNotFound {
		t.Fatalf("guest-in of nobody = %d", code)
	}
	if code := post(t, base+"/fake/users/U0001/guest-in", `{"teams":"T1"}`); code != http.StatusBadRequest {
		t.Fatalf("a malformed guest-in = %d", code)
	}
	if status, _ := s.Check(ctx, login.Identity{Subject: "U0001"}); status != login.StatusGuest {
		t.Fatalf("Check of the guest = %q", status)
	}
	if r := s.Sweep(ctx); !r.Complete() || r.People[0].Status != login.StatusGuest {
		t.Fatalf("sweep %+v", r)
	}
	post(t, base+"/fake/users/U0001/guest-in", `{"teams":[]}`)
	if status, _ := s.Check(ctx, login.Identity{Subject: "U0001"}); status != login.StatusMember {
		t.Fatalf("Check after the guest-in is cleared = %q", status)
	}
}

func del(t *testing.T, url string) int {
	t.Helper()
	req, err := http.NewRequest(http.MethodDelete, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	return resp.StatusCode
}

func TestNextSignInDeactivateAndMessages(t *testing.T) {
	base := start(t, "-user", "U0001,anna.park,Anna Park,anna@fake.example")
	if code := post(t, base+"/fake/next-sign-in", `{"user":"U0001"}`); code != http.StatusNoContent {
		t.Fatalf("next-sign-in = %d", code)
	}
	if code := post(t, base+"/fake/next-sign-in", `{"user":"U9"}`); code != http.StatusNotFound {
		t.Fatalf("next-sign-in of nobody = %d", code)
	}
	// The authorize page signs in the person named.
	c := http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := c.Get(base + "/openid/connect/authorize?client_id=" + slacktest.ClientID + "&response_type=code&redirect_uri=https%3A%2F%2Fhd.example.com%2Fcb&state=s")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusFound || !strings.HasPrefix(resp.Header.Get("Location"), "https://hd.example.com/cb?") {
		t.Fatalf("authorize = %d %q", resp.StatusCode, resp.Header.Get("Location"))
	}

	if code := post(t, base+"/fake/users/U0001/deactivate", ""); code != http.StatusNoContent {
		t.Fatalf("deactivate = %d", code)
	}
	if code := post(t, base+"/fake/users/U9/deactivate", ""); code != http.StatusNotFound {
		t.Fatalf("deactivate nobody = %d", code)
	}
	if users := get[[]userView](t, base+"/fake/users"); !users[0].Deleted {
		t.Fatalf("users after the deactivation %+v", users)
	}
	// Slack's own answer about the person says so.
	s := slack.New(slack.Config{ClientID: slacktest.ClientID, ClientSecret: slacktest.ClientSecret, RosterToken: slacktest.BotToken,
		Tenants: []string{slacktest.Team}, Endpoints: slack.Endpoints{APIBase: base + "/api/"}})
	if status, _ := s.Check(context.Background(), login.Identity{Subject: "U0001"}); status != login.StatusDeactivated {
		t.Fatalf("the directory calls the person %q", status)
	}
	if code := post(t, base+"/fake/users/U9/reactivate", ""); code != http.StatusNotFound {
		t.Fatalf("reactivate nobody = %d", code)
	}
	if code := post(t, base+"/fake/users/U0001/reactivate", ""); code != http.StatusNoContent {
		t.Fatalf("reactivate = %d", code)
	}
	if status, err := s.Check(context.Background(), login.Identity{Subject: "U0001"}); err != nil || status != login.StatusMember {
		t.Fatalf("after reactivation the directory calls the person %q, %v", status, err)
	}
	// What the app posts is listed.
	if err := s.Message(context.Background(), "U0001", "hello"); err != nil {
		t.Fatal(err)
	}
	msgs := get[[]messageView](t, base+"/fake/messages")
	if len(msgs) != 1 || msgs[0] != (messageView{To: "U0001", Text: "hello"}) {
		t.Fatalf("messages %+v", msgs)
	}
}
