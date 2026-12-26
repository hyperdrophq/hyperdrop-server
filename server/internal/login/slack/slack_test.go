package slack_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"hyperdrop/server/internal/login"
	"hyperdrop/server/internal/login/slack"
	"hyperdrop/server/internal/login/slacktest"
)

const redirect = "https://hd.example.com/login/p1/callback"

var anna = slacktest.User{ID: "U1", TeamID: slacktest.Team, Name: "anna", RealName: "Anna Smith", Email: "anna@example.com"}

func provider(f *slacktest.Fake, e slack.Endpoints) *slack.Slack {
	return slack.New(slack.Config{
		ClientID: slacktest.ClientID, ClientSecret: slacktest.ClientSecret, RosterToken: slacktest.BotToken,
		Tenants: []string{slacktest.Team}, Endpoints: e,
	})
}

func start() login.Start {
	return login.Start{State: "state-1", Nonce: "nonce-1", RedirectURL: redirect, Tenants: []string{slacktest.Team}}
}

// atSlack follows the browser to the fake's authorize page and returns the query Slack sends it
// back to the redirect URL with.
func atSlack(t *testing.T, f *slacktest.Fake, authURL string) url.Values {
	t.Helper()
	c := *f.Endpoints().HTTPClient
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := c.Get(authURL)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("authorize answered %d", resp.StatusCode)
	}
	back, err := url.Parse(resp.Header.Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	if got := back.Scheme + "://" + back.Host + back.Path; got != redirect {
		t.Fatalf("authorize sent the browser to %s", got)
	}
	return back.Query()
}

func signIn(t *testing.T, f *slacktest.Fake, s *slack.Slack) (login.Identity, login.Result) {
	t.Helper()
	callback := atSlack(t, f, s.Begin(start()))
	return s.Finish(context.Background(), start(), callback)
}

func setUp(t *testing.T) (*slacktest.Fake, *slack.Slack) {
	f := slacktest.New(t)
	f.AddUser(anna)
	f.NextSignIn(anna.ID)
	return f, provider(f, f.Endpoints())
}

func TestASignInFinishes(t *testing.T) {
	f, s := setUp(t)
	idn, res := signIn(t, f, s)
	if res != login.ResultOK {
		t.Fatalf("result %v", res)
	}
	want := login.Identity{Subject: "U1", Tenant: slacktest.Team, Email: "anna@example.com", DisplayName: "Anna Smith"}
	if idn != want {
		t.Fatalf("identity %+v, want %+v", idn, want)
	}
}

func TestBeginAsksForTheCodeFlowWithoutResponseModeOrPKCE(t *testing.T) {
	_, s := setUp(t)
	u, err := url.Parse(s.Begin(start()))
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	if q.Get("response_type") != "code" || q.Get("scope") != "openid email profile" || q.Get("state") != "state-1" ||
		q.Get("nonce") != "nonce-1" || q.Get("redirect_uri") != redirect || q.Get("client_id") != slacktest.ClientID {
		t.Fatalf("authorize query %v", q)
	}
	for _, absent := range []string{"response_mode", "code_challenge", "code_challenge_method", "team"} {
		if q.Has(absent) {
			t.Errorf("authorize query names %s: %v", absent, q)
		}
	}
}

func TestBeginNamesTheTeamOnlyForOneEnterpriseWorkspace(t *testing.T) {
	f := slacktest.New(t)
	for _, c := range []struct {
		enterprise string
		tenants    []string
		team       string
	}{
		{"", []string{"T1"}, ""},
		{"E1", []string{"T1"}, "T1"},
		{"E1", []string{"T1", "T2"}, ""},
	} {
		s := slack.New(slack.Config{ClientID: slacktest.ClientID, EnterpriseID: c.enterprise, Tenants: c.tenants, Endpoints: f.Endpoints()})
		st := start()
		st.Tenants = c.tenants
		u, err := url.Parse(s.Begin(st))
		if err != nil {
			t.Fatal(err)
		}
		if got := u.Query().Get("team"); got != c.team {
			t.Errorf("enterprise %q tenants %v: team %q, want %q", c.enterprise, c.tenants, got, c.team)
		}
	}
}

func expectBadProof(t *testing.T, kind string) {
	t.Helper()
	f, s := setUp(t)
	f.Tamper(kind)
	if idn, res := signIn(t, f, s); res != login.ResultBadProof || idn != (login.Identity{}) {
		t.Fatalf("tampered %q: result %v, identity %+v", kind, res, idn)
	}
}

func TestAForgedSignatureIsBadProof(t *testing.T) { expectBadProof(t, "sig") }
func TestAnotherAudienceIsBadProof(t *testing.T)  { expectBadProof(t, "aud") }
func TestAnotherIssuerIsBadProof(t *testing.T)    { expectBadProof(t, "iss") }
func TestAnExpiredTokenIsBadProof(t *testing.T)   { expectBadProof(t, "exp") }
func TestAnotherNonceIsBadProof(t *testing.T)     { expectBadProof(t, "nonce") }

// A token Slack signed for a workspace the start does not admit is its own
// result, with no identity: the person is proved and is someone else's.
func TestATokenOfAnotherTeamIsOtherTenant(t *testing.T) {
	f, s := setUp(t)
	f.Tamper("team")
	if idn, res := signIn(t, f, s); res != login.ResultOtherTenant || idn != (login.Identity{}) {
		t.Fatalf("a token naming another team: result %v, identity %+v", res, idn)
	}
}

func TestAnotherTeamIsRefused(t *testing.T) {
	f, s := setUp(t)
	f.AddUser(slacktest.User{ID: "U9", TeamID: "T-OTHER", Name: "eve", Email: "eve@other.example"})
	f.NextSignIn("U9")
	if idn, res := signIn(t, f, s); res != login.ResultOtherTenant || idn != (login.Identity{}) {
		t.Fatalf("result %v, identity %+v", res, idn)
	}
}

func TestAnotherStateIsBadProof(t *testing.T) {
	f, s := setUp(t)
	callback := atSlack(t, f, s.Begin(start()))
	callback.Set("state", "state-2")
	if _, res := s.Finish(context.Background(), start(), callback); res != login.ResultBadProof {
		t.Fatalf("result %v", res)
	}
}

func TestAReplayedCodeIsBadProof(t *testing.T) {
	f, s := setUp(t)
	callback := atSlack(t, f, s.Begin(start()))
	if _, res := s.Finish(context.Background(), start(), callback); res != login.ResultOK {
		t.Fatalf("first: result %v", res)
	}
	if _, res := s.Finish(context.Background(), start(), callback); res != login.ResultBadProof {
		t.Fatalf("replayed: result %v", res)
	}
}

func TestCancelledAtSlackIsDenied(t *testing.T) {
	_, s := setUp(t)
	callback := url.Values{"error": {"access_denied"}, "state": {"state-1"}}
	if _, res := s.Finish(context.Background(), start(), callback); res != login.ResultDenied {
		t.Fatalf("result %v", res)
	}
}

func TestSlackDownIsUnknown(t *testing.T) {
	f, s := setUp(t)
	callback := atSlack(t, f, s.Begin(start()))
	f.Down(true)
	if _, res := s.Finish(context.Background(), start(), callback); res != login.ResultUnknown {
		t.Fatalf("result %v", res)
	}
}

func TestSlackSlowIsUnknownWithinTheTimeout(t *testing.T) {
	f, s := setUp(t)
	callback := atSlack(t, f, s.Begin(start()))
	f.Slow(10 * time.Second)
	began := time.Now()
	_, res := s.Finish(context.Background(), start(), callback)
	if took := time.Since(began); took > 6*time.Second {
		t.Fatalf("Finish took %v", took)
	}
	if res != login.ResultUnknown {
		t.Fatalf("result %v", res)
	}
}

func junk(t *testing.T, body string) *httptest.Server {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestAJunkTokenAnswerIsUnknown(t *testing.T) {
	f, _ := setUp(t)
	e := f.Endpoints()
	e.TokenURL = junk(t, "<html>Slack is having trouble</html>").URL
	s := provider(f, e)
	callback := atSlack(t, f, s.Begin(start()))
	if _, res := s.Finish(context.Background(), start(), callback); res != login.ResultUnknown {
		t.Fatalf("result %v", res)
	}
}

// finishAgainst signs in with the token endpoint replaced by one answering status and body.
func finishAgainst(t *testing.T, status int, body string) login.Result {
	t.Helper()
	f, _ := setUp(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(status)
		w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	e := f.Endpoints()
	e.TokenURL = srv.URL
	s := provider(f, e)
	_, res := s.Finish(context.Background(), start(), atSlack(t, f, s.Begin(start())))
	return res
}

func TestARateLimitedExchangeIsUnknown(t *testing.T) {
	if res := finishAgainst(t, http.StatusTooManyRequests, `{"ok":false,"error":"ratelimited"}`); res != login.ResultUnknown {
		t.Fatalf("result %v", res)
	}
}

func TestAnInternalErrorAtTheExchangeIsUnknown(t *testing.T) {
	if res := finishAgainst(t, http.StatusOK, `{"ok":false,"error":"internal_error"}`); res != login.ResultUnknown {
		t.Fatalf("result %v", res)
	}
}

func TestARefusedCodeIsBadProof(t *testing.T) {
	if res := finishAgainst(t, http.StatusOK, `{"ok":false,"error":"invalid_code"}`); res != login.ResultBadProof {
		t.Fatalf("result %v", res)
	}
}

func TestAWrongClientSecretIsUnknown(t *testing.T) {
	f, _ := setUp(t)
	s := slack.New(slack.Config{ClientID: slacktest.ClientID, ClientSecret: "not-the-secret", Tenants: []string{slacktest.Team}, Endpoints: f.Endpoints()})
	if _, res := s.Finish(context.Background(), start(), atSlack(t, f, s.Begin(start()))); res != login.ResultUnknown {
		t.Fatalf("result %v", res)
	}
}

func TestJunkSigningKeysAreUnknown(t *testing.T) {
	f, _ := setUp(t)
	e := f.Endpoints()
	e.JWKSURL = junk(t, "<html>Slack is having trouble</html>").URL
	s := provider(f, e)
	callback := atSlack(t, f, s.Begin(start()))
	if _, res := s.Finish(context.Background(), start(), callback); res != login.ResultUnknown {
		t.Fatalf("result %v", res)
	}
}

func TestVerifyNamesTheWorkspace(t *testing.T) {
	f := slacktest.New(t)
	f.SetTeam("T1", "Acme")
	ws, choices, err := slack.Verify(context.Background(), f.Endpoints(), slacktest.BotToken)
	if err != nil {
		t.Fatal(err)
	}
	if ws.TeamID != "T1" || ws.Name != "Acme" || ws.EnterpriseID != "" {
		t.Fatalf("workspace %+v", ws)
	}
	if len(choices) != 1 || choices[0] != (slack.LoginTenantChoice{TeamID: "T1", Name: "Acme"}) {
		t.Fatalf("choices %+v", choices)
	}
	if _, _, err := slack.Verify(context.Background(), f.Endpoints(), "xoxb-wrong"); err == nil {
		t.Fatal("a wrong bot token verified")
	}
}

func TestVerifyListsTheOrgWorkspaces(t *testing.T) {
	f := slacktest.New(t)
	f.SetTeam("E1", "Acme Org")
	f.SetTeam("T1", "Acme Design")
	f.SetTeam("T2", "Acme Sales")
	f.SetEnterprise("E1", "T1", "T2")
	ws, choices, err := slack.Verify(context.Background(), f.Endpoints(), slacktest.BotToken)
	if err != nil {
		t.Fatal(err)
	}
	if ws.EnterpriseID != "E1" || ws.EnterpriseName != "Acme Org" {
		t.Fatalf("workspace %+v", ws)
	}
	want := []slack.LoginTenantChoice{{TeamID: "T1", Name: "Acme Design"}, {TeamID: "T2", Name: "Acme Sales"}}
	if len(choices) != len(want) || choices[0] != want[0] || choices[1] != want[1] {
		t.Fatalf("choices %+v", choices)
	}
}

func TestAMessageReachesTheUser(t *testing.T) {
	f, s := setUp(t)
	if err := s.Message(context.Background(), "U1", "You can sign in: https://hd.example.com"); err != nil {
		t.Fatal(err)
	}
	got := f.Messages()
	if len(got) != 1 || got[0].To != "U1" || !strings.Contains(got[0].Text, "https://hd.example.com") {
		t.Fatalf("messages %+v", got)
	}
	if err := s.Message(context.Background(), "U404", "hello"); err == nil {
		t.Fatal("a message to nobody succeeded")
	}
}

func TestTeamInfoNamesAWorkspaceTheTokenReaches(t *testing.T) {
	f := slacktest.New(t)
	f.SetTeam("E1", "Acme Org")
	f.SetTeam("T2", "Acme Sales")
	f.SetEnterprise("E1", "T1", "T2")
	got, err := slack.TeamInfo(context.Background(), f.Endpoints(), slacktest.BotToken, "T2")
	if err != nil || got != (slack.LoginTenantChoice{TeamID: "T2", Name: "Acme Sales"}) {
		t.Fatalf("TeamInfo(T2) = %+v, %v", got, err)
	}
	var apiErr *slack.APIError
	if _, err := slack.TeamInfo(context.Background(), f.Endpoints(), slacktest.BotToken, "T9"); !errors.As(err, &apiErr) {
		t.Fatalf("TeamInfo(T9): err = %v, want the API's refusal", err)
	}
}
