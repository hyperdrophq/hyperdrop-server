package slacktest_test

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"hyperdrop/server/internal/login"
	"hyperdrop/server/internal/login/slack"
	"hyperdrop/server/internal/login/slacktest"
)

// serve starts a fake on a loopback port of its own, naming base, built from
// the listener's port, as its URL.
func serve(t *testing.T, base func(port string) string) (*slacktest.Fake, string) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, port, _ := net.SplitHostPort(l.Addr().String())
	u := base(port)
	f, err := slacktest.Serve(l, u)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(f.Close)
	return f, u
}

// A fake served on a listener answers under the URL it was given, which is
// the issuer of its ID tokens: a sign-in through that URL verifies.
func TestServeAnswersUnderItsURL(t *testing.T) {
	f, u := serve(t, func(port string) string { return "http://localhost:" + port })
	if f.URL() != u {
		t.Fatalf("URL %q, want %q", f.URL(), u)
	}
	e := f.Endpoints()
	if e.Issuer != u || !strings.HasPrefix(e.AuthURL, u+"/") || !strings.HasPrefix(e.APIBase, u+"/") {
		t.Fatalf("endpoints %+v are not under %s", e, u)
	}
	anna := slacktest.User{ID: "U1", TeamID: slacktest.Team, Name: "anna", RealName: "Anna Smith", Email: "anna@example.com"}
	f.AddUser(anna)
	f.NextSignIn(anna.ID)

	s := slack.New(slack.Config{
		ClientID: slacktest.ClientID, ClientSecret: slacktest.ClientSecret, RosterToken: slacktest.BotToken,
		Tenants: []string{slacktest.Team}, Endpoints: e,
	})
	const redirect = "https://hd.example.com/login/p1/callback"
	st := login.Start{State: "state-1", Nonce: "nonce-1", RedirectURL: redirect, Tenants: []string{slacktest.Team}}
	c := http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := c.Get(s.Begin(st))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	back, err := url.Parse(resp.Header.Get("Location"))
	if err != nil || resp.StatusCode != http.StatusFound {
		t.Fatalf("authorize answered %d, %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	idn, res := s.Finish(context.Background(), st, back.Query())
	if res != login.ResultOK || idn.Subject != anna.ID {
		t.Fatalf("sign-in through %s: %v, %+v", u, res, idn)
	}
}

// Handle serves a route of the caller's beside the fake's own.
func TestHandleServesBesideTheFake(t *testing.T) {
	f, u := serve(t, func(port string) string { return "http://127.0.0.1:" + port })
	f.Handle("GET /extra", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "extra") }))
	resp, err := http.Get(u + "/extra")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK || string(body) != "extra" {
		t.Fatalf("GET /extra = %d %q", resp.StatusCode, body)
	}
	if _, _, err := slack.Verify(context.Background(), f.Endpoints(), slacktest.BotToken); err != nil {
		t.Fatalf("the fake's own routes beside it: %v", err)
	}
}
