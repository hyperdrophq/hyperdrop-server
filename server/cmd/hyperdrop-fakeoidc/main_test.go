package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"hyperdrop/server/internal/login"
	"hyperdrop/server/internal/login/oidc"
	"hyperdrop/server/internal/login/oidctest"
	"hyperdrop/server/internal/login/outbound"
)

// start runs the fake with args on a loopback port of its own and answers its issuer; it stops
// when the test ends.
func start(t *testing.T, args ...string) string {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	ready := make(chan *oidctest.Fake, 1)
	done := make(chan error, 1)
	go func() {
		done <- run(ctx, append([]string{"-listen", "127.0.0.1:0"}, args...), io.Discard, func(f *oidctest.Fake) { ready <- f })
	}()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	})
	select {
	case f := <-ready:
		return f.Issuer()
	case err := <-done:
		t.Fatalf("run: %v", err)
	case <-time.After(10 * time.Second):
		t.Fatal("the fake did not start")
	}
	return ""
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

// signIn runs one sign-in through the issuer over HTTP, as the server and a browser would: the
// provider's authorize address is fetched without following its redirect, and the query that
// redirect carries back is what the provider finishes with.
func signIn(t *testing.T, p *oidc.Provider) (login.Identity, login.Result) {
	t.Helper()
	s := login.Start{State: "state-" + time.Now().Format("150405.000000000"), Nonce: "nonce-1",
		PKCEVerifier: strings.Repeat("v", 43), RedirectURL: "https://share.example.com/login/abc/callback"}
	browser := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := browser.Get(p.Begin(s))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("authorize = %d, want 302", resp.StatusCode)
	}
	back, err := url.Parse(resp.Header.Get("Location"))
	if err != nil || !strings.HasPrefix(back.String(), s.RedirectURL+"?") {
		t.Fatalf("authorize sent the browser to %q (%v)", resp.Header.Get("Location"), err)
	}
	return p.Finish(context.Background(), s, back.Query())
}

// The control routes drive whole sign-ins: /fake/app names what to paste, /fake/next chooses the
// person the next authorize signs in, once, the first -user being everyone else's, and /fake/deny
// makes the next authorize a cancel.
func TestTheControlRoutesDriveASignIn(t *testing.T) {
	issuer := start(t, "-user", "u-ada,ada@fake.example,Ada Lovelace", "-user", "u-bob,bob@fake.example,Bob Byte,groups=staff")

	resp, err := http.Get(issuer + "/fake/app")
	if err != nil {
		t.Fatal(err)
	}
	var app map[string]string
	err = json.NewDecoder(resp.Body).Decode(&app)
	resp.Body.Close()
	if err != nil || resp.StatusCode != http.StatusOK || app["issuer"] != issuer || app["clientId"] != oidctest.ClientID ||
		app["clientSecret"] != oidctest.ClientSecret {
		t.Fatalf("GET /fake/app = %d %v %v", resp.StatusCode, app, err)
	}

	p, err := oidc.New(context.Background(), oidc.Config{Kind: "oidc", Issuer: app["issuer"], ClientID: app["clientId"],
		ClientSecret: app["clientSecret"], RequiredClaim: "groups", RequiredValue: "staff",
		HTTP: outbound.New(outbound.Policy{AllowPrivate: true})})
	if err != nil {
		t.Fatal(err)
	}
	if code := post(t, issuer+"/fake/next", `{"sub":"u-bob"}`); code != http.StatusNoContent {
		t.Fatalf("POST /fake/next = %d", code)
	}
	if idn, res := signIn(t, p); res != login.ResultOK || idn.Subject != "u-bob" || idn.Email != "bob@fake.example" ||
		idn.DisplayName != "Bob Byte" {
		t.Fatalf("the chosen sign-in = %+v %v", idn, res)
	}
	// The choice is spent: the first -user signs in next, and lacks the required claim.
	if idn, res := signIn(t, p); res != login.ResultOtherTenant {
		t.Fatalf("the sign-in after the chosen one = %+v %v, want the first user, refused", idn, res)
	}

	if code := post(t, issuer+"/fake/deny", ``); code != http.StatusNoContent {
		t.Fatalf("POST /fake/deny = %d", code)
	}
	if _, res := signIn(t, p); res != login.ResultDenied {
		t.Fatalf("a denied sign-in = %v", res)
	}
	plain, err := oidc.New(context.Background(), oidc.Config{Kind: "oidc", Issuer: issuer, ClientID: oidctest.ClientID,
		ClientSecret: oidctest.ClientSecret, HTTP: outbound.New(outbound.Policy{AllowPrivate: true})})
	if err != nil {
		t.Fatal(err)
	}
	if idn, res := signIn(t, plain); res != login.ResultOK || idn.Subject != "u-ada" {
		t.Fatalf("the sign-in after the deny = %+v %v, want the first user", idn, res)
	}

	for body, want := range map[string]int{`{"sub":"u-nobody"}`: http.StatusNotFound, `{"user":"u-ada"}`: http.StatusBadRequest,
		`not json`: http.StatusBadRequest} {
		if code := post(t, issuer+"/fake/next", body); code != want {
			t.Errorf("POST /fake/next %s = %d, want %d", body, code, want)
		}
	}
}

// The control routes take only a JSON body, so no web page can drive the fake: a body of any
// other type, or of none, is 415 and changes nothing.
func TestTheControlRoutesTakeOnlyJSON(t *testing.T) {
	issuer := start(t, "-user", "u-ada,ada@fake.example,Ada Lovelace", "-user", "u-bob,bob@fake.example,Bob Byte")
	for _, path := range []string{"/fake/next", "/fake/deny"} {
		for _, ct := range []string{"", "text/plain", "application/x-www-form-urlencoded", "multipart/form-data; boundary=x"} {
			req, err := http.NewRequest(http.MethodPost, issuer+path, strings.NewReader(`{"sub":"u-bob"}`))
			if err != nil {
				t.Fatal(err)
			}
			if ct != "" {
				req.Header.Set("Content-Type", ct)
			}
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			if resp.StatusCode != http.StatusUnsupportedMediaType {
				t.Errorf("POST %s with Content-Type %q = %d, want 415", path, ct, resp.StatusCode)
			}
		}
	}
	p, err := oidc.New(context.Background(), oidc.Config{Kind: "oidc", Issuer: issuer, ClientID: oidctest.ClientID,
		ClientSecret: oidctest.ClientSecret, HTTP: outbound.New(outbound.Policy{AllowPrivate: true})})
	if err != nil {
		t.Fatal(err)
	}
	if idn, res := signIn(t, p); res != login.ResultOK || idn.Subject != "u-ada" {
		t.Fatalf("the sign-in after the refused control requests = %+v %v, want the first user", idn, res)
	}
	if code := post(t, issuer+"/fake/next", `{"sub":"u-bob"}`); code != http.StatusNoContent {
		t.Fatalf("POST /fake/next as JSON = %d", code)
	}
	resp, err := http.Post(issuer+"/fake/deny", "application/json; charset=utf-8", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("POST /fake/deny as JSON with a charset = %d", resp.StatusCode)
	}
}

func TestTheFlagsAreChecked(t *testing.T) {
	for _, args := range [][]string{
		{},
		{"-user", "u-1,a@x"},
		{"-user", "u-1,,A"},
		{"-user", "u-1,a@x,A,hd"},
		{"-user", "u-1,a@x,A,=x"},
		{"-user", "u-1,a@x,A,aud=other"},
		{"-user", "u-1,a@x,A,hd=a,hd=b"},
		{"-user", "u-1,a@x,A", "-user", "u-1,b@x,B"},
		{"-user", "u-1,a@x,A", "stray"},
		{"-user", "u-1,a@x,A", "-listen", "0.0.0.0:18087"},
		{"-user", "u-1,a@x,A", "-listen", ":18087"},
		{"-user", "u-1,a@x,A", "-listen", "192.0.2.1:18087"},
		{"-user", "u-1,a@x,A", "-listen", "fake.example:18087"},
		{"-user", "u-1,a@x,A", "-url", "fake.example:18087"},
		{"-user", "u-1,a@x,A", "-url", "ftp://fake.example:18087"},
		{"-user", "u-1,a@x,A", "-url", "http://fake.example:18087/issuer"},
		{"-user", "u-1,a@x,A", "-url", "http://fake.example:18087/?x=1"},
	} {
		if _, err := parseFlags(args, io.Discard); err == nil {
			t.Errorf("%q parsed", args)
		}
	}
	for _, args := range [][]string{
		{"-user", "u-1,a@x,A,hd=example.com,acct=0"},
		{"-user", "u-1,a@x,A", "-listen", "localhost:18087"},
		{"-user", "u-1,a@x,A", "-listen", "[::1]:18087"},
		{"-user", "u-1,a@x,A", "-listen", "0.0.0.0:18087", "-allow-remote"},
		{"-user", "u-1,a@x,A", "-listen", "0.0.0.0:18087", "-allow-remote", "-url", "http://hd-web-e2e-oidc:18087"},
	} {
		if _, err := parseFlags(args, io.Discard); err != nil {
			t.Errorf("%q: %v", args, err)
		}
	}
}
