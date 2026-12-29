package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"html"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"hyperdrop/server/internal/login"
	"hyperdrop/server/internal/login/outbound"
	"hyperdrop/server/internal/login/saml"
	"hyperdrop/server/internal/login/samltest"
)

const (
	callback = "https://share.example.com/login/abc/callback"
	acs      = "https://share.example.com/login/abc/acs"
)

// start runs the fake with args on a loopback port of its own and answers its base URL; it stops
// when the test ends.
func start(t *testing.T, args ...string) string {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	ready := make(chan *samltest.Fake, 1)
	done := make(chan error, 1)
	go func() {
		done <- run(ctx, append([]string{"-listen", "127.0.0.1:0"}, args...), io.Discard, func(f *samltest.Fake) { ready <- f })
	}()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	})
	select {
	case f := <-ready:
		return strings.TrimSuffix(f.MetadataURL(), "/metadata")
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

func get(t *testing.T, url string) (int, []byte) {
	t.Helper()
	resp, err := http.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	return resp.StatusCode, body
}

// app reads /fake/app.
func app(t *testing.T, base string) map[string]string {
	t.Helper()
	code, body := get(t, base+"/fake/app")
	var out map[string]string
	if err := json.Unmarshal(body, &out); err != nil || code != http.StatusOK {
		t.Fatalf("GET /fake/app = %d %s (%v)", code, body, err)
	}
	return out
}

var (
	formAction = regexp.MustCompile(`<form method="post" action="([^"]*)">`)
	formField  = regexp.MustCompile(`<input type="hidden" name="([A-Za-z]+)" value="([^"]*)">`)
)

// form reads the page the fake answers a browser with: the address it posts to and the fields it
// posts.
func form(t *testing.T, page []byte) (string, url.Values) {
	t.Helper()
	m := formAction.FindSubmatch(page)
	if m == nil || !bytes.Contains(page, []byte(".submit()")) {
		t.Fatalf("not a page that posts at once:\n%s", page)
	}
	fields := url.Values{}
	for _, f := range formField.FindAllSubmatch(page, -1) {
		fields.Add(string(f[1]), html.UnescapeString(string(f[2])))
	}
	return html.UnescapeString(string(m[1])), fields
}

// provider is the SAML login the server builds from what the test pastes: the metadata XML of
// /fake/app.
func provider(t *testing.T, metadataXML string) *saml.Provider {
	t.Helper()
	idp, err := saml.ParseMetadata([]byte(metadataXML))
	if err != nil {
		t.Fatal(err)
	}
	p, err := saml.New(saml.Config{IdP: idp})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// signIn runs one sign-in through the fake over HTTP, as the server and a browser would: the
// browser opens the address Begin answers, and the form the fake's page posts to the ACS is what
// the provider finishes with.
func signIn(t *testing.T, p *saml.Provider) (login.Identity, login.Result) {
	t.Helper()
	s := login.Start{State: "state-" + time.Now().Format("150405.000000000"), Nonce: "nonce-" + time.Now().Format("150405.000000000"),
		RedirectURL: callback}
	code, page := get(t, p.Begin(s))
	if code != http.StatusOK {
		t.Fatalf("/sso = %d\n%s", code, page)
	}
	action, fields := form(t, page)
	if action != acs || fields.Get("RelayState") != s.State {
		t.Fatalf("the page posts %v to %s", fields, action)
	}
	return p.Finish(context.Background(), s, fields)
}

// The control routes drive whole sign-ins: /fake/app names what to paste, /fake/next chooses the
// person the next answer names, once, the first -user being everyone else's, and /fake/deny makes
// the next answer a refusal.
func TestTheControlRoutesDriveASignIn(t *testing.T) {
	base := start(t, "-user", "u-ada,ada@fake.example,Ada Lovelace",
		"-user", "u-bob,bob@fake.example,Bob Byte,groups=staff,groups=hyperdrop")

	a := app(t, base)
	if a["entityId"] != base+"/metadata" || a["metadataUrl"] != base+"/metadata" {
		t.Fatalf("GET /fake/app = %v", a)
	}
	idp, err := saml.ParseMetadata([]byte(a["metadataXml"]))
	if err != nil || idp.EntityID != a["entityId"] || idp.SSOURL != base+"/sso" || len(idp.Certificates) != 1 {
		t.Fatalf("the metadata XML = %+v, %v", idp, err)
	}
	fetched, err := saml.FetchMetadata(context.Background(), outbound.New(outbound.Policy{AllowPrivate: true}), a["metadataUrl"])
	if err != nil || fetched.EntityID != idp.EntityID {
		t.Fatalf("the metadata address = %+v, %v", fetched, err)
	}

	p := provider(t, a["metadataXml"])
	if idn, res := signIn(t, p); res != login.ResultOK || idn.Subject != "u-ada" || idn.Email != "ada@fake.example" ||
		idn.DisplayName != "Ada Lovelace" {
		t.Fatalf("the default sign-in = %+v %v", idn, res)
	}
	if code := post(t, base+"/fake/next", `{"nameId":"u-bob"}`); code != http.StatusNoContent {
		t.Fatalf("POST /fake/next = %d", code)
	}
	idp, _ = saml.ParseMetadata([]byte(a["metadataXml"]))
	staff, err := saml.New(saml.Config{IdP: idp, RequiredAttribute: "groups", RequiredValue: "hyperdrop"})
	if err != nil {
		t.Fatal(err)
	}
	if idn, res := signIn(t, staff); res != login.ResultOK || idn.Subject != "u-bob" || idn.Email != "bob@fake.example" ||
		idn.DisplayName != "Bob Byte" {
		t.Fatalf("the chosen sign-in = %+v %v", idn, res)
	}
	// The choice is spent: the first -user signs in next, and lacks the required attribute.
	if idn, res := signIn(t, staff); res != login.ResultOtherTenant {
		t.Fatalf("the sign-in after the chosen one = %+v %v, want the first user, refused", idn, res)
	}

	if code := post(t, base+"/fake/deny", ``); code != http.StatusNoContent {
		t.Fatalf("POST /fake/deny = %d", code)
	}
	if _, res := signIn(t, p); res != login.ResultDenied {
		t.Fatalf("a denied sign-in = %v", res)
	}
	if idn, res := signIn(t, p); res != login.ResultOK || idn.Subject != "u-ada" {
		t.Fatalf("the sign-in after the deny = %+v %v, want the first user", idn, res)
	}

	for body, want := range map[string]int{`{"nameId":"u-nobody"}`: http.StatusNotFound, `{"sub":"u-ada"}`: http.StatusBadRequest,
		`not json`: http.StatusBadRequest, `{"nameId":"u-ada"} {}`: http.StatusBadRequest} {
		if code := post(t, base+"/fake/next", body); code != want {
			t.Errorf("POST /fake/next %s = %d, want %d", body, code, want)
		}
	}
}

// /fake/rotate makes a new key sign: kept, the old certificate is listed after the new one at
// /metadata and in /fake/app, so a login holding the old metadata alone no longer verifies an
// answer and one reading the new metadata does; not kept, the new certificate alone is listed.
func TestRotateAddsACertificate(t *testing.T) {
	base := start(t, "-user", "u-ada,ada@fake.example,Ada Lovelace")
	before := app(t, base)["metadataXml"]
	old := provider(t, before)

	if code := post(t, base+"/fake/rotate", `{"keepOld":true}`); code != http.StatusNoContent {
		t.Fatalf("POST /fake/rotate = %d", code)
	}
	code, body := get(t, base+"/metadata")
	idp, err := saml.ParseMetadata(body)
	if code != http.StatusOK || err != nil || len(idp.Certificates) != 2 {
		t.Fatalf("/metadata after a rotation keeping the old key = %d, %d certificates, %v", code, len(idp.Certificates), err)
	}
	first, _ := saml.ParseMetadata([]byte(before))
	if !bytes.Equal(idp.Certificates[1], first.Certificates[0]) || bytes.Equal(idp.Certificates[0], first.Certificates[0]) {
		t.Fatal("a rotation keeping the old key lists the new certificate, then the old one")
	}
	if now := app(t, base)["metadataXml"]; now != string(body) {
		t.Fatal("/fake/app's metadata XML is not what /metadata serves")
	}
	if _, res := signIn(t, old); res != login.ResultBadProof {
		t.Fatalf("an answer under the new key, verified by the old metadata = %v", res)
	}
	if idn, res := signIn(t, provider(t, string(body))); res != login.ResultOK || idn.Subject != "u-ada" {
		t.Fatalf("an answer under the new key, verified by the new metadata = %+v %v", idn, res)
	}

	if code := post(t, base+"/fake/rotate", `{"keepOld":false}`); code != http.StatusNoContent {
		t.Fatalf("POST /fake/rotate = %d", code)
	}
	_, body2 := get(t, base+"/metadata")
	if idp2, err := saml.ParseMetadata(body2); err != nil || len(idp2.Certificates) != 1 ||
		bytes.Equal(idp2.Certificates[0], idp.Certificates[0]) {
		t.Fatalf("/metadata after a rotation dropping the old key: %v", err)
	}

	for _, body := range []string{`{}`, `{"keepOld":"yes"}`, `{"keepOld":true,"x":1}`, `not json`} {
		if code := post(t, base+"/fake/rotate", body); code != http.StatusBadRequest {
			t.Errorf("POST /fake/rotate %s = %d, want 400", body, code)
		}
	}
}

// /fake/unsolicited answers a page that posts, at once, an answer nobody asked for to the ACS it
// names: no InResponseTo and no RelayState, which the login refuses; it names the next person as
// any answer does. An address that is not a login's ACS is 400.
func TestUnsolicitedPostsAnAnswerNobodyAskedFor(t *testing.T) {
	base := start(t, "-user", "u-ada,ada@fake.example,Ada Lovelace", "-user", "u-bob,bob@fake.example,Bob Byte")
	if code := post(t, base+"/fake/next", `{"nameId":"u-bob"}`); code != http.StatusNoContent {
		t.Fatalf("POST /fake/next = %d", code)
	}
	code, page := get(t, base+"/fake/unsolicited?acs="+url.QueryEscape(acs))
	if code != http.StatusOK {
		t.Fatalf("GET /fake/unsolicited = %d\n%s", code, page)
	}
	action, fields := form(t, page)
	if action != acs || len(fields) != 1 || fields.Get("SAMLResponse") == "" {
		t.Fatalf("the page posts %v to %s", fields, action)
	}
	raw, err := base64.StdEncoding.DecodeString(fields.Get("SAMLResponse"))
	if err != nil || bytes.Contains(raw, []byte("InResponseTo")) || !bytes.Contains(raw, []byte(`Destination="`+acs+`"`)) ||
		!bytes.Contains(raw, []byte(">u-bob<")) {
		t.Fatalf("the unsolicited answer (%v):\n%s", err, raw)
	}
	p := provider(t, app(t, base)["metadataXml"])
	s := login.Start{State: "st", Nonce: "n-1", RedirectURL: callback}
	if _, res := p.Finish(context.Background(), s, fields); res == login.ResultOK {
		t.Fatal("an unsolicited answer signed someone in")
	}
	// The choice was spent on the unsolicited answer.
	if idn, res := signIn(t, p); res != login.ResultOK || idn.Subject != "u-ada" {
		t.Fatalf("the sign-in after the unsolicited answer = %+v %v, want the first user", idn, res)
	}

	for _, q := range []string{"", "?acs=", "?acs=" + url.QueryEscape(callback), "?acs=javascript:alert(1)//acs"} {
		if code, _ := get(t, base+"/fake/unsolicited"+q); code != http.StatusBadRequest {
			t.Errorf("GET /fake/unsolicited%s = %d, want 400", q, code)
		}
	}
}

// The POST control routes take only a JSON body, so no web page can drive the fake: a body of any
// other type, or of none, is 415 and changes nothing.
func TestTheControlRoutesTakeOnlyJSON(t *testing.T) {
	base := start(t, "-user", "u-ada,ada@fake.example,Ada Lovelace", "-user", "u-bob,bob@fake.example,Bob Byte")
	before := app(t, base)["metadataXml"]
	bodies := map[string]string{"/fake/next": `{"nameId":"u-bob"}`, "/fake/deny": ``, "/fake/rotate": `{"keepOld":true}`}
	for path, body := range bodies {
		for _, ct := range []string{"", "text/plain", "application/x-www-form-urlencoded", "multipart/form-data; boundary=x"} {
			req, err := http.NewRequest(http.MethodPost, base+path, strings.NewReader(body))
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
	if app(t, base)["metadataXml"] != before {
		t.Fatal("a refused rotation changed the metadata")
	}
	if idn, res := signIn(t, provider(t, before)); res != login.ResultOK || idn.Subject != "u-ada" {
		t.Fatalf("the sign-in after the refused control requests = %+v %v, want the first user", idn, res)
	}
	resp, err := http.Post(base+"/fake/deny", "application/json; charset=utf-8", nil)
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
		{"-user", ",a@x,A"},
		{"-user", "u-1,a@x,A,groups"},
		{"-user", "u-1,a@x,A,=x"},
		{"-user", "u-1,a@x,A,email=other@x"},
		{"-user", "u-1,a@x,A,displayName=Other"},
		{"-user", "u-1,a@x,A", "-user", "u-1,b@x,B"},
		{"-user", "u-1,a@x,A", "stray"},
		{"-user", "u-1,a@x,A", "-listen", "0.0.0.0:18089"},
		{"-user", "u-1,a@x,A", "-listen", ":18089"},
		{"-user", "u-1,a@x,A", "-listen", "192.0.2.1:18089"},
		{"-user", "u-1,a@x,A", "-listen", "fake.example:18089"},
		{"-user", "u-1,a@x,A", "-url", "fake.example:18089"},
		{"-user", "u-1,a@x,A", "-url", "ftp://fake.example:18089"},
		{"-user", "u-1,a@x,A", "-url", "http://fake.example:18089/idp"},
		{"-user", "u-1,a@x,A", "-url", "http://fake.example:18089/?x=1"},
	} {
		if _, err := parseFlags(args, io.Discard); err == nil {
			t.Errorf("%q parsed", args)
		}
	}
	for _, args := range [][]string{
		{"-user", "u-1,a@x,A,groups=staff,groups=hyperdrop,dept=0"},
		{"-user", "u-1,a@x,A", "-listen", "localhost:18089"},
		{"-user", "u-1,a@x,A", "-listen", "[::1]:18089"},
		{"-user", "u-1,a@x,A", "-listen", "0.0.0.0:18089", "-allow-remote"},
		{"-user", "u-1,a@x,A", "-listen", "0.0.0.0:18089", "-allow-remote", "-url", "http://hd-web-e2e-saml:18089"},
	} {
		if _, err := parseFlags(args, io.Discard); err != nil {
			t.Errorf("%q: %v", args, err)
		}
	}
	c, err := parseFlags([]string{"-user", "u-1,a@x,A,groups=staff,groups=hyperdrop"}, io.Discard)
	if err != nil || c.listen != "127.0.0.1:18089" || strings.Join(c.users[0].attrs["groups"], ",") != "staff,hyperdrop" {
		t.Fatalf("the defaults and a repeated attribute = %+v, %v", c, err)
	}
}
