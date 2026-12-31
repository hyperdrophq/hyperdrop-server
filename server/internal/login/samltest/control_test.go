package samltest_test

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"hyperdrop/server/internal/login/samltest"
)

// A route Handle adds answers beside the fake's own, also while the fake is
// down, and a read of it is not a read of /metadata.
func TestHandleAddsAControlRoute(t *testing.T) {
	f := samltest.New(t)
	f.Handle("GET /fake/ping", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "pong")
	}))
	base := strings.TrimSuffix(f.MetadataURL(), "/metadata")
	get := func(path string) (int, string) {
		t.Helper()
		resp, err := f.HTTP().Get(base + path)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		return resp.StatusCode, string(body)
	}
	if code, body := get("/fake/ping"); code != http.StatusOK || body != "pong" {
		t.Fatalf("GET /fake/ping = %d %q", code, body)
	}
	if code, _ := get("/metadata"); code != http.StatusOK {
		t.Fatalf("GET /metadata beside a control route = %d", code)
	}
	f.Down(true)
	if code, body := get("/fake/ping"); code != http.StatusOK || body != "pong" {
		t.Fatalf("GET /fake/ping while down = %d %q", code, body)
	}
	if code, _ := get("/metadata"); code != http.StatusServiceUnavailable {
		t.Fatalf("GET /metadata while down = %d", code)
	}
	if n := f.MetadataReads(); n != 2 {
		t.Fatalf("metadata reads = %d, want 2", n)
	}
}

// ChooseAtAnswer asks for the person each answer signs in, in place of
// NextSignIn's; a denial asks nothing, and nil goes back to NextSignIn's.
func TestChooseAtAnswer(t *testing.T) {
	now := time.Now()
	f := samltest.New(t)
	sp := provider(t, f, now)
	sso := ssoOf(t, f)
	f.NextSignIn(samltest.Person{NameID: "u-next"})
	asked := 0
	f.ChooseAtAnswer(func() samltest.Person {
		asked++
		return samltest.Person{NameID: "u-chosen", Attributes: map[string][]string{"email": {"c@example.com"}}}
	})
	r, err := sp.ValidateEncodedResponse(f.Answer(t, authnRequest(t, sso, "_n", "rs", "", "")).Get("SAMLResponse"))
	if err != nil {
		t.Fatal(err)
	}
	if got := r.Assertions[0].Subject.NameID.Value; got != "u-chosen" || asked != 1 {
		t.Fatalf("NameID %q after %d asks, want u-chosen after 1", got, asked)
	}
	f.Tamper("status-denied")
	f.Answer(t, authnRequest(t, sso, "_n", "rs", "", ""))
	if asked != 1 {
		t.Fatalf("a denial asked for a person: %d asks", asked)
	}
	f.ChooseAtAnswer(nil)
	r, err = sp.ValidateEncodedResponse(f.Answer(t, authnRequest(t, sso, "_n", "rs", "", "")).Get("SAMLResponse"))
	if err != nil {
		t.Fatal(err)
	}
	if got := r.Assertions[0].Subject.NameID.Value; got != "u-next" {
		t.Fatalf("NameID after ChooseAtAnswer(nil) = %q, want NextSignIn's", got)
	}
}

// UnsolicitedTo answers a sign-in nobody asked for, for the login whose ACS it
// is given: Destination and Recipient that ACS, the audience its entity id,
// no InResponseTo anywhere and no RelayState, signed as any answer is. An
// address that is not a login's ACS is refused, and the fake needs no request
// read first.
func TestUnsolicitedTo(t *testing.T) {
	f := samltest.New(t)
	out, err := f.UnsolicitedTo(spACS)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := out["RelayState"]; ok {
		t.Fatalf("an unsolicited answer carries a RelayState: %v", out)
	}
	xml := decodeString(t, out)
	if strings.Contains(xml, "InResponseTo") {
		t.Fatalf("an unsolicited answer names a request:\n%s", xml)
	}
	doc := decode(t, out)
	for path, want := range map[string]string{
		"./Response[@Destination='" + spACS + "']":                                                             "",
		"./Response/Assertion/Subject/SubjectConfirmation/SubjectConfirmationData[@Recipient='" + spACS + "']": "",
		"./Response/Assertion/Conditions/AudienceRestriction/Audience":                                         spEntity,
	} {
		if el := doc.FindElement(path); el == nil || (want != "" && el.Text() != want) {
			t.Errorf("%s: %v", path, el)
		}
	}
	if _, err := provider(t, f, time.Now()).ValidateEncodedResponse(out.Get("SAMLResponse")); err != nil {
		t.Fatalf("an unsolicited answer does not verify: %v", err)
	}
	for _, acs := range []string{"", "https://share.example.com/login/abc/callback", "share.example.com/login/abc/acs",
		"ftp://share.example.com/login/abc/acs", "https:///login/abc/acs", "https://share.example.com/login/abc/acs?x=1",
		"https://share.example.com/login/abc/ac%73"} {
		if _, err := f.UnsolicitedTo(acs); err == nil {
			t.Errorf("UnsolicitedTo(%q) answered", acs)
		}
	}
}

// WritePage writes the page that posts an answer to the ACS at once: the
// RelayState field only when the answer carries one.
func TestWritePage(t *testing.T) {
	f := samltest.New(t)
	out, err := f.UnsolicitedTo(spACS)
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	samltest.WritePage(w, spACS, out)
	page := w.Body.Bytes()
	if w.Code != http.StatusOK || !strings.HasPrefix(w.Header().Get("Content-Type"), "text/html") ||
		!bytes.Contains(page, []byte(`action="`+spACS+`"`)) || !bytes.Contains(page, []byte(`name="SAMLResponse"`)) ||
		bytes.Contains(page, []byte(`name="RelayState"`)) || !bytes.Contains(page, []byte(".submit()")) {
		t.Fatalf("the page with no RelayState = %d\n%s", w.Code, page)
	}
	w = httptest.NewRecorder()
	samltest.WritePage(w, spACS, url.Values{"SAMLResponse": {"x"}, "RelayState": {"rs-9"}})
	if page := w.Body.Bytes(); !bytes.Contains(page, []byte(`name="RelayState" value="rs-9"`)) {
		t.Fatalf("the page with a RelayState:\n%s", page)
	}
}
