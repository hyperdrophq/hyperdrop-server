package joincode

import (
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestEncodeDecodeRoundTrip(t *testing.T) {
	c := Credentials{Server: "https://share.example.com", User: "admin", Password: "p4ss word/+="}
	code, err := Encode(c)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(code, Prefix) {
		t.Fatalf("code %q lacks the prefix", code)
	}
	if strings.ContainsAny(code[len(Prefix):], "+/=") {
		t.Fatalf("code %q is not unpadded base64url", code)
	}
	got, err := Decode(code)
	if err != nil || got != c {
		t.Fatalf("Decode = %+v, %v", got, err)
	}
}

func TestDecodeAcceptsTheLinkAndWhitespace(t *testing.T) {
	c := Credentials{Server: "http://192.168.1.20:5080", User: "ops", Password: "x"}
	code, _ := Encode(c)
	for _, raw := range []string{"  " + code + "\n", Link(code), " " + Link(code) + "\r\n"} {
		got, err := Decode(raw)
		if err != nil || got != c {
			t.Fatalf("Decode(%q) = %+v, %v", raw, got, err)
		}
	}
}

func TestLinkCarriesTheCodeVerbatim(t *testing.T) {
	code, _ := Encode(Credentials{Server: "https://s", User: "u", Password: "p"})
	if Link(code) != "hyperdrop://join?code="+code {
		t.Fatalf("link %q", Link(code))
	}
}

func TestDecodeRefusals(t *testing.T) {
	bad := map[string]string{
		"empty":          "",
		"prefix":         "hdjoin2." + "eyJzIjoiaHR0cHM6Ly9zIiwidSI6InUiLCJwIjoicCJ9",
		"not base64":     Prefix + "!!!",
		"not json":       Prefix + "bm90IGpzb24",
		"no server":      Prefix + "eyJ1IjoidSIsInAiOiJwIn0",
		"ftp server":     Prefix + "eyJzIjoiZnRwOi8vcyIsInUiOiJ1IiwicCI6InAifQ",
		"empty user":     Prefix + "eyJzIjoiaHR0cHM6Ly9zIiwidSI6IiIsInAiOiJwIn0",
		"empty password": Prefix + "eyJzIjoiaHR0cHM6Ly9zIiwidSI6InUiLCJwIjoiIn0",
		"too long":       Prefix + strings.Repeat("A", MaxLen),
		"other link":     "hyperdrop://share?p=/x",
	}
	for name, raw := range bad {
		if _, err := Decode(raw); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: err = %v, want ErrInvalid", name, err)
		}
	}
}

func TestEncodeRefusesWhatDecodeWould(t *testing.T) {
	for _, c := range []Credentials{
		{Server: "", User: "u", Password: "p"},
		{Server: "share.example.com", User: "u", Password: "p"},
		{Server: "https://s", User: "", Password: "p"},
		{Server: "https://s", User: "u", Password: ""},
		{Server: "https://s", User: "u v", Password: "p"},
	} {
		if _, err := Encode(c); !errors.Is(err, ErrInvalid) {
			t.Errorf("%+v: err = %v, want ErrInvalid", c, err)
		}
	}
}

func TestPageLinkPutsTheCodeInTheFragment(t *testing.T) {
	c := Credentials{Server: "https://share.example.com/", User: "u", Password: "p"}
	code, _ := Encode(c)
	got := PageLink(c.Server, code)
	if got != "https://share.example.com/join#"+code {
		t.Fatalf("page link %q", got)
	}
	if strings.Count(got, "#") != 1 {
		t.Fatalf("page link %q must carry the code in one fragment", got)
	}
}

func TestDecodeAcceptsThePageLink(t *testing.T) {
	c := Credentials{Server: "https://share.example.com", User: "ops", Password: "x"}
	code, _ := Encode(c)
	for _, raw := range []string{PageLink(c.Server, code), " " + PageLink(c.Server, code) + "\n",
		"http://192.168.1.20:5080/join#" + code} {
		got, err := Decode(raw)
		if err != nil || got != c {
			t.Fatalf("Decode(%q) = %+v, %v", raw, got, err)
		}
	}
	for name, raw := range map[string]string{
		"no fragment":    "https://share.example.com/join",
		"other path":     "https://share.example.com/share/abc#" + code,
		"other fragment": "https://share.example.com/join#top",
	} {
		if _, err := Decode(raw); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: err = %v, want ErrInvalid", name, err)
		}
	}
}

func TestServerLinkNamesTheServerAlone(t *testing.T) {
	if got := ServerLink("https://share.example.com/"); got != "hyperdrop://join?server=https%3A%2F%2Fshare.example.com" {
		t.Fatalf("server link %q", got)
	}
}

func TestDecodePrefillFillsWhatTheInputCarries(t *testing.T) {
	c := Credentials{Server: "https://share.example.com", User: "ops", Password: "x"}
	code, _ := Encode(c)
	full := Prefill{Server: c.Server, User: c.User, Password: c.Password}
	serverOnly := Prefill{Server: c.Server}
	for raw, want := range map[string]Prefill{
		code:                              full,
		Link(code):                        full,
		PageLink(c.Server, code):          full,
		ServerLink(c.Server):              serverOnly,
		" " + ServerLink(c.Server) + "\n": serverOnly,
		"https://share.example.com/join":  serverOnly,
		"https://share.example.com/join#": serverOnly,
		"http://192.168.1.20:5080/join":   {Server: "http://192.168.1.20:5080"},
	} {
		got, err := DecodePrefill(raw)
		if err != nil || got != want {
			t.Errorf("DecodePrefill(%q) = %+v, %v; want %+v", raw, got, err, want)
		}
	}
	for name, raw := range map[string]string{
		"empty":            "",
		"bare host":        "share.example.com",
		"server not http":  "hyperdrop://join?server=ftp%3A%2F%2Fs",
		"empty server":     "hyperdrop://join?server=",
		"other host":       "hyperdrop://share?p=/x",
		"page not join":    "https://share.example.com/share/abc",
		"bad code in link": "hyperdrop://join?code=hdjoin9.x",
	} {
		if _, err := DecodePrefill(raw); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: err = %v, want ErrInvalid", name, err)
		}
	}
}

// The server composes the same link for its front page without linking this
// package, so its spelling is pinned to ServerLink here.
func TestServerJoinLinkMatchesTheClient(t *testing.T) {
	src, err := os.ReadFile(filepath.Join("..", "..", "server", "internal", "api", "join.go"))
	if err != nil {
		t.Skip("server source not beside core:", err)
	}
	want := `"hyperdrop://join?server=" + url.QueryEscape(server)`
	if !strings.Contains(string(src), want) {
		t.Fatalf("server/internal/api/join.go does not compose the server link as %s", want)
	}
	if ServerLink("https://s") != "hyperdrop://join?server="+"https%3A%2F%2Fs" {
		t.Fatalf("ServerLink drifted from the pinned spelling: %q", ServerLink("https://s"))
	}
}

func TestAnInviteCodeCarriesTheServerAndTheTokenOnly(t *testing.T) {
	c := Credentials{Server: "https://share.example.com", Token: "hd_i_abc"}
	code, err := Encode(c)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(code, InvitePrefix) {
		t.Fatalf("code %q lacks the invite prefix", code)
	}
	got, err := Decode(code)
	if err != nil || got != c {
		t.Fatalf("Decode = %+v, %v", got, err)
	}
	for _, raw := range []string{Link(code), PageLink(c.Server, code)} {
		got, err := Decode(raw)
		if err != nil || got != c {
			t.Fatalf("Decode(%q) = %+v, %v", raw, got, err)
		}
	}
	p, err := DecodePrefill(code)
	if err != nil || p != (Prefill{Server: c.Server, Token: c.Token}) {
		t.Fatalf("DecodePrefill = %+v, %v", p, err)
	}
	// The password never rides in an invite code, whatever the caller
	// hands Encode beside the token.
	code2, _ := Encode(Credentials{Server: c.Server, User: "u", Password: "secret", Token: "hd_i_abc"})
	if strings.Contains(code2, "c2VjcmV0") || code2 != code {
		t.Fatalf("an invite code carried more than the server and the token: %q", code2)
	}
}

func TestAnInviteCodeNeedsAServerAndAToken(t *testing.T) {
	for _, raw := range []string{
		InvitePrefix + "eyJzIjoiaHR0cHM6Ly9zIn0",         // {"s":"https://s"}
		InvitePrefix + "eyJ0IjoiaGRfaV9hYmMifQ",          // {"t":"hd_i_abc"}
		InvitePrefix + "eyJzIjoiZnRwOi8vcyIsInQiOiJ4In0", // ftp server
	} {
		if _, err := Decode(raw); !errors.Is(err, ErrInvalid) {
			t.Errorf("%q: err = %v, want ErrInvalid", raw, err)
		}
	}
}

func TestADeviceLinkCodeRoundTrips(t *testing.T) {
	in := Credentials{Server: "https://files.example.com", User: "alice", ServerID: "srv-1", DeviceLink: "c2VjcmV0"}
	code, err := Encode(in)
	if err != nil || !strings.HasPrefix(code, DeviceLinkPrefix) {
		t.Fatalf("Encode = %q, %v", code, err)
	}
	for _, form := range []string{code, Link(code), PageLink(in.Server, code)} {
		got, err := Decode(form)
		if err != nil || got != in {
			t.Fatalf("Decode(%q) = %+v, %v; want %+v", form, got, err, in)
		}
		p, err := DecodePrefill(form)
		if err != nil || p.DeviceLink != in.DeviceLink || p.ServerID != "srv-1" || p.User != "alice" {
			t.Fatalf("DecodePrefill(%q) = %+v, %v", form, p, err)
		}
	}
}

func TestADeviceLinkCodeNeedsItsServerIDAndSecret(t *testing.T) {
	for _, c := range []Credentials{
		{Server: "https://s.example", User: "d", DeviceLink: "x"},                 // no serverID
		{Server: "https://s.example", User: "d", ServerID: "srv", DeviceLink: ""}, // encodes as hdjoin1 and fails on the missing password
	} {
		if _, err := Encode(c); err == nil {
			t.Fatalf("Encode(%+v) accepted", c)
		}
	}
	raw := DeviceLinkPrefix + base64.RawURLEncoding.EncodeToString([]byte(`{"s":"https://s.example","u":"d","i":"srv"}`))
	if _, err := Decode(raw); !errors.Is(err, ErrInvalid) {
		t.Fatalf("Decode without a secret = %v, want ErrInvalid", err)
	}
}

func TestWebSignInCodeRoundTrip(t *testing.T) {
	in := Credentials{Server: "https://share.example.com", ServerID: "srv-1", WebSignIn: "c2VjcmV0"}
	code, err := Encode(in)
	if err != nil || !strings.HasPrefix(code, WebSignInPrefix) {
		t.Fatalf("Encode = %q, %v", code, err)
	}
	for _, form := range []string{code, Link(code), PageLink(in.Server, code), " " + code + "\n"} {
		got, err := Decode(form)
		if err != nil || got != in {
			t.Fatalf("Decode(%q) = %+v, %v; want %+v", form, got, err, in)
		}
	}
	p, err := DecodePrefill(code)
	if err != nil || p != (Prefill{Server: in.Server, ServerID: "srv-1", WebSignIn: "c2VjcmV0"}) {
		t.Fatalf("DecodePrefill = %+v, %v", p, err)
	}
	// A web sign-in code carries no account, password, invite or device
	// link, whatever the caller hands Encode beside the secret.
	for _, c := range []Credentials{
		{Server: in.Server, WebSignIn: "x"},                                     // no serverID
		{Server: in.Server, ServerID: "srv-1", WebSignIn: "x", User: "u"},       // an account
		{Server: in.Server, ServerID: "srv-1", WebSignIn: "x", Password: "p"},   // a password
		{Server: in.Server, ServerID: "srv-1", WebSignIn: "x", Token: "hd_i_x"}, // an invite
		{Server: in.Server, ServerID: "srv-1", WebSignIn: "x", DeviceLink: "y"}, // a device link
		{Server: "ftp://share.example.com", ServerID: "srv-1", WebSignIn: "x"},  // not http
	} {
		if _, err := Encode(c); !errors.Is(err, ErrInvalid) {
			t.Errorf("Encode(%+v) = %v, want ErrInvalid", c, err)
		}
	}
	for name, body := range map[string]string{
		"no secret":   `{"s":"https://s.example","i":"srv"}`,
		"no serverID": `{"s":"https://s.example","w":"x"}`,
		"an account":  `{"s":"https://s.example","i":"srv","w":"x","u":"d"}`,
	} {
		raw := WebSignInPrefix + base64.RawURLEncoding.EncodeToString([]byte(body))
		if _, err := Decode(raw); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: Decode = %v, want ErrInvalid", name, err)
		}
	}
}

// The server builds its hdweb1 codes without linking this package. This
// fixture is the server's own output, pinned in
// server/internal/api/phonesignin_test.go (TestWebSignInCodeFixture), so
// the two spellings cannot drift apart.
func TestServerWebSignInCodeDecodes(t *testing.T) {
	const fixture = "hdweb1.eyJzIjoiaHR0cHM6Ly9zaGFyZS5leGFtcGxlLmNvbSIsImkiOiJzcnYtMSIsInciOiJjMlZqY21WMCJ9"
	got, err := Decode(fixture)
	want := Credentials{Server: "https://share.example.com", ServerID: "srv-1", WebSignIn: "c2VjcmV0"}
	if err != nil || got != want {
		t.Fatalf("Decode(server fixture) = %+v, %v; want %+v", got, err, want)
	}
	if code, err := Encode(want); err != nil || code != fixture {
		t.Fatalf("Encode = %q, %v; want the server's %q", code, err, fixture)
	}
	src, err := os.ReadFile(filepath.Join("..", "..", "server", "internal", "api", "phonesignin_test.go"))
	if err != nil {
		t.Skip("server source not beside core:", err)
	}
	if !strings.Contains(string(src), `"`+fixture+`"`) {
		t.Fatal("server/internal/api/phonesignin_test.go no longer pins this fixture")
	}
}

// Every older code kind still decodes as it did, and none of them is read
// as a web sign-in.
func TestOlderCodesAreNotWebSignIns(t *testing.T) {
	for _, c := range []Credentials{
		{Server: "https://s.example", User: "u", Password: "p"},
		{Server: "https://s.example", Token: "hd_i_x"},
		{Server: "https://s.example", User: "u", ServerID: "srv", DeviceLink: "x"},
	} {
		code, err := Encode(c)
		if err != nil {
			t.Fatal(err)
		}
		got, err := Decode(code)
		if err != nil || got != c || got.WebSignIn != "" {
			t.Fatalf("Decode(%q) = %+v, %v; want %+v", code, got, err, c)
		}
	}
}

func TestForInviteIsTheEncodedInviteOrEmpty(t *testing.T) {
	want, err := Encode(Credentials{Server: "https://203.0.113.9", Token: "hd_i_abc"})
	if err != nil {
		t.Fatal(err)
	}
	if got := ForInvite("https://203.0.113.9", "hd_i_abc"); got != want {
		t.Fatalf("ForInvite = %q, want %q", got, want)
	}
	if ForInvite("https://203.0.113.9", "") != "" || ForInvite("", "hd_i_abc") != "" {
		t.Fatal("no invite or no address makes no code")
	}
}

func TestDeviceLinkPageIsTheEncodedCodeOnTheJoinPage(t *testing.T) {
	got, err := DeviceLinkPage("https://s.example/", "ann", "srv-1", "dl-secret")
	if err != nil {
		t.Fatal(err)
	}
	code, err := Encode(Credentials{Server: "https://s.example", User: "ann", ServerID: "srv-1", DeviceLink: "dl-secret"})
	if err != nil {
		t.Fatal(err)
	}
	if got != PageLink("https://s.example", code) {
		t.Fatalf("got %q", got)
	}
}

func TestInvitePageLinkIsTheInviteOnTheJoinPageOrEmpty(t *testing.T) {
	code := ForInvite("https://203.0.113.9", "hd_i_abc")
	if got := InvitePageLink("https://203.0.113.9", "hd_i_abc"); got != PageLink("https://203.0.113.9", code) {
		t.Fatalf("InvitePageLink = %q", got)
	}
	if InvitePageLink("https://203.0.113.9", "") != "" {
		t.Fatal("no invite makes no link")
	}
}

func TestDesktopSignInRoundTrips(t *testing.T) {
	in := Credentials{Server: "https://share.example.com", ServerID: "srv-1", DesktopSignIn: "c2VjcmV0"}
	code, err := Encode(in)
	if err != nil || !strings.HasPrefix(code, DesktopSignInPrefix) {
		t.Fatalf("Encode = %q, %v", code, err)
	}
	for _, form := range []string{code, " " + code + "\n"} {
		got, err := Decode(form)
		if err != nil || got != in {
			t.Fatalf("Decode(%q) = %+v, %v; want %+v", form, got, err, in)
		}
	}
	// A computer's code is only ever shown bare: neither link form carries one.
	for _, form := range []string{Link(code), PageLink(in.Server, code)} {
		if _, err := Decode(form); !errors.Is(err, ErrInvalid) {
			t.Fatalf("Decode(%q) err = %v; want ErrInvalid", form, err)
		}
		if _, err := DecodePrefill(form); !errors.Is(err, ErrInvalid) {
			t.Fatalf("DecodePrefill(%q) err = %v; want ErrInvalid", form, err)
		}
	}
	p, err := DecodePrefill(code)
	if err != nil || p != (Prefill{Server: in.Server, ServerID: "srv-1", DesktopSignIn: "c2VjcmV0"}) {
		t.Fatalf("DecodePrefill = %+v, %v", p, err)
	}
	for _, c := range []Credentials{
		{Server: in.Server, DesktopSignIn: "x"},                                     // no serverID
		{Server: in.Server, ServerID: "srv-1", DesktopSignIn: "x", User: "u"},       // an account
		{Server: in.Server, ServerID: "srv-1", DesktopSignIn: "x", Password: "p"},   // a password
		{Server: in.Server, ServerID: "srv-1", DesktopSignIn: "x", Token: "hd_i_x"}, // an invite
		{Server: in.Server, ServerID: "srv-1", DesktopSignIn: "x", DeviceLink: "y"}, // a device link
		{Server: in.Server, ServerID: "srv-1", DesktopSignIn: "x", WebSignIn: "y"},  // both kinds
		{Server: "ftp://share.example.com", ServerID: "srv-1", DesktopSignIn: "x"},  // not http
	} {
		if _, err := Encode(c); !errors.Is(err, ErrInvalid) {
			t.Errorf("Encode(%+v) = %v, want ErrInvalid", c, err)
		}
	}
	for name, body := range map[string]string{
		"no secret":   `{"s":"https://s.example","i":"srv"}`,
		"no serverID": `{"s":"https://s.example","w":"x"}`,
		"an account":  `{"s":"https://s.example","i":"srv","w":"x","u":"d"}`,
	} {
		raw := DesktopSignInPrefix + base64.RawURLEncoding.EncodeToString([]byte(body))
		if _, err := Decode(raw); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: Decode = %v, want ErrInvalid", name, err)
		}
	}
}

// The same payload under the two prefixes decodes into the two different
// fields, so neither code can be read as the other's.
func TestDesktopCodeIsNotAWebCode(t *testing.T) {
	desk, err := Encode(Credentials{Server: "https://s.example", ServerID: "srv", DesktopSignIn: "x"})
	if err != nil {
		t.Fatal(err)
	}
	web, err := Encode(Credentials{Server: "https://s.example", ServerID: "srv", WebSignIn: "x"})
	if err != nil {
		t.Fatal(err)
	}
	if desk == web {
		t.Fatal("the two kinds encode to one code")
	}
	d, err := Decode(desk)
	if err != nil || d.WebSignIn != "" || d.DesktopSignIn != "x" {
		t.Fatalf("Decode(hddesk1) = %+v, %v", d, err)
	}
	w, err := Decode(web)
	if err != nil || w.DesktopSignIn != "" || w.WebSignIn != "x" {
		t.Fatalf("Decode(hdweb1) = %+v, %v", w, err)
	}
}

// The server builds its hddesk1 codes without linking this package. This
// fixture is the server's own output, pinned in
// server/internal/api/phonesignin_test.go (TestDesktopSignInCodeFixture).
func TestServerDesktopSignInCodeDecodes(t *testing.T) {
	const fixture = "hddesk1.eyJzIjoiaHR0cHM6Ly9zaGFyZS5leGFtcGxlLmNvbSIsImkiOiJzcnYtMSIsInciOiJjMlZqY21WMCJ9"
	got, err := Decode(fixture)
	want := Credentials{Server: "https://share.example.com", ServerID: "srv-1", DesktopSignIn: "c2VjcmV0"}
	if err != nil || got != want {
		t.Fatalf("Decode(server fixture) = %+v, %v; want %+v", got, err, want)
	}
	if code, err := Encode(want); err != nil || code != fixture {
		t.Fatalf("Encode = %q, %v; want the server's %q", code, err, fixture)
	}
	src, err := os.ReadFile(filepath.Join("..", "..", "server", "internal", "api", "phonesignin_test.go"))
	if err != nil {
		t.Skip("server source not beside core:", err)
	}
	if !strings.Contains(string(src), `"`+fixture+`"`) {
		t.Fatal("server/internal/api/phonesignin_test.go no longer pins this fixture")
	}
}

func TestACodeThatWouldNotEncodeAgainIsRefused(t *testing.T) {
	long := Credentials{Server: "https://t.example", ServerID: "id", DesktopSignIn: strings.Repeat("x", MaxLen)}
	if _, err := Encode(long); !errors.Is(err, ErrInvalid) {
		t.Fatalf("Encode of a code past MaxLen = %v", err)
	}
	body := []byte(`{"s":"https://t.example","i":"id","w":"` + strings.Repeat("\xff", 2000) + `"}`)
	code := DesktopSignInPrefix + base64.RawURLEncoding.EncodeToString(body)
	if len(code) > MaxLen {
		t.Fatalf("the probe code is %d characters", len(code))
	}
	if c, err := Decode(code); !errors.Is(err, ErrInvalid) {
		t.Fatalf("Decode of a code whose UTF-8 repair passes MaxLen = %+v, %v", c, err)
	}
}
