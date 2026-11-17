package joincode

import (
	"errors"
	"net/url"
	"strings"
	"testing"
)

// A join code is text from a message, a QR code or a link. A code Decode
// accepts is one complete sign-in of exactly one kind, encodes again and reads
// back the same, and every refusal is ErrInvalid; DecodePrefill fills the same
// fields from it, and whatever it fills names an http or https server.
func FuzzDecode(f *testing.F) {
	for _, c := range []Credentials{
		{Server: "https://example.com", User: "anna", Password: "correct horse"},
		{Server: "https://example.com", Token: "hd_i_0123"},
		{Server: "https://example.com", User: "anna", ServerID: "srv", DeviceLink: "secret"},
		{Server: "https://example.com", ServerID: "srv", WebSignIn: "secret"},
		{Server: "https://example.com", ServerID: "srv", DesktopSignIn: "secret"},
	} {
		code, err := Encode(c)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(code)
		f.Add(Link(code))
		f.Add(PageLink(c.Server, code))
	}
	f.Add(ServerLink("https://example.com"))
	f.Add("https://example.com/join")
	f.Add("hdjoin1.e30")
	f.Add("hdjoin2.eyJzIjoiZnRwOi8veCIsInQiOiJ0In0")
	f.Add("hyperdrop://share?code=hdjoin1.e30")
	f.Add("")

	f.Fuzz(func(t *testing.T, raw string) {
		c, err := Decode(raw)
		p, perr := DecodePrefill(raw)
		if perr == nil {
			u, uerr := url.Parse(strings.TrimSpace(p.Server))
			if uerr != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
				t.Fatalf("DecodePrefill(%q) fills the server %q", raw, p.Server)
			}
		} else if !errors.Is(perr, ErrInvalid) {
			t.Fatalf("DecodePrefill(%q) refuses with %v", raw, perr)
		}
		if err != nil {
			if !errors.Is(err, ErrInvalid) {
				t.Fatalf("Decode(%q) refuses with %v", raw, err)
			}
			if c != (Credentials{}) {
				t.Fatalf("a refused code answered %+v", c)
			}
			return
		}
		kinds := 0
		for _, set := range []bool{c.Password != "", c.Token != "", c.DeviceLink != "", c.WebSignIn != "", c.DesktopSignIn != ""} {
			if set {
				kinds++
			}
		}
		if kinds != 1 {
			t.Fatalf("Decode(%q) is %d kinds of sign-in: %+v", raw, kinds, c)
		}
		if perr != nil || p != (Prefill{Server: c.Server, User: c.User, Password: c.Password, Token: c.Token,
			ServerID: c.ServerID, DeviceLink: c.DeviceLink, WebSignIn: c.WebSignIn, DesktopSignIn: c.DesktopSignIn}) {
			t.Fatalf("Decode(%q) = %+v, DecodePrefill = %+v, %v", raw, c, p, perr)
		}
		code, err := Encode(c)
		if err != nil {
			t.Fatalf("Decode(%q) = %+v, which does not encode: %v", raw, c, err)
		}
		again, err := Decode(code)
		want := c
		want.Server = strings.TrimSpace(c.Server)
		if err != nil || again != want {
			t.Fatalf("%+v encodes to %q, which reads as %+v, %v", c, code, again, err)
		}
	})
}

// A computer's code is scanned from a screen. Only the bytes
// EncodeComputerKey writes decode, surrounding space aside.
func FuzzDecodeComputerKey(f *testing.F) {
	pair, err := NewComputerKeyPair()
	if err != nil {
		f.Fatal(err)
	}
	code, err := EncodeComputerKey(ComputerKey{Key: pair.Key, Label: "Anna's Mac", Platform: "macos"})
	if err != nil {
		f.Fatal(err)
	}
	f.Add(code)
	f.Add(" " + code + "\n")
	f.Add(ComputerKeyPrefix + "e30")
	f.Add("hddesk2:eyJrIjoiIiwibCI6IiIsInAiOiIifQ")
	f.Add("")
	f.Fuzz(func(t *testing.T, text string) {
		k, err := DecodeComputerKey(text)
		if err != nil {
			if !errors.Is(err, ErrInvalid) || k != (ComputerKey{}) {
				t.Fatalf("DecodeComputerKey(%q) = %+v, %v", text, k, err)
			}
			return
		}
		again, err := EncodeComputerKey(k)
		if err != nil || again != strings.TrimSpace(text) {
			t.Fatalf("DecodeComputerKey(%q) = %+v, which encodes to %q, %v", text, k, again, err)
		}
	})
}
