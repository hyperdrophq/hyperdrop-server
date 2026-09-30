package joincode

import (
	"errors"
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
