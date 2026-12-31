package oidctest

import (
	"encoding/json"
	"net/http"
	"testing"
)

// A fake served at a base URL of its own names that base, not the address it listens on, as its
// issuer and in every endpoint of its discovery document; with no base it names its listener.
func TestServeNamesTheBaseItIsReachedAt(t *testing.T) {
	f, err := Serve("127.0.0.1:0", "http://fake-issuer.test:18087/")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	const base = "http://fake-issuer.test:18087"
	if f.Issuer() != base || f.Base() != base {
		t.Fatalf("issuer %q, base %q, want %q", f.Issuer(), f.Base(), base)
	}
	resp, err := http.Get(f.srv.URL + "/.well-known/openid-configuration")
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	err = json.NewDecoder(resp.Body).Decode(&doc)
	resp.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	for field, want := range map[string]string{"issuer": base, "authorization_endpoint": base + "/authorize",
		"token_endpoint": base + "/token", "jwks_uri": base + "/keys"} {
		if doc[field] != want {
			t.Errorf("%s = %v, want %s", field, doc[field], want)
		}
	}

	own, err := Serve("127.0.0.1:0", "")
	if err != nil {
		t.Fatal(err)
	}
	defer own.Close()
	if own.Issuer() != own.srv.URL {
		t.Fatalf("issuer %q, want the listener's %q", own.Issuer(), own.srv.URL)
	}
}
