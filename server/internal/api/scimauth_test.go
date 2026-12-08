package api

import (
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"hyperdrop/server/internal/scim"
)

// The token is the only way in: no header, another scheme, another token,
// the token with a byte changed, a HyperDrop token and a web session are
// each 401 and write nothing; the token as a bearer token, its scheme in
// any case, or bare, is served, with no X-HyperDrop-Client.
func TestTheTokenIsTheOnlyWayIn(t *testing.T) {
	t.Parallel()
	f := newWebFixture(t, true)
	x := scimFixOn(t, f.h, f.hd, f.db, f.host())
	changed := []byte(x.token)
	changed[len(changed)-1] ^= 1
	session, err := f.db.MintWebSession("alice", "browser", false, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	for what, edit := range map[string]func(*http.Request){
		"no header":            authorization(""),
		"Basic":                authorization("Basic " + x.token),
		"another token":        authorization("Bearer " + newSCIMToken(t)),
		"a byte changed":       authorization("Bearer " + string(changed)),
		"bare, a byte changed": authorization(string(changed)),
		"bare, no prefix":      authorization(strings.TrimPrefix(x.token, scimTokenPrefix)),
		"Bearer alone":         authorization("Bearer"),
		"a HyperDrop token":    authorization("Bearer " + f.aliceDevice),
		"a web session": func(r *http.Request) {
			r.Header.Del("Authorization")
			r.AddCookie(&http.Cookie{Name: webCookie, Value: session})
		},
	} {
		rec := x.req(t, "POST", "/scim/v2/Users", userBody("ann@example.com", "s-ann", "", true), edit)
		wantSCIMError(t, what, rec, 401, "")
		if rec.Header().Get("WWW-Authenticate") == "" {
			t.Errorf("%s: no WWW-Authenticate", what)
		}
	}
	if n := x.users(t); n != 0 {
		t.Fatalf("the refused requests wrote %d rows", n)
	}
	wantSCIM(t, "bearer in lower case", x.req(t, "GET", "/scim/v2/Users", "", authorization("bearer "+x.token)), 200)
	wantSCIM(t, "BEARER", x.req(t, "GET", "/scim/v2/Users", "", authorization("BEARER "+x.token)), 200)
	wantSCIM(t, "bare", x.req(t, "GET", "/scim/v2/Users", "", authorization(x.token)), 200)
	rec := x.req(t, "GET", "/scim/v2/Users", "")
	wantSCIM(t, "no X-HyperDrop-Client", rec, 200)
	if x.req(t, "GET", "/scim/v2/Users", "").Header().Get("X-HyperDrop-Client") != "" {
		t.Fatal("the answer names a client")
	}
}

// Ten wrong tokens from one address, sent as bearer tokens and bare, lock
// it out: the eleventh request, with the right token, is 401 without the
// token being compared. Another address is served.
func TestGuessesLockTheAddressOut(t *testing.T) {
	t.Parallel()
	x := newSCIMFix(t)
	for i := range pwFailLimit {
		wrong := "Bearer " + newSCIMToken(t)
		switch i % 3 {
		case 1:
			wrong = newSCIMToken(t)
		case 2:
			wrong = ""
		}
		wantSCIMError(t, "a wrong token", x.req(t, "GET", "/scim/v2/Users", "", authorization(wrong)), 401, "")
	}
	compared := x.store.named("holder")
	wantSCIMError(t, "the right token, locked out", x.req(t, "GET", "/scim/v2/Users", ""), 401, "")
	if got := x.store.named("holder"); got != compared {
		t.Fatalf("a locked-out request read the token %d times", got-compared)
	}
	wantSCIM(t, "another address", x.req(t, "GET", "/scim/v2/Users", "", fromAddress("192.0.2.99:4000")), 200)
}

// An administrator who rotates the token while the provider still sends the
// old one: the old one locks its address out, and once the new one is
// minted it is admitted at once from that address, the old one refused.
func TestAMintForgetsTheLockout(t *testing.T) {
	t.Parallel()
	x := newSCIMFix(t)
	old := x.token
	x.token = x.mint(t)
	for range pwFailLimit {
		wantSCIMError(t, "the old token", x.req(t, "GET", "/scim/v2/Users", "", authorization("Bearer "+old)), 401, "")
	}
	wantSCIMError(t, "the current token, locked out", x.req(t, "GET", "/scim/v2/Users", ""), 401, "")
	x.token = x.mint(t)
	wantSCIM(t, "the new token", x.req(t, "GET", "/scim/v2/Users", ""), 200)
	wantSCIMError(t, "the old token after the mint", x.req(t, "GET", "/scim/v2/Users", "", authorization("Bearer "+old)), 401, "")
}

// A token is served 20 requests at one instant, the 21st is 429 with
// Retry-After: 1, and a second later it is served again.
func TestTheRate(t *testing.T) {
	t.Parallel()
	f := newWebFixture(t, true)
	served := f.hd.scimRate
	x := scimFixOn(t, f.h, f.hd, f.db, f.host())
	f.hd.scimRate = served
	for i := range scimRateDefault {
		wantSCIM(t, "request "+strconv.Itoa(i), x.req(t, "GET", "/scim/v2/Users", ""), 200)
	}
	rec := x.req(t, "GET", "/scim/v2/Users", "")
	wantSCIMError(t, "the 21st", rec, 429, "")
	if got := rec.Header().Get("Retry-After"); got != "1" {
		t.Fatalf("Retry-After %q", got)
	}
	x.clock.add(time.Second)
	wantSCIM(t, "a second later", x.req(t, "GET", "/scim/v2/Users", ""), 200)
}

// A body past scim.MaxBody is 413 in SCIM's shape and writes nothing.
func TestABodyPastTheLimit(t *testing.T) {
	t.Parallel()
	x := newSCIMFix(t)
	body := userBody("ann@example.com", "s-ann", "", true)
	body += strings.Repeat(" ", scim.MaxBody+1-len(body))
	wantSCIMError(t, "a body past the limit", x.req(t, "POST", "/scim/v2/Users", body), 413, "")
	if n := x.users(t); n != 0 {
		t.Fatalf("%d rows", n)
	}
	wantSCIM(t, "a body at the limit", x.req(t, "POST", "/scim/v2/Users", body[:scim.MaxBody]), 201)
}
