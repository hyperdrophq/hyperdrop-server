package api

import (
	"net/http"
	"strings"
	"testing"
	"time"

	companylogin "hyperdrop/server/internal/login"
	"hyperdrop/server/internal/metadb"
)

// badDisplayValues are an email or a display name a provider may send that
// no person reads (over 256 bytes, holding a control character), and two a
// person does. A value that is not UTF-8 never leaves an ID token's JSON as
// such (the decoder replaces it), so displayed's own test covers that one.
var badDisplayValues = map[string]string{
	"over 256 bytes":      strings.Repeat("a", 257),
	"a control character": "Ann\nAdmin",
	"a line separator":    "Ann Admin",
	"256 bytes, kept":     strings.Repeat("b", 256),
	"plain words, kept":   "Ann Example",
}

// kept reports whether the value named what is one a person reads.
func kept(what string) bool { return strings.HasSuffix(what, ", kept") }

// Every kind's email and display name are held to one rule before a sign-in
// reads them: a value over 256 bytes, not UTF-8 or holding a control
// character becomes empty, through an OpenID Connect login as through any.
func TestASignInDropsAnUnreadableEmailAndName(t *testing.T) {
	t.Parallel()
	for what, v := range badDisplayValues {
		t.Run(what, func(t *testing.T) {
			t.Parallel()
			s := newLoginTestFixture(t)
			id := s.adopted(t, "oidc")
			if _, err := s.f.db.PutPick(metadb.Pick{ProviderID: id, Subject: "u-1", DisplayName: "Picked One",
				PickedBy: metadb.DefaultAdminName, PickedAt: time.Now()}); err != nil {
				t.Fatal(err)
			}
			s.op.NextSignIn(map[string]any{"email": v, "name": v})
			rec, cookie := s.start(t, id)
			if rec.Code != http.StatusFound || cookie == "" {
				t.Fatalf("start = %d %s", rec.Code, rec.Body)
			}
			back := s.callbackAt(t, id, s.op.Authorize(t, rec.Header().Get("Location")), cookie)
			landsOn(t, back, "/app/")
			idn, err := s.f.db.IdentityBySubject(id, "u-1")
			if err != nil {
				t.Fatal(err)
			}
			want := ""
			if kept(what) {
				want = v
			}
			if idn.Email != want || idn.DisplayName != want {
				t.Fatalf("the identity holds email %q and name %q, want %q", idn.Email, idn.DisplayName, want)
			}
		})
	}
}

// The administrator's test sign-in holds the person to the same rule.
func TestATestSignInDropsAnUnreadableEmailAndName(t *testing.T) {
	t.Parallel()
	for what, v := range badDisplayValues {
		t.Run(what, func(t *testing.T) {
			t.Parallel()
			s := newLoginTestFixture(t)
			id := s.fresh(t, "oidc")
			s.op.NextSignIn(map[string]any{"email": v, "name": v})
			landsOn(t, s.testSignIn(t, id), "/app/admin/teams/logins?tested="+id)
			idn, err := s.f.db.IdentityBySubject(id, "u-1")
			if err != nil {
				t.Fatal(err)
			}
			want := ""
			if kept(what) {
				want = v
			}
			if idn.Email != want || idn.DisplayName != want {
				t.Fatalf("the identity holds email %q and name %q, want %q", idn.Email, idn.DisplayName, want)
			}
		})
	}
}

// displayed empties an email or a display name that is over 256 bytes, not
// UTF-8 or holding a control character, and leaves the subject, the tenant
// and every other value as they are.
func TestDisplayedValues(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		value string
		keep  bool
	}{
		{strings.Repeat("a", 256), true},
		{"Ann Example", true},
		{"anna@example.com", true},
		{"Ánn Exämple", true},
		{"", true},
		{strings.Repeat("a", 257), false},
		{"Ann\xffe", false},
		{"Ann\x00", false},
		{"Ann\tExample", false},
		{"Ann\u0085", false},
		{"Ann\u2029", false},
	} {
		in := companylogin.Identity{Subject: "s\n1", Tenant: "t", Email: c.value, DisplayName: c.value}
		got := displayed(in)
		want := ""
		if c.keep {
			want = c.value
		}
		if got.Email != want || got.DisplayName != want || got.Subject != in.Subject || got.Tenant != in.Tenant {
			t.Fatalf("displayed(%q) = %+v, want email and name %q", c.value, got, want)
		}
	}
}
