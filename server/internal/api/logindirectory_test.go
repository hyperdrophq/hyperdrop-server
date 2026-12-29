package api

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"hyperdrop/server/internal/metadb"
)

// loginDirectory is the directory and session limit a login's record
// answers.
type loginDirectory struct {
	Directory    map[string]string `json:"directory"`
	SessionLimit map[string]int64  `json:"sessionLimit"`
}

func directoryPath(id string) string { return providerPath(id, "/directory") }

func (s setupFixture) directoryOfLogin(t *testing.T, id string) loginDirectory {
	t.Helper()
	var out loginDirectory
	rec := s.admin(t, "GET", providerPath(id, ""), "")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET the login = %d %s", rec.Code, rec.Body)
	}
	unmarshal(t, rec, &out)
	return out
}

func (s setupFixture) setDirectory(t *testing.T, id, state string) {
	t.Helper()
	if err := s.f.db.SetDirectoryState(id, state, time.Now()); err != nil {
		t.Fatal(err)
	}
}

// A login whose kind's directory is pushed to the server and that holds no
// SCIM token takes nothing on the directory route, whatever the body and
// whatever its stored state: its directory is never active, and Keycloak's
// kind takes no SCIM directory at all.
func TestTheDirectoryRouteRefusesEveryPushKind(t *testing.T) {
	t.Parallel()
	s := newOIDCFixture(t, false)
	// A refusal comes before the step-up, which spends nothing of it.
	off := `{"active":false,` + stepUpOnly(t) + `}`
	for _, kind := range []string{"microsoft", "okta", "oidc", "keycloak", "authentik"} {
		id := s.createKind(t, kind)
		for _, state := range []string{"", metadb.DirectoryConnecting, metadb.DirectoryActive} {
			s.setDirectory(t, id, state)
			for _, body := range []string{off, `{"active":true}`, `{}`, `{"key":"k"}`} {
				wantRefusal(t, kind+" "+body, s.admin(t, "POST", directoryPath(id), body), http.StatusBadRequest, "invalid")
			}
			if got := s.stored(t, id).DirectoryState; got != state {
				t.Fatalf("%s: the refusals left the state %q, want %q", kind, got, state)
			}
		}
		s.drop(t, id)
	}
}

// A verified Slack login's directory is active with its credentials: its
// sign-ins never end on a schedule, and the route changes nothing of it.
func TestAVerifiedSlackLoginKeepsItsDirectory(t *testing.T) {
	t.Parallel()
	s := newSetupFixture(t)
	id := s.configured(t)
	got := s.directoryOfLogin(t, id)
	if got.Directory["kind"] != "pull" || got.Directory["state"] != "active" || got.SessionLimit != nil {
		t.Fatalf("a verified Slack login answers %+v", got)
	}
	if s.f.hd.limited(s.stored(t, id)) {
		t.Fatal("a verified Slack login's sign-ins end on a schedule")
	}
	for _, body := range []string{`{"active":false,` + stepUpOnly(t) + `}`, `{"key":"k"}`} {
		wantRefusal(t, "Slack "+body, s.admin(t, "POST", directoryPath(id), body), http.StatusBadRequest, "invalid")
	}
	if got := s.directoryOfLogin(t, id); got.Directory["state"] != "active" {
		t.Fatalf("after the refusals a verified Slack login answers %+v", got)
	}
}

// A pull login's stored directory is answered with its kind's directory,
// and {"active": false}, with the step-up, takes it to none, the sign-ins
// the login makes ending on a schedule again.
func TestRemovingAPullDirectory(t *testing.T) {
	t.Parallel()
	s := newOIDCFixture(t, false)
	id := s.createKind(t, "google")
	off := `{"active":false,` + stepUpOnly(t) + `}`

	wantRefusal(t, "an unknown login", s.admin(t, "POST", directoryPath("nosuchlogin"), off), http.StatusNotFound, "not-found")
	wantRefusal(t, "a login with no directory", s.admin(t, "POST", directoryPath(id), off), http.StatusBadRequest, "invalid")

	s.setDirectory(t, id, metadb.DirectoryActive)
	if got := s.directoryOfLogin(t, id); got.Directory["kind"] != "pull" || got.Directory["state"] != "active" ||
		got.SessionLimit != nil {
		t.Fatalf("a google login whose directory is active answers %+v", got)
	}
	if s.f.hd.limited(s.stored(t, id)) {
		t.Fatal("a login whose directory is active is limited")
	}
	for _, body := range []string{`{"key":"k","active":false}`, `{"active":true}`, `{}`} {
		wantRefusal(t, "google "+body, s.admin(t, "POST", directoryPath(id), body), http.StatusBadRequest, "invalid")
	}
	wantRefusal(t, "no step-up", s.admin(t, "POST", directoryPath(id), `{"active":false}`), http.StatusForbidden, "step-up-required")
	if got := s.stored(t, id).DirectoryState; got != metadb.DirectoryActive {
		t.Fatalf("the refusals left the state %q", got)
	}

	rec := s.admin(t, "POST", directoryPath(id), off)
	if rec.Code != http.StatusOK || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("removing the directory = %d (Cache-Control %q) %s", rec.Code, rec.Header().Get("Cache-Control"), rec.Body)
	}
	var out struct {
		Provider loginDirectory `json:"provider"`
	}
	unmarshal(t, rec, &out)
	if out.Provider.Directory["kind"] != "pull" || out.Provider.Directory["state"] != "none" || out.Provider.SessionLimit == nil {
		t.Fatalf("the answer = %+v, want a pull directory in state none with a session limit", out.Provider)
	}
	if got := s.stored(t, id).DirectoryState; got != "" {
		t.Fatalf("the stored state after the removal = %q, want none", got)
	}
	if !s.f.hd.limited(s.stored(t, id)) {
		t.Fatal("the login is not limited after its directory was removed")
	}
	wantRefusal(t, "a second removal", s.admin(t, "POST", directoryPath(id), `{"active":false,`+stepUpOnly(t)+`}`),
		http.StatusBadRequest, "invalid")
}

func TestDirectoryMappingNamesItsReason(t *testing.T) {
	t.Parallel()
	rec := httptest.NewRecorder()
	writeRefusal(rec, directoryMapping("Connect your own account to this login first."))
	if rec.Code != http.StatusConflict || errCode(t, rec.Body.String()) != "provider-not-ready" ||
		!strings.Contains(rec.Body.String(), `"reason":"mapping"`) {
		t.Fatalf("directoryMapping answers %d %s", rec.Code, rec.Body)
	}
}
