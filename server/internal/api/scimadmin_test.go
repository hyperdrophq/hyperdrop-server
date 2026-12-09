package api

import (
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"hyperdrop/server/internal/auditlog"
	"hyperdrop/server/internal/metadb"
	"hyperdrop/server/internal/scim"
)

// The administrator's side of a SCIM directory: the token, activating and
// deactivating, the pushed people and their conflicts.

// scimAdminSubject is the seeded administrator's subject at the SCIM
// fixtures' login.
const scimAdminSubject = "s-admin"

// readySCIMLogin replaces any login of f with a Microsoft login labelled
// providerLabel, verified, on, making accounts for unknown members, its
// matching step done, the seeded administrator bound at scimAdminSubject
// keeping the password, and answers its id. It holds no SCIM token.
func readySCIMLogin(t *testing.T, f webFixture) string {
	t.Helper()
	list, err := f.db.LoginProviders()
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range list {
		if err := f.db.DeleteLoginProvider(p.ID); err != nil {
			t.Fatal(err)
		}
		f.hd.logins.forget(p.ID)
	}
	now := time.Now()
	p, err := f.db.CreateLoginProvider("microsoft", 1<<30, now)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.db.SavePendingCredentials(p.ID, metadb.PendingCredentials{ClientID: "client", ClientSecret: "MARK-client-secret",
		Issuer: "https://login.example.com/tenant/v2.0", Label: providerLabel,
		Tenants: []metadb.LoginTenant{{ID: "tenant", Label: providerLabel}}}); err != nil {
		t.Fatal(err)
	}
	pc, err := f.db.PendingCredentials(p.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.db.AdoptPendingCredentials(p.ID, metadb.Adoption{Proven: pc, RedirectURL: "https://" + f.host() + "/login/" + p.ID + "/callback"}, now); err != nil {
		t.Fatal(err)
	}
	if _, err := f.db.SetProviderEnabled(p.ID, true, nil, time.Time{}); err != nil {
		t.Fatal(err)
	}
	if err := f.db.SetProviderAdmission(p.ID, true, 1<<30); err != nil {
		t.Fatal(err)
	}
	if err := f.db.SetProviderMatchDone(p.ID, true); err != nil {
		t.Fatal(err)
	}
	if err := f.db.BindIdentity(metadb.Identity{ProviderID: p.ID, Subject: scimAdminSubject, Username: metadb.DefaultAdminName,
		DisplayName: "Boss"}, false, nil, now); err != nil {
		t.Fatal(err)
	}
	return p.ID
}

// scimAdminFix is a split web server with readySCIMLogin's login.
type scimAdminFix struct {
	f  webFixture
	id string
}

func newSCIMAdminFix(t *testing.T) *scimAdminFix {
	t.Helper()
	f := newWebFixture(t, true)
	return &scimAdminFix{f: f, id: readySCIMLogin(t, f)}
}

// admin is a request of the seeded administrator's device token.
func (x *scimAdminFix) admin(t *testing.T, method, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	return doReq(t, x.f.h, method, path, testToken, body)
}

// withStepUpIn is body, a JSON object, with the seeded administrator's
// step-up in it.
func withStepUpIn(t *testing.T, body string) string {
	t.Helper()
	body = strings.TrimSuffix(strings.TrimSpace(body), "}")
	if body != "{" {
		body += ","
	}
	return body + stepUpOnly(t) + "}"
}

// scimMinted is the answer of POST …/scim-token.
type scimMinted struct {
	URL      string          `json:"url"`
	Token    string          `json:"token"`
	Provider json.RawMessage `json:"provider"`
}

// mint mints the login's SCIM token over the API and answers the answer.
func (x *scimAdminFix) mint(t *testing.T) scimMinted {
	t.Helper()
	rec := x.admin(t, "POST", providerPath(x.id, "/scim-token"), withStepUpIn(t, "{}"))
	if rec.Code != http.StatusOK {
		t.Fatalf("minting = %d %s", rec.Code, rec.Body)
	}
	var out scimMinted
	unmarshal(t, rec, &out)
	return out
}

// endpoint is the SCIM endpoint as a provider reaches it with token.
func (x *scimAdminFix) endpoint(token string) *scimFix {
	return &scimFix{h: x.f.h, hd: x.f.hd, db: x.f.db, host: x.f.host(), id: x.id, token: token}
}

// push stores a person the directory pushes, active, its externalId
// subject.
func (x *scimAdminFix) push(t *testing.T, userName, subject, display string) metadb.SCIMUser {
	t.Helper()
	u, _, err := x.f.db.SCIMCreateUser(x.id, metadb.SCIMUserInput{UserName: userName, ExternalID: subject, DisplayName: display,
		Email: userName}, time.Now(), metadb.AnySCIMToken)
	if err != nil {
		t.Fatalf("SCIMCreateUser(%s) = %v", userName, err)
	}
	return u
}

// bound makes name an account bound at subject as display, holding the
// marker and no sign-in.
func (x *scimAdminFix) bound(t *testing.T, name, subject, display string) {
	t.Helper()
	if _, _, err := x.f.db.CreateUser(name, name+"-pw", metadb.RoleUser, metadb.Settings{}); err != nil {
		t.Fatal(err)
	}
	if err := x.f.db.BindIdentity(metadb.Identity{ProviderID: x.id, Subject: subject, Username: name, DisplayName: display},
		true, x.f.hd.limited, time.Now()); err != nil {
		t.Fatal(err)
	}
}

// matched passes the directory's match step, as Match Accounts does once the
// directory has pushed someone.
func (x *scimAdminFix) matched(t *testing.T) {
	t.Helper()
	if err := x.f.db.SetSCIMMatchDone(x.id); err != nil {
		t.Fatal(err)
	}
}

// member is bound, and name signed in through the login on a phone whose
// raw token it answers.
func (x *scimAdminFix) member(t *testing.T, name, subject, display string) string {
	t.Helper()
	x.bound(t, name, subject, display)
	now := time.Now()
	_, raw, err := x.f.db.MintProviderSignInAs(metadb.ProviderSignIn{Username: name, ProviderID: x.id, Subject: subject,
		Label: "Phone", Platform: "ios", Limited: x.f.hd.limited}, now)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// conflict moves the pushed person u's externalId to value, which puts the
// tied row in conflict.
func (x *scimAdminFix) conflict(t *testing.T, u metadb.SCIMUser, value string) {
	t.Helper()
	got, _, err := x.f.db.SCIMUpdateUser(x.id, u.ID, func(in *metadb.SCIMUserInput) error {
		in.ExternalID, in.Sent = value, scim.AttrExternalID
		return nil
	}, time.Now(), metadb.AnySCIMToken)
	if err != nil || got.State != metadb.SCIMStateConflict {
		t.Fatalf("moving %s's externalId = %+v, %v; want a conflict", u.UserName, got, err)
	}
}

func (x *scimAdminFix) stored(t *testing.T) metadb.LoginProvider {
	t.Helper()
	p, err := x.f.db.LoginProvider(x.id)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// scimLoginRecord is what the SCIM fixtures read of a login's record.
type scimLoginRecord struct {
	AutoCreate bool   `json:"autoCreate"`
	SCIMMatch  string `json:"scimMatch"`
	Directory  struct {
		Kind          string          `json:"kind"`
		State         string          `json:"state"`
		URL           string          `json:"url"`
		TokenAt       *time.Time      `json:"tokenAt"`
		LastRequestAt *time.Time      `json:"lastRequestAt"`
		Counts        *map[string]int `json:"counts"`
		SignOutNames  []string        `json:"signOutNames"`
		MatchDone     bool            `json:"matchDone"`
	} `json:"directory"`
}

// record is GET …/{id}, its body kept in raw.
func (x *scimAdminFix) record(t *testing.T) (scimLoginRecord, string) {
	t.Helper()
	rec := x.admin(t, "GET", providerPath(x.id, ""), "")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET the login = %d %s", rec.Code, rec.Body)
	}
	var out scimLoginRecord
	unmarshal(t, rec, &out)
	return out, rec.Body.String()
}

// directoryBody is {"active": …} as JSON with the step-up when stepUp.
func directoryBody(t *testing.T, body string, stepUp bool) string {
	if stepUp {
		return withStepUpIn(t, body)
	}
	return body
}

// wantReason fails unless rec is 409 code carrying reason.
func wantReason(t *testing.T, what string, rec *httptest.ResponseRecorder, code, reason string) {
	t.Helper()
	wantRefusal(t, what, rec, http.StatusConflict, code)
	if !strings.Contains(rec.Body.String(), `"reason":"`+reason+`"`) {
		t.Fatalf("%s = %s, want reason %s", what, rec.Body, reason)
	}
}

func TestMintingAToken(t *testing.T) {
	t.Parallel()
	x := newSCIMAdminFix(t)

	wantRefusal(t, "no step-up", x.admin(t, "POST", providerPath(x.id, "/scim-token"), `{}`), http.StatusForbidden, "step-up-required")
	wantRefusal(t, "a wrong password", x.admin(t, "POST", providerPath(x.id, "/scim-token"), `{"currentPassword":"wrong"}`),
		http.StatusUnauthorized, "wrong-password")
	if p := x.stored(t); p.SCIMTokenAt != nil || p.DirectoryState != "" {
		t.Fatalf("a refused mint stored a token: %+v", p)
	}
	x.f.lockLogins(t)
	wantLocked(t, "a mint on a locked server", x.admin(t, "POST", providerPath(x.id, "/scim-token"), withStepUpIn(t, "{}")))
	if p := x.stored(t); p.SCIMTokenAt != nil {
		t.Fatal("a mint on a locked server stored a token")
	}
	x.f.unlockLogins(t, webAppHost)

	rec := x.admin(t, "POST", providerPath(x.id, "/scim-token"), withStepUpIn(t, "{}"))
	if rec.Code != http.StatusOK || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("the mint = %d (Cache-Control %q) %s", rec.Code, rec.Header().Get("Cache-Control"), rec.Body)
	}
	var first scimMinted
	unmarshal(t, rec, &first)
	if want := x.f.hd.loginBase() + "/scim/v2"; first.URL != want || !strings.HasPrefix(first.URL, "https://") {
		t.Fatalf("url = %q, want %q", first.URL, want)
	}
	if len(first.Token) != 50 || !strings.HasPrefix(first.Token, "hdscim_") {
		t.Fatalf("token = %q, want hdscim_ and 43 characters", first.Token)
	}
	var answered scimLoginRecord
	if err := json.Unmarshal(first.Provider, &answered); err != nil {
		t.Fatal(err)
	}
	got, raw := x.record(t)
	for what, r := range map[string]scimLoginRecord{"the answer": answered, "GET": got} {
		d := r.Directory
		if d.Kind != "push" || d.State != "connecting" || d.URL != first.URL || d.TokenAt == nil || d.Counts == nil ||
			d.LastRequestAt != nil || r.SCIMMatch != "externalId" {
			t.Fatalf("%s: %+v", what, r)
		}
	}
	for _, field := range []string{`"pushed":0`, `"usable":0`, `"matched":0`, `"toMake":0`, `"conflicts":0`, `"signOut":0`} {
		if !strings.Contains(raw, field) {
			t.Fatalf("the counts lack %s: %s", field, raw)
		}
	}
	list := x.admin(t, "GET", "/api/login-providers", "").Body.String()
	for _, body := range []string{raw, list} {
		if strings.Contains(body, first.Token) || strings.Contains(body, scimTokenHash(first.Token)) {
			t.Fatalf("a read carries the token or its hash: %s", body)
		}
	}
	wantSCIM(t, "the first token", x.endpoint(first.Token).req(t, "GET", "/scim/v2/Users", ""), 200)
	if after, _ := x.record(t); after.Directory.LastRequestAt == nil {
		t.Fatal("a request with the token is not the login's last request")
	}

	second := x.mint(t)
	wantSCIMError(t, "the first token after a second mint", x.endpoint(first.Token).req(t, "GET", "/scim/v2/Users", ""), 401, "")
	wantSCIM(t, "the second token", x.endpoint(second.Token).req(t, "GET", "/scim/v2/Users", ""), 200)
	if p := x.stored(t); p.DirectoryState != metadb.DirectoryConnecting {
		t.Fatalf("a second mint left the state %q", p.DirectoryState)
	}

	for _, kind := range []string{"slack", "google", "keycloak"} {
		s := newOIDCFixture(t, false)
		id := s.createKind(t, kind)
		wantRefusal(t, kind, s.admin(t, "POST", providerPath(id, "/scim-token"), withStepUpIn(t, "{}")), http.StatusBadRequest, "invalid")
		if p := s.stored(t, id); p.SCIMTokenAt != nil {
			t.Fatalf("%s: a token was stored", kind)
		}
		var r scimLoginRecord
		unmarshal(t, s.admin(t, "GET", providerPath(id, ""), ""), &r)
		if r.SCIMMatch != "" {
			t.Fatalf("%s answers scimMatch %q", kind, r.SCIMMatch)
		}
	}
	wantRefusal(t, "an unknown login", x.admin(t, "POST", providerPath("nosuchlogin", "/scim-token"), withStepUpIn(t, "{}")),
		http.StatusNotFound, "not-found")
}

// The token is in the mint's answer and nowhere else: no other answer, no
// refusal, no log line. Not parallel: it reads the process's log.
func TestTheTokenNeverComesBack(t *testing.T) {
	var logged lockedWriter
	log.SetOutput(&logged)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	x := newSCIMAdminFix(t)
	minted := x.mint(t)
	token, hash := minted.Token, scimTokenHash(minted.Token)
	x.push(t, "boss@acme.example", scimAdminSubject, "Boss")
	ep := x.endpoint(token)

	var answers []*httptest.ResponseRecorder
	answers = append(answers,
		x.admin(t, "GET", providerPath(x.id, ""), ""),
		x.admin(t, "GET", "/api/login-providers", ""),
		x.admin(t, "GET", providerPath(x.id, "/scim-people"), ""),
		x.admin(t, "POST", providerPath(x.id, "/scim-token"), `{}`),
		x.admin(t, "POST", providerPath(x.id, "/scim-token"), `{"currentPassword":"wrong"}`),
		x.admin(t, "DELETE", providerPath(x.id, "/scim-token"), `{}`),
		x.admin(t, "POST", directoryPath(x.id), `{"active":true}`),
		x.admin(t, "POST", directoryPath(x.id), `{"active":true,"signOut":7}`),
		x.admin(t, "POST", directoryPath(x.id), withStepUpIn(t, `{"active":true,"signOut":7}`)),
		x.admin(t, "POST", directoryPath(x.id), withStepUpIn(t, `{"active":false}`)),
		ep.req(t, "GET", "/scim/v2/Users", ""),
		ep.req(t, "POST", "/scim/v2/Users", `{"userName":`),
		ep.req(t, "GET", "/scim/v2/Users/not-an-id", ""),
		ep.req(t, "GET", "/scim/v2/Users", "", authorization("Bearer "+token+"x")),
	)
	for i, rec := range answers {
		if strings.Contains(rec.Body.String(), token) || strings.Contains(rec.Body.String(), hash) {
			t.Errorf("answer %d (%d) carries the token: %s", i, rec.Code, rec.Body)
		}
		for k, vs := range rec.Header() {
			for _, v := range vs {
				if strings.Contains(v, token) || strings.Contains(v, hash) {
					t.Errorf("answer %d's %s carries the token", i, k)
				}
			}
		}
	}
	if got := logged.String(); strings.Contains(got, token) || strings.Contains(got, hash) {
		t.Fatalf("the log carries the token: %s", got)
	}
}

// activationFix is Task 5's fixture over the API: the seeded administrator
// pushed, ann a pushed member signed in on a phone, gone a member signed in
// whom the directory does not push, a newcomer pushed with no account, and
// the group Sales of ann and the newcomer.
func activationFix(t *testing.T) (*scimAdminFix, scimMinted) {
	t.Helper()
	x := newSCIMAdminFix(t)
	minted := x.mint(t)
	x.member(t, "ann", "s-ann", "Ann")
	x.member(t, "gone", "s-gone", "Gone")
	x.push(t, "boss@acme.example", scimAdminSubject, "Boss")
	ann := x.push(t, "ann@acme.example", "s-ann", "Ann")
	newcomer := x.push(t, "new@acme.example", "s-new", "New Person")
	if _, _, err := x.f.db.SCIMCreateGroup(x.id, metadb.SCIMGroupInput{DisplayName: "Sales", Members: []string{ann.ID, newcomer.ID}},
		time.Now(), metadb.AnySCIMToken); err != nil {
		t.Fatal(err)
	}
	return x, minted
}

// The match step an activation waits for is the directory's own: the
// login's matchDone, recorded at setup before any directory existed, does
// not pass it. PATCH {"directoryMatchDone":true} records it once the
// directory has pushed someone, and the login's record answers it as
// directory.matchDone.
func TestTheDirectoryMatchStep(t *testing.T) {
	t.Parallel()
	x := newSCIMAdminFix(t)
	patch := func(body string) *httptest.ResponseRecorder {
		return x.admin(t, "PATCH", providerPath(x.id, ""), body)
	}
	wantRefusal(t, "no directory", patch(`{"directoryMatchDone":true}`), http.StatusBadRequest, "invalid")
	x.mint(t)
	wantRefusal(t, "nobody pushed", patch(`{"directoryMatchDone":true}`), http.StatusConflict, "conflict")
	wantRefusal(t, "false", patch(`{"directoryMatchDone":false}`), http.StatusBadRequest, "invalid")
	x.push(t, "boss@acme.example", scimAdminSubject, "Boss")
	got, _ := x.record(t)
	if got.Directory.MatchDone || got.Directory.Counts == nil {
		t.Fatalf("the directory before its match = %+v", got.Directory)
	}
	activate := func() *httptest.ResponseRecorder {
		body := directoryBody(t, `{"active":true,"signOut":`+strconv.Itoa((*got.Directory.Counts)["signOut"])+`}`, true)
		return x.admin(t, "POST", directoryPath(x.id), body)
	}
	wantReason(t, "the login's matchDone alone", activate(), "provider-not-ready", "match-first")
	if rec := patch(`{"directoryMatchDone":true}`); rec.Code != http.StatusOK {
		t.Fatalf("the directory's match = %d %s", rec.Code, rec.Body)
	}
	if got, _ := x.record(t); !got.Directory.MatchDone {
		t.Fatalf("the directory after its match = %+v", got.Directory)
	}
	if rec := activate(); rec.Code != http.StatusOK {
		t.Fatalf("the activation after the match = %d %s", rec.Code, rec.Body)
	}
}

func TestActivating(t *testing.T) {
	t.Parallel()
	x, _ := activationFix(t)
	got, _ := x.record(t)
	want := map[string]int{"pushed": 3, "usable": 3, "matched": 2, "toMake": 1, "conflicts": 0, "signOut": 1}
	if got.Directory.Counts == nil || !mapsEqual(*got.Directory.Counts, want) || !slices.Equal(got.Directory.SignOutNames, []string{"Gone"}) {
		t.Fatalf("the preview = %+v %v, want %v and [Gone]", got.Directory.Counts, got.Directory.SignOutNames, want)
	}
	path := directoryPath(x.id)
	unchanged := func(what string) {
		t.Helper()
		if p := x.stored(t); p.DirectoryState != metadb.DirectoryConnecting || !p.AutoCreate {
			t.Fatalf("%s left the login %q, autoCreate %v", what, p.DirectoryState, p.AutoCreate)
		}
	}

	wantRefusal(t, "no signOut", x.admin(t, "POST", path, directoryBody(t, `{"active":true}`, true)), http.StatusBadRequest, "invalid")
	wantRefusal(t, "a negative signOut", x.admin(t, "POST", path, directoryBody(t, `{"active":true,"signOut":-1}`, true)),
		http.StatusBadRequest, "invalid")
	wantRefusal(t, "a key", x.admin(t, "POST", path, directoryBody(t, `{"key":"k","active":true,"signOut":1}`, true)),
		http.StatusBadRequest, "invalid")
	wantRefusal(t, "no step-up", x.admin(t, "POST", path, `{"active":true,"signOut":1}`), http.StatusForbidden, "step-up-required")
	x.f.lockLogins(t)
	wantLocked(t, "a locked server", x.admin(t, "POST", path, directoryBody(t, `{"active":true,"signOut":1}`, true)))
	x.f.unlockLogins(t, webAppHost)
	wantReason(t, "the match step not done", x.admin(t, "POST", path, directoryBody(t, `{"active":true,"signOut":1}`, true)),
		"provider-not-ready", "match-first")
	x.matched(t)
	rec := x.admin(t, "POST", path, directoryBody(t, `{"active":true,"signOut":0}`, true))
	wantRefusal(t, "a stale count", rec, http.StatusConflict, "conflict")
	if !strings.Contains(rec.Body.String(), `"signOut":1`) {
		t.Fatalf("the stale count's refusal = %s, want the count now", rec.Body)
	}
	if err := x.f.db.UnbindIdentity(metadb.DefaultAdminName, time.Now()); err != nil {
		t.Fatal(err)
	}
	rec = x.admin(t, "POST", path, directoryBody(t, `{"active":true,"signOut":1}`, true))
	wantReason(t, "the administrator not pushed", rec, "provider-not-ready", "mapping")
	if !strings.Contains(rec.Body.String(), "Your own account must be one of the people "+providerLabel+" sends.") {
		t.Fatalf("the mapping refusal = %s", rec.Body)
	}
	if err := x.f.db.BindIdentity(metadb.Identity{ProviderID: x.id, Subject: scimAdminSubject, Username: metadb.DefaultAdminName},
		false, nil, time.Now()); err != nil {
		t.Fatal(err)
	}
	unchanged("the refusals")

	rec = x.admin(t, "POST", path, directoryBody(t, `{"active":true,"signOut":1}`, true))
	if rec.Code != http.StatusOK || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("the activation = %d %s", rec.Code, rec.Body)
	}
	var out struct {
		Provider                scimLoginRecord `json:"provider"`
		SignedOut, Made, Groups int
	}
	unmarshal(t, rec, &out)
	if out.SignedOut != 1 || out.Made != 1 || out.Groups != 1 || out.Provider.Directory.State != "active" || out.Provider.AutoCreate {
		t.Fatalf("the activation answered %+v", out)
	}
	if u, err := x.f.db.User("gone"); err != nil || len(u.Tokens) != 0 {
		t.Fatalf("gone after the activation: %d sign-ins, %v", len(u.Tokens), err)
	}
	if _, err := x.f.db.User("new-person"); err != nil {
		t.Fatalf("the newcomer's account: %v", err)
	}

	// A login whose credentials were never verified is not activated.
	y := newSCIMAdminFix(t)
	y.mint(t)
	y.push(t, "boss@acme.example", scimAdminSubject, "Boss")
	if _, err := y.f.db.ClearProviderCredentials(y.id, time.Now()); err != nil {
		t.Fatal(err)
	}
	y.mint(t)
	wantReason(t, "an unverified login", y.admin(t, "POST", directoryPath(y.id), directoryBody(t, `{"active":true,"signOut":0}`, true)),
		"provider-not-ready", "test-first")

	// A login holding no token is told to make one, before the step-up.
	z := newSCIMAdminFix(t)
	rec = z.admin(t, "POST", directoryPath(z.id), `{"active":true,"signOut":0}`)
	wantRefusal(t, "no token", rec, http.StatusConflict, "provider-not-ready")
	if !strings.Contains(rec.Body.String(), "Create the SCIM token first.") {
		t.Fatalf("the refusal = %s", rec.Body)
	}
}

func mapsEqual(a, b map[string]int) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if w, ok := b[k]; !ok || w != v {
			return false
		}
	}
	return true
}

// renewAt is the end the sign-in raw of name answers, nil for none.
func renewAt(t *testing.T, db *metadb.DB, name, raw string) *time.Time {
	t.Helper()
	u, err := db.User(name)
	if err != nil {
		t.Fatal(err)
	}
	for _, tok := range u.Tokens {
		if tok.SHA256 == metadb.TokenHash(raw) {
			return tok.RenewAt
		}
	}
	t.Fatalf("%s holds no such sign-in", name)
	return nil
}

func TestDeactivatingAndRevoking(t *testing.T) {
	t.Parallel()
	x := newSCIMAdminFix(t)
	minted := x.mint(t)
	path := directoryPath(x.id)
	x.push(t, "boss@acme.example", scimAdminSubject, "Boss")
	x.push(t, "ann@acme.example", "s-ann", "Ann")
	phone := x.member(t, "ann", "s-ann", "Ann")
	wantRefusal(t, "deactivating a connecting directory", x.admin(t, "POST", path, directoryBody(t, `{"active":false}`, true)),
		http.StatusBadRequest, "invalid")
	x.matched(t)
	if rec := x.admin(t, "POST", path, directoryBody(t, `{"active":true,"signOut":0}`, true)); rec.Code != http.StatusOK {
		t.Fatalf("the activation = %d %s", rec.Code, rec.Body)
	}
	if end := renewAt(t, x.f.db, "ann", phone); end != nil {
		t.Fatalf("ann's phone ends %v while the directory is active", end)
	}

	x.f.lockLogins(t)
	wantRefusal(t, "no step-up", x.admin(t, "POST", path, `{"active":false}`), http.StatusForbidden, "step-up-required")
	before := time.Now()
	rec := x.admin(t, "POST", path, directoryBody(t, `{"active":false}`, true))
	if rec.Code != http.StatusOK {
		t.Fatalf("deactivating on a locked server = %d %s", rec.Code, rec.Body)
	}
	var out struct {
		Provider scimLoginRecord `json:"provider"`
	}
	unmarshal(t, rec, &out)
	if out.Provider.Directory.State != "connecting" {
		t.Fatalf("after the deactivation the directory is %+v", out.Provider.Directory)
	}
	end := renewAt(t, x.f.db, "ann", phone)
	if end == nil || end.Before(before.Add(metadb.LimitedDeviceFor-time.Second)) || end.After(time.Now().Add(metadb.LimitedDeviceFor)) {
		t.Fatalf("ann's phone ends %v, want 30 days out", end)
	}
	if _, err := x.f.db.User("ann"); err != nil {
		t.Fatalf("the deactivation removed ann: %v", err)
	}

	wantRefusal(t, "revoking without the step-up", x.admin(t, "DELETE", providerPath(x.id, "/scim-token"), `{}`),
		http.StatusForbidden, "step-up-required")
	rec = x.admin(t, "DELETE", providerPath(x.id, "/scim-token"), withStepUpIn(t, "{}"))
	if rec.Code != http.StatusOK {
		t.Fatalf("revoking on a locked server = %d %s", rec.Code, rec.Body)
	}
	var revoked struct {
		Provider scimLoginRecord `json:"provider"`
	}
	unmarshal(t, rec, &revoked)
	d := revoked.Provider.Directory
	if d.State != "none" || d.URL != "" || d.TokenAt != nil || d.Counts != nil {
		t.Fatalf("after the revoke the directory is %+v", d)
	}
	wantSCIMError(t, "the revoked token", x.endpoint(minted.Token).req(t, "GET", "/scim/v2/Users", ""), 401, "")
	wantRefusal(t, "revoking twice", x.admin(t, "DELETE", providerPath(x.id, "/scim-token"), withStepUpIn(t, "{}")),
		http.StatusBadRequest, "invalid")

	x.f.unlockLogins(t, webAppHost)
	x.mint(t)
	if got, _ := x.record(t); got.Directory.Counts == nil || (*got.Directory.Counts)["pushed"] != 2 {
		t.Fatalf("the rows after a new mint: %+v", got.Directory.Counts)
	}
}

// Revoking the token turns the groups the directory pushed into ordinary
// groups, members kept, that an administrator edits; deactivating leaves
// them managed. The revoke records the token's revoke and the directory
// going to none, and nothing for the groups.
func TestARevokeReleasesThePushedGroups(t *testing.T) {
	t.Parallel()
	r := newRowFix(t, true)
	x := &scimAdminFix{f: r.f, id: readySCIMLogin(t, r.f)}
	x.mint(t)
	x.push(t, "boss@acme.example", scimAdminSubject, "Boss")
	ann := x.push(t, "ann@acme.example", "s-ann", "Ann")
	x.member(t, "ann", "s-ann", "Ann")
	pushed, _, err := x.f.db.SCIMCreateGroup(x.id, metadb.SCIMGroupInput{DisplayName: "Sales", Members: []string{ann.ID}},
		time.Now(), metadb.AnySCIMToken)
	if err != nil {
		t.Fatal(err)
	}
	x.matched(t)
	must(t, "activate", x.admin(t, "POST", directoryPath(x.id), withStepUpIn(t, `{"active":true,"signOut":0}`)), 200)
	if pushed, err = x.f.db.SCIMGroup(x.id, pushed.ID, false); err != nil || pushed.GroupID == "" {
		t.Fatalf("the pushed group = %+v, %v", pushed, err)
	}
	gid := pushed.GroupID
	managed := func() bool {
		t.Helper()
		rec := x.admin(t, "GET", "/api/groups/"+gid, "")
		var out struct {
			Follows map[string]any `json:"follows"`
		}
		if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &out) != nil {
			t.Fatalf("the group = %d %s", rec.Code, rec.Body)
		}
		return out.Follows["managed"] == true
	}
	rename := func(name string) *httptest.ResponseRecorder {
		return x.admin(t, "PATCH", "/api/groups/"+gid, `{"name":"`+name+`"}`)
	}

	wantRefusal(t, "a rename while active", rename("Mine"), http.StatusConflict, "not-allowed")
	must(t, "deactivate", x.admin(t, "POST", directoryPath(x.id), withStepUpIn(t, `{"active":false}`)), 200)
	if !managed() {
		t.Fatal("the pushed group after the deactivation is not managed")
	}
	wantRefusal(t, "a rename while connecting", rename("Mine"), http.StatusConflict, "not-allowed")

	r.next()
	must(t, "revoke", x.admin(t, "DELETE", providerPath(x.id, "/scim-token"), withStepUpIn(t, "{}")), 200)
	want := []scimEntry{
		{auditlog.KindUser, metadb.DefaultAdminName, auditlog.ActSCIMTokenRevoked, providerLabel, nil},
		{auditlog.KindUser, metadb.DefaultAdminName, auditlog.ActLoginSetting, providerLabel, field("directory", "connecting", "none")},
	}
	var got []scimEntry
	for _, e := range r.entries() {
		if auditlog.Group(e.Action) != auditlog.GroupSecurity {
			got = append(got, scimEntry{e.ActorKind, e.Actor, e.Action, e.Target, anyTime(e.Detail)})
		}
	}
	if !equalEntries(got, want) {
		t.Fatalf("the revoke's entries:\n got %+v\nwant %+v", got, want)
	}
	if managed() {
		t.Fatal("the pushed group after the revoke is still managed")
	}
	if g, err := x.f.db.Group(gid); err != nil || metadb.IsSCIMGroup(g) || g.ProviderID != "" || g.Members != 1 {
		t.Fatalf("the released group = %+v, %v; want an ordinary group holding ann", g, err)
	}
	must(t, "a rename after the revoke", rename("Mine"), 200)
	must(t, "a member added after the revoke", x.admin(t, "PUT", "/api/groups/"+gid+"/members/"+metadb.DefaultAdminName, ""), 204)
	if g, err := x.f.db.Group(gid); err != nil || g.Name != "Mine" || g.Members != 2 {
		t.Fatalf("the released group after the edits = %+v, %v", g, err)
	}
}

// A person in conflict carries why, as stored: under the externalId match an
// id that moved is "match"; under the userName match a name that moved is
// "match" too, and a person made active again after more than 30 days
// inactive is "returned", the name sent being the one tied. Nobody else
// carries a reason.
func TestThePeopleListSaysWhyAPersonIsInConflict(t *testing.T) {
	t.Parallel()
	x := newSCIMAdminFix(t)
	x.mint(t)
	x.push(t, "amy@acme.example", "s-amy", "Amy")
	x.bound(t, "eve", "s-eve", "Eve")
	x.conflict(t, x.push(t, "eve@acme.example", "s-eve", "Eve"), "s-eve-2")
	reasons := func() map[string]string {
		t.Helper()
		out := map[string]string{}
		for _, u := range x.people(t, "").People {
			out[u.UserName] = u.ConflictReason
			if (u.State == "conflict") != (u.ConflictReason != "") {
				t.Fatalf("%s in state %s answers the reason %q", u.UserName, u.State, u.ConflictReason)
			}
		}
		return out
	}
	if got := reasons(); got["eve@acme.example"] != metadb.SCIMConflictMatch || got["amy@acme.example"] != "" {
		t.Fatalf("under the externalId match: %v", got)
	}

	y := newSCIMAdminFix(t)
	if err := y.f.db.SavePendingCredentials(y.id, metadb.PendingCredentials{ClientID: "client", ClientSecret: "secret",
		Issuer: "https://login.example.com/tenant/v2.0", Label: providerLabel,
		Settings: metadb.ProviderSettings{SCIMMatch: metadb.SCIMMatchUserName},
		Tenants:  []metadb.LoginTenant{{ID: "tenant", Label: providerLabel}}}); err != nil {
		t.Fatal(err)
	}
	pc, err := y.f.db.PendingCredentials(y.id)
	if err != nil {
		t.Fatal(err)
	}
	if err := y.f.db.AdoptPendingCredentials(y.id, metadb.Adoption{Proven: pc}, time.Now()); err != nil {
		t.Fatal(err)
	}
	y.mint(t)
	t0 := time.Now()
	kim := y.push(t, "kim@acme.example", "", "Kim")
	lee := y.push(t, "lee@acme.example", "", "Lee")
	update := func(id string, at time.Time, change func(*metadb.SCIMUserInput)) {
		t.Helper()
		if _, _, err := y.f.db.SCIMUpdateUser(y.id, id, func(in *metadb.SCIMUserInput) error { change(in); return nil },
			at, metadb.AnySCIMToken); err != nil {
			t.Fatal(err)
		}
	}
	on, off := true, false
	update(kim.ID, t0, func(in *metadb.SCIMUserInput) { in.Active, in.Sent = &off, scim.AttrActive })
	update(kim.ID, t0.Add(metadb.SCIMReactivateAfter+time.Hour), func(in *metadb.SCIMUserInput) { in.Active, in.Sent = &on, scim.AttrActive })
	update(lee.ID, t0, func(in *metadb.SCIMUserInput) { in.UserName, in.Sent = "lee2@acme.example", scim.AttrUserName })
	page := y.people(t, "?state=conflict")
	if len(page.People) != 2 {
		t.Fatalf("the conflicts under the userName match = %+v", page.People)
	}
	for _, u := range page.People {
		switch u.UserName {
		case "kim@acme.example":
			if u.ConflictReason != metadb.SCIMConflictReturned || u.TiedID != "kim@acme.example" || u.SentID != "kim@acme.example" {
				t.Fatalf("kim, active again after more than 30 days = %+v", u)
			}
		case "lee2@acme.example":
			if u.ConflictReason != metadb.SCIMConflictMatch || u.TiedID != "lee@acme.example" || u.SentID != "lee2@acme.example" {
				t.Fatalf("lee, renamed = %+v", u)
			}
		default:
			t.Fatalf("an unexpected conflict %+v", u)
		}
	}
}

// peoplePage is one page of GET …/scim-people.
type peoplePage struct {
	People []scimPersonOut `json:"people"`
	Next   string          `json:"next"`
}

func (x *scimAdminFix) people(t *testing.T, query string) peoplePage {
	t.Helper()
	rec := x.admin(t, "GET", providerPath(x.id, "/scim-people")+query, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("the people%s = %d %s", query, rec.Code, rec.Body)
	}
	var out peoplePage
	unmarshal(t, rec, &out)
	return out
}

func userNames(p peoplePage) []string {
	var out []string
	for _, u := range p.People {
		out = append(out, u.UserName)
	}
	return out
}

func TestThePeopleList(t *testing.T) {
	t.Parallel()
	x := newSCIMAdminFix(t)
	x.mint(t)
	x.push(t, "amy@acme.example", "s-amy", "Amy")
	bob := x.push(t, "Bob@acme.example", "s-bob", "Bob")
	x.push(t, "boss@acme.example", scimAdminSubject, "Boss")
	x.push(t, "cat@acme.example", "", "Cat")
	dan := x.push(t, "dan@acme.example", "s-dan", "Dan")
	if _, _, err := x.f.db.SCIMUpdateUser(x.id, dan.ID, func(in *metadb.SCIMUserInput) error {
		off := false
		in.Active, in.Sent = &off, scim.AttrActive
		return nil
	}, time.Now(), metadb.AnySCIMToken); err != nil {
		t.Fatal(err)
	}
	x.member(t, "eve", "s-eve", "Eve")
	eve := x.push(t, "eve@acme.example", "s-eve", "Eve")
	x.conflict(t, eve, "s-eve-2")

	page := x.people(t, "?limit=2")
	if !slices.Equal(userNames(page), []string{"amy@acme.example", "Bob@acme.example"}) || page.Next != bob.ID {
		t.Fatalf("the first page = %v next %q", userNames(page), page.Next)
	}
	page = x.people(t, "?limit=2&after="+page.Next)
	if !slices.Equal(userNames(page), []string{"boss@acme.example", "cat@acme.example"}) || page.Next == "" {
		t.Fatalf("the second page = %v next %q", userNames(page), page.Next)
	}
	page = x.people(t, "?limit=2&after="+page.Next)
	if !slices.Equal(userNames(page), []string{"dan@acme.example", "eve@acme.example"}) || page.Next != "" {
		t.Fatalf("the last page = %v next %q", userNames(page), page.Next)
	}
	for state, want := range map[string][]string{
		"member":   {"amy@acme.example", "Bob@acme.example", "boss@acme.example"},
		"no-id":    {"cat@acme.example"},
		"inactive": {"dan@acme.example"},
		"conflict": {"eve@acme.example"},
	} {
		page := x.people(t, "?state="+state)
		if !slices.Equal(userNames(page), want) {
			t.Fatalf("state %s = %v, want %v", state, userNames(page), want)
		}
		for _, u := range page.People {
			if u.State != state {
				t.Fatalf("state %s lists %+v", state, u)
			}
		}
	}
	all := x.people(t, "")
	if len(all.People) != 6 || all.People[2].Account != metadb.DefaultAdminName || all.People[5].Account != "eve" ||
		all.People[0].Email != "amy@acme.example" || all.People[0].DisplayName != "Amy" || !all.People[0].Active {
		t.Fatalf("every person = %+v", all.People)
	}
	for i, u := range all.People {
		if conflict := u.State == "conflict"; conflict != (u.TiedID != "" || u.SentID != "") {
			t.Fatalf("person %d answers the ids %q and %q in state %s", i, u.TiedID, u.SentID, u.State)
		}
	}
	if eve := all.People[5]; eve.TiedID != "s-eve" || eve.SentID != "s-eve-2" {
		t.Fatalf("eve in conflict = %+v, want tied by s-eve and sent s-eve-2", eve)
	}
	if body := x.admin(t, "GET", providerPath(x.id, "/scim-people")+"?state=member", "").Body.String(); strings.Contains(body, "tiedId") ||
		strings.Contains(body, "sentId") {
		t.Fatalf("a member's row names the ids: %s", body)
	}
	for _, q := range []string{"?state=gone", "?limit=0", "?limit=x", "?after=../x", "?after=" + scimNotAnID} {
		wantRefusal(t, q, x.admin(t, "GET", providerPath(x.id, "/scim-people")+q, ""), http.StatusBadRequest, "invalid")
	}
	wantRefusal(t, "an unknown login", x.admin(t, "GET", providerPath("nosuchlogin", "/scim-people"), ""), http.StatusNotFound, "not-found")

	for i := range 200 {
		x.push(t, fmt.Sprintf("p%03d@acme.example", i), fmt.Sprintf("s-p%03d", i), "")
	}
	if page := x.people(t, "?limit=500"); len(page.People) != 200 || page.Next == "" {
		t.Fatalf("limit=500 listed %d, next %q; want 200 and a next page", len(page.People), page.Next)
	}
	if page := x.people(t, ""); len(page.People) != 100 {
		t.Fatalf("no limit listed %d, want 100", len(page.People))
	}
}

// scimNotAnID is a well-formed UUIDv4 naming no pushed person.
const scimNotAnID = "0b0b0b0b-0b0b-4b0b-8b0b-0b0b0b0b0b0b"

func TestResolvingAConflict(t *testing.T) {
	t.Parallel()
	x := newSCIMAdminFix(t)
	x.mint(t)
	amy := x.push(t, "amy@acme.example", "s-amy", "Amy")
	x.member(t, "eve", "s-eve", "Eve")
	eve := x.push(t, "eve@acme.example", "s-eve", "Eve")
	x.conflict(t, eve, "s-eve-2")
	x.member(t, "fay", "s-fay", "Fay")
	fay := x.push(t, "fay@acme.example", "s-fay", "Fay")
	x.conflict(t, fay, "s-fay-2")
	resolve := func(id string) string { return providerPath(x.id, "/scim-people/"+id+"/resolve") }

	wantRefusal(t, "a malformed id", x.admin(t, "POST", resolve("..%2Fx"), withStepUpIn(t, `{"samePerson":true}`)), http.StatusNotFound, "not-found")
	wantRefusal(t, "an id naming nobody", x.admin(t, "POST", resolve(scimNotAnID), withStepUpIn(t, `{"samePerson":true}`)),
		http.StatusNotFound, "not-found")
	wantRefusal(t, "a row not in conflict", x.admin(t, "POST", resolve(amy.ID), withStepUpIn(t, `{"samePerson":true}`)),
		http.StatusNotFound, "not-found")
	wantRefusal(t, "no samePerson", x.admin(t, "POST", resolve(eve.ID), withStepUpIn(t, `{}`)), http.StatusBadRequest, "invalid")
	wantRefusal(t, "no step-up", x.admin(t, "POST", resolve(eve.ID), `{"samePerson":true}`), http.StatusForbidden, "step-up-required")

	rec := x.admin(t, "POST", resolve(eve.ID), withStepUpIn(t, `{"samePerson":true}`))
	if rec.Code != http.StatusOK || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("resolving eve = %d %s", rec.Code, rec.Body)
	}
	var out struct {
		Person scimPersonOut `json:"person"`
	}
	unmarshal(t, rec, &out)
	if out.Person.ID != eve.ID || out.Person.State != "member" || out.Person.Account != "eve" {
		t.Fatalf("eve resolved = %+v", out.Person)
	}
	if id := identityOf(t, x.f, x.id, "s-eve-2"); id.Username != "eve" {
		t.Fatalf("eve's identity = %+v", id)
	}

	unmarshal(t, x.admin(t, "POST", resolve(fay.ID), withStepUpIn(t, `{"samePerson":false}`)), &out)
	if out.Person.ID != fay.ID || out.Person.State != "member" || out.Person.Account != "" {
		t.Fatalf("fay resolved = %+v", out.Person)
	}
	if _, err := x.f.db.IdentityOf("fay"); err == nil {
		t.Fatal("fay is still bound")
	}
	wantRefusal(t, "a resolved row", x.admin(t, "POST", resolve(fay.ID), withStepUpIn(t, `{"samePerson":false}`)),
		http.StatusNotFound, "not-found")
}

// scimEntry is what TestSCIMAdminEntries compares of an entry.
type scimEntry struct {
	kind, actor, action, target string
	detail                      auditlog.Detail
}

func TestSCIMAdminEntries(t *testing.T) {
	t.Parallel()
	r := newRowFix(t, true)
	x := &scimAdminFix{f: r.f, id: readySCIMLogin(t, r.f)}
	r.next()
	minted := x.mint(t)
	x.member(t, "ann", "s-ann", "Ann")
	x.member(t, "gone", "s-gone", "Gone")
	x.push(t, "boss@acme.example", scimAdminSubject, "Boss")
	ann := x.push(t, "ann@acme.example", "s-ann", "Ann")
	newcomer := x.push(t, "new@acme.example", "s-new", "New Person")
	if _, _, err := x.f.db.SCIMCreateGroup(x.id, metadb.SCIMGroupInput{DisplayName: "Sales", Members: []string{ann.ID, newcomer.ID}},
		time.Now(), metadb.AnySCIMToken); err != nil {
		t.Fatal(err)
	}
	x.matched(t)
	must(t, "activate", x.admin(t, "POST", directoryPath(x.id), withStepUpIn(t, `{"active":true,"signOut":1}`)), 200)
	x.bound(t, "eve", "s-eve", "Eve")
	eve := x.push(t, "eve@acme.example", "s-eve", "Eve")
	x.conflict(t, eve, "s-eve-2")
	x.bound(t, "fay", "s-fay", "Fay")
	fay := x.push(t, "fay@acme.example", "s-fay", "Fay Wray")
	x.conflict(t, fay, "s-fay-2")
	resolve := func(id string) string { return providerPath(x.id, "/scim-people/"+id+"/resolve") }
	must(t, "resolve eve", x.admin(t, "POST", resolve(eve.ID), withStepUpIn(t, `{"samePerson":true}`)), 200)
	must(t, "resolve fay", x.admin(t, "POST", resolve(fay.ID), withStepUpIn(t, `{"samePerson":false}`)), 200)
	must(t, "deactivate", x.admin(t, "POST", directoryPath(x.id), withStepUpIn(t, `{"active":false}`)), 200)
	must(t, "revoke", x.admin(t, "DELETE", providerPath(x.id, "/scim-token"), withStepUpIn(t, "{}")), 200)
	x.mint(t)
	must(t, "clear", x.admin(t, "DELETE", providerPath(x.id, "/credentials"), withStepUpIn(t, "{}")), 200)

	admin, dir := metadb.DefaultAdminName, providerLabel
	user, directory := auditlog.KindUser, auditlog.KindDirectory
	want := []scimEntry{
		{user, admin, auditlog.ActSCIMTokenMinted, dir, nil},
		{directory, dir, auditlog.ActMemberLeft, "gone", auditlog.MemberChange{By: "scim"}},
		{directory, dir, auditlog.ActAccountProvisioned, "new-person", nil},
		{directory, dir, auditlog.ActGroupCreated, "Sales", nil},
		{directory, dir, auditlog.ActGroupSynced, "Sales", auditlog.GroupSynced{Added: 2, Names: []string{"ann", "new-person"}}},
		{user, admin, auditlog.ActLoginSetting, dir, field("directory", "connecting", "active")},
		{user, admin, auditlog.ActLoginSetting, dir, field("autoCreate", "true", "false")},
		{user, admin, auditlog.ActIdentityLinked, "eve", field("identity", "", dir)},
		{user, admin, auditlog.ActIdentityUnlinked, "fay", field("identity", dir, "")},
		{user, admin, auditlog.ActAccountProvisioned, "fay-wray", nil},
		{user, admin, auditlog.ActLoginSetting, dir, field("directory", "active", "connecting")},
		{user, admin, auditlog.ActSCIMTokenRevoked, dir, nil},
		{user, admin, auditlog.ActLoginSetting, dir, field("directory", "connecting", "none")},
		{user, admin, auditlog.ActSCIMTokenMinted, dir, nil},
		{user, admin, auditlog.ActLoginCredentialsDiscarded, dir, auditlog.SignedOut{N: 5}},
		{user, admin, auditlog.ActSCIMTokenRevoked, dir, nil},
		{user, admin, auditlog.ActLoginSetting, dir, field("directory", "connecting", "none")},
	}
	var got []scimEntry
	for _, e := range r.entries() {
		if auditlog.Group(e.Action) == auditlog.GroupSecurity {
			continue // the step-ups' recovery codes
		}
		got = append(got, scimEntry{e.ActorKind, e.Actor, e.Action, e.Target, anyTime(e.Detail)})
		if e.ActorKind == auditlog.KindDirectory && (e.Via != auditlog.ViaSCIM || e.Address == "") {
			t.Errorf("a directory entry %+v: want via scim and the request's address", e)
		}
	}
	if !equalEntries(got, want) {
		t.Fatalf("entries:\n got %+v\nwant %+v", got, want)
	}
	b, err := json.Marshal(r.entries())
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{minted.Token, scimTokenHash(minted.Token), scimTokenPrefix} {
		if strings.Contains(string(b), secret) {
			t.Fatalf("an entry carries %q", secret)
		}
	}
}

// An activation records, as the directory's, each bound person it lets back
// in: one a deactivation push signed out, pushed active again while the
// directory was back to connecting, is a member-returned entry of the
// activation, beside its other entries.
func TestAnActivationRecordsWhoReturns(t *testing.T) {
	t.Parallel()
	r := newRowFix(t, true)
	x := &scimAdminFix{f: r.f, id: readySCIMLogin(t, r.f)}
	x.mint(t)
	x.bound(t, "ann", "s-ann", "Ann")
	x.push(t, "boss@acme.example", scimAdminSubject, "Boss")
	ann := x.push(t, "ann@acme.example", "s-ann", "Ann")
	x.matched(t)
	activate := `{"active":true,"signOut":0}`
	must(t, "activate", x.admin(t, "POST", directoryPath(x.id), withStepUpIn(t, activate)), 200)
	setActive := func(active bool) {
		t.Helper()
		if _, _, err := x.f.db.SCIMUpdateUser(x.id, ann.ID, func(in *metadb.SCIMUserInput) error {
			in.Active, in.Sent = &active, scim.AttrActive
			return nil
		}, time.Now(), metadb.AnySCIMToken); err != nil {
			t.Fatal(err)
		}
	}
	setActive(false)
	must(t, "deactivate", x.admin(t, "POST", directoryPath(x.id), withStepUpIn(t, `{"active":false}`)), 200)
	setActive(true)
	r.next()
	must(t, "activate again", x.admin(t, "POST", directoryPath(x.id), withStepUpIn(t, activate)), 200)

	admin, dir := metadb.DefaultAdminName, providerLabel
	want := []scimEntry{
		{auditlog.KindDirectory, dir, auditlog.ActMemberReturned, "ann", auditlog.MemberChange{By: "scim"}},
		{auditlog.KindUser, admin, auditlog.ActLoginSetting, dir, field("directory", "connecting", "active")},
	}
	var got []scimEntry
	for _, e := range r.entries() {
		if auditlog.Group(e.Action) == auditlog.GroupSecurity {
			continue // the step-up's recovery code
		}
		got = append(got, scimEntry{e.ActorKind, e.Actor, e.Action, e.Target, anyTime(e.Detail)})
	}
	if !equalEntries(got, want) {
		t.Fatalf("entries:\n got %+v\nwant %+v", got, want)
	}
	if id, err := x.f.db.IdentityBySubject(x.id, "s-ann"); err != nil || id.LastCheck != "member" {
		t.Fatalf("ann's answer after the activation = %+v, %v", id, err)
	}
}

func equalEntries(got, want []scimEntry) bool {
	if len(got) != len(want) {
		return false
	}
	for i := range got {
		g, w := got[i], want[i]
		if g.kind != w.kind || g.actor != w.actor || g.action != w.action || g.target != w.target {
			return false
		}
		gd, _ := json.Marshal(g.detail)
		wd, _ := json.Marshal(w.detail)
		if string(gd) != string(wd) {
			return false
		}
	}
	return true
}

// A mint through the route lets go of the lockout the old token's address
// earned: the address is no longer held, a wrong token from it counts as
// the first guess of a fresh run, and the new token is served.
func TestTheMintRouteForgetsTheLockout(t *testing.T) {
	t.Parallel()
	x := newSCIMAdminFix(t)
	old := x.mint(t).Token
	wrong := x.endpoint(newSCIMToken(t))
	for range pwFailLimit {
		wantSCIMError(t, "a wrong token", wrong.req(t, "GET", "/scim/v2/Users", ""), 401, "")
	}
	if !x.f.hd.limits.login.blocked(scimKey(scimAddr), time.Now()) {
		t.Fatal("the wrong tokens did not lock the address out")
	}
	fresh := x.mint(t).Token
	if x.f.hd.limits.login.blocked(scimKey(scimAddr), time.Now()) {
		t.Fatal("the mint route kept the lockout")
	}
	wantSCIM(t, "the new token", x.endpoint(fresh).req(t, "GET", "/scim/v2/Users", ""), 200)
	wantSCIMError(t, "the old token", x.endpoint(old).req(t, "GET", "/scim/v2/Users", ""), 401, "")
	for range pwFailLimit - 2 {
		wantSCIMError(t, "a wrong token after the mint", wrong.req(t, "GET", "/scim/v2/Users", ""), 401, "")
	}
	if x.f.hd.limits.login.blocked(scimKey(scimAddr), time.Now()) {
		t.Fatal("the guesses before the mint still count")
	}
}

// Each pushed person is in exactly one state, and the list's state filter
// answers exactly the people labelled with it: an inactive person in
// conflict is a conflict, an inactive person with no usable id inactive.
func TestEachPersonIsInOneState(t *testing.T) {
	t.Parallel()
	x := newSCIMAdminFix(t)
	x.mint(t)
	off := func(u metadb.SCIMUser) {
		t.Helper()
		if _, _, err := x.f.db.SCIMUpdateUser(x.id, u.ID, func(in *metadb.SCIMUserInput) error {
			no := false
			in.Active, in.Sent = &no, scim.AttrActive
			return nil
		}, time.Now(), metadb.AnySCIMToken); err != nil {
			t.Fatal(err)
		}
	}
	x.push(t, "amy@acme.example", "s-amy", "Amy")
	x.push(t, "cat@acme.example", "", "Cat")
	dan := x.push(t, "dan@acme.example", "s-dan", "Dan")
	off(dan)
	eve := x.push(t, "eve@acme.example", "s-eve", "Eve")
	x.conflict(t, eve, "s-eve-2")
	fay := x.push(t, "fay@acme.example", "s-fay", "Fay")
	x.conflict(t, fay, "s-fay-2")
	off(fay)
	gil := x.push(t, "gil@acme.example", "", "Gil")
	off(gil)

	want := map[string][]string{
		"member":   {"amy@acme.example"},
		"no-id":    {"cat@acme.example"},
		"inactive": {"dan@acme.example", "gil@acme.example"},
		"conflict": {"eve@acme.example", "fay@acme.example"},
	}
	labelled := map[string][]string{}
	for _, u := range x.people(t, "").People {
		labelled[u.State] = append(labelled[u.State], u.UserName)
	}
	for state, names := range want {
		page := x.people(t, "?state="+state)
		if !slices.Equal(userNames(page), names) || !slices.Equal(labelled[state], names) {
			t.Fatalf("state %s lists %v and labels %v, want %v", state, userNames(page), labelled[state], names)
		}
		for _, u := range page.People {
			if u.State != state {
				t.Fatalf("state %s lists %+v", state, u)
			}
		}
	}
}

// Resolve's refusals, each telling the administrator what to do: a value
// that cannot identify anyone, an account already tied to the value, and a
// value another pushed person is tied to; none reads as activation's
// stale count.
func TestResolveRefusals(t *testing.T) {
	t.Parallel()
	x := newSCIMAdminFix(t)
	x.mint(t)
	resolve := func(id string) string { return providerPath(x.id, "/scim-people/"+id+"/resolve") }
	x.member(t, "ann", "s-ann", "Ann")
	ann := x.push(t, "ann@acme.example", "s-ann", "Ann")
	x.conflict(t, ann, "s-ann-2")
	if _, _, err := x.f.db.SCIMUpdateUser(x.id, ann.ID, func(in *metadb.SCIMUserInput) error {
		in.ExternalID, in.Sent = "bad\x01value", scim.AttrExternalID
		return nil
	}, time.Now(), metadb.AnySCIMToken); err != nil {
		t.Fatal(err)
	}
	unusable := x.admin(t, "POST", resolve(ann.ID), withStepUpIn(t, `{"samePerson":true}`))
	wantRefusal(t, "an unusable value", unusable, http.StatusConflict, "conflict")

	x.member(t, "bea", "s-bea", "Bea")
	bea := x.push(t, "bea@acme.example", "s-bea", "Bea")
	x.conflict(t, bea, "s-bea-2")
	x.bound(t, "zed", "s-bea-2", "Zed")
	taken := x.admin(t, "POST", resolve(bea.ID), withStepUpIn(t, `{"samePerson":true}`))
	wantRefusal(t, "a value another account is tied to", taken, http.StatusConflict, "identity-taken")
	if id := identityOf(t, x.f, x.id, "s-bea"); id.Username != "bea" {
		t.Fatalf("bea's identity after the refusal = %+v", id)
	}

	collision := httptest.NewRecorder()
	writeRefusal(collision, resolveRefusal(x.stored(t), metadb.ErrSCIMUniqueness))
	wantRefusal(t, "a value another pushed person is tied to", collision, http.StatusConflict, "conflict")
	stale := httptest.NewRecorder()
	writeRefusal(stale, activationRefusal(x.stored(t), &metadb.SCIMSignOutChanged{Now: 2}))

	messages := map[string]bool{}
	for what, rec := range map[string]*httptest.ResponseRecorder{"unusable": unusable, "taken": taken, "collision": collision,
		"stale": stale} {
		var body struct {
			Error string `json:"error"`
		}
		unmarshal(t, rec, &body)
		if body.Error == "" || messages[body.Error] {
			t.Fatalf("%s: message %q is empty or shared", what, body.Error)
		}
		messages[body.Error] = true
	}
	if !strings.Contains(unusable.Body.String(), "cannot identify them") ||
		!strings.Contains(collision.Body.String(), "Another person "+providerLabel+" sends") {
		t.Fatalf("the refusals = %s, %s", unusable.Body, collision.Body)
	}
	for _, rec := range []*httptest.ResponseRecorder{unusable, taken, collision} {
		if strings.Contains(rec.Body.String(), `"signOut"`) {
			t.Fatalf("a resolve refusal carries a sign-out count: %s", rec.Body)
		}
	}
}

// Without a domain the SCIM address is absent from the login's record, and
// a mint, which would answer the same address, is refused naming the
// domain.
func TestTheSCIMAddressWithoutADomain(t *testing.T) {
	t.Parallel()
	f := newWebFixture(t, false)
	id := readySCIMLogin(t, f)
	if err := f.db.SetSCIMToken(id, scimTokenHash(newSCIMToken(t)), time.Now()); err != nil {
		t.Fatal(err)
	}
	if f.hd.scimURL() != "" {
		t.Fatalf("scimURL without a domain = %q", f.hd.scimURL())
	}
	rec := doReq(t, f.h, "GET", providerPath(id, ""), testToken, "")
	var got scimLoginRecord
	unmarshal(t, rec, &got)
	if got.Directory.TokenAt == nil || got.Directory.URL != "" || strings.Contains(rec.Body.String(), `"url"`) {
		t.Fatalf("the record without a domain = %s", rec.Body)
	}
	rec = doReq(t, f.h, "POST", providerPath(id, "/scim-token"), testToken, withStepUpIn(t, "{}"))
	wantReason(t, "a mint without a domain", rec, "provider-not-ready", "domain")
}

// failingRereads is the database with every read the SCIM routes make once
// a write has committed failing.
type failingRereads struct{ scimStore }

func (failingRereads) LoginProvider(string) (metadb.LoginProvider, error) {
	return metadb.LoginProvider{}, fmt.Errorf("the read failed")
}

func (failingRereads) SCIMUser(string, string) (metadb.SCIMUser, error) {
	return metadb.SCIMUser{}, fmt.Errorf("the read failed")
}

// An activation and a resolve that committed write their entries even when
// the read for the answer fails.
func TestSCIMEntriesOutliveAFailedReread(t *testing.T) {
	t.Parallel()
	r := newRowFix(t, true)
	x := &scimAdminFix{f: r.f, id: readySCIMLogin(t, r.f)}
	x.mint(t)
	x.push(t, "boss@acme.example", scimAdminSubject, "Boss")
	x.bound(t, "eve", "s-eve", "Eve")
	eve := x.push(t, "eve@acme.example", "s-eve", "Eve")
	x.conflict(t, eve, "s-eve-2")
	x.matched(t)
	r.next()
	x.f.hd.scimStore = failingRereads{x.f.db}
	if rec := x.admin(t, "POST", directoryPath(x.id), withStepUpIn(t, `{"active":true,"signOut":0}`)); rec.Code != http.StatusInternalServerError {
		t.Fatalf("the activation = %d %s", rec.Code, rec.Body)
	}
	if rec := x.admin(t, "POST", providerPath(x.id, "/scim-people/"+eve.ID+"/resolve"), withStepUpIn(t, `{"samePerson":true}`)); rec.Code != http.StatusInternalServerError {
		t.Fatalf("the resolve = %d %s", rec.Code, rec.Body)
	}
	if p := x.stored(t); p.DirectoryState != metadb.DirectoryActive {
		t.Fatalf("the activation did not commit: %q", p.DirectoryState)
	}
	admin, dir, user := metadb.DefaultAdminName, providerLabel, auditlog.KindUser
	want := []scimEntry{
		{user, admin, auditlog.ActLoginSetting, dir, field("directory", "connecting", "active")},
		{user, admin, auditlog.ActLoginSetting, dir, field("autoCreate", "true", "false")},
		{user, admin, auditlog.ActIdentityLinked, "eve", field("identity", "", dir)},
	}
	var got []scimEntry
	for _, e := range r.entries() {
		if auditlog.Group(e.Action) != auditlog.GroupSecurity {
			got = append(got, scimEntry{e.ActorKind, e.Actor, e.Action, e.Target, anyTime(e.Detail)})
		}
	}
	if !equalEntries(got, want) {
		t.Fatalf("entries:\n got %+v\nwant %+v", got, want)
	}
}
