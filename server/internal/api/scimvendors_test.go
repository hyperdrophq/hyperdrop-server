package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"testing"
	"time"

	"hyperdrop/server/internal/metadb"
	"hyperdrop/server/internal/scim/scimtest"
)

// Okta's and Microsoft Entra ID's request sequences against the whole
// server: a company login live through the fake issuer, its token minted,
// its match step done and its directory activated over the administrator's
// API, the scenes sent by the replayer through the server's own handler,
// and the people's browsers and apps asked what is left of their sign-ins.

// The people the vendor scenes push. Each externalId is the subject the
// fake issuer signs the person in with: Entra's objectId (the oid claim),
// Okta's user id (the sub claim).
var (
	entraBoss = scimtest.Person{Name: "boss", UserName: "boss@acme.example", ExternalID: "0f5d7a52-3c1e-4b9a-8d2f-6e7c8b9a0d1e",
		DisplayName: "The Admin", Email: "boss@acme.example"}
	entraAnn = scimtest.Person{Name: "ann", UserName: "ann@acme.example", ExternalID: "2b8e4c1d-7f3a-4e6b-9c0d-1a2b3c4d5e6f",
		DisplayName: "Ann Lee", Email: "ann@acme.example"}
	entraCarl = scimtest.Person{Name: "carl", UserName: "carl@acme.example", ExternalID: "5e6f7a8b-9c0d-4e1f-8a2b-3c4d5e6f7a8b",
		DisplayName: "Carl Diaz", Email: "carl@acme.example"}
	entraDana = scimtest.Person{Name: "dana", UserName: "dana@acme.example", ExternalID: "8a9b0c1d-2e3f-4a5b-9c6d-7e8f9a0b1c2d",
		DisplayName: "Dana Wu", Email: "dana@acme.example"}

	oktaBoss = scimtest.Person{Name: "boss", UserName: "boss@acme.example", ExternalID: "00u1boss0000000000a1",
		DisplayName: "The Admin", Email: "boss@acme.example"}
	oktaAnn = scimtest.Person{Name: "ann", UserName: "ann@acme.example", ExternalID: "00u1ann00000000000a2",
		DisplayName: "Ann Lee", Email: "ann@acme.example"}
	oktaCarl = scimtest.Person{Name: "carl", UserName: "carl@acme.example", ExternalID: "00u1carl0000000000a3",
		DisplayName: "Carl Diaz", Email: "carl@acme.example"}
)

// The people the Authentik scenes push, named a and b as authentik-initial's
// member PATCH names them. Each externalId is the user's uid, the hashed
// user id Authentik's OAuth2/OpenID provider signs in with as sub in its
// default Subject mode; userName is the Authentik username.
var (
	authentikAda = scimtest.Person{Name: "a", UserName: "ada", ExternalID: "b5d6ad4f25fd77e802231ca7c7dd3f4d99be49e62e9102974d0b8f264a5f2be4",
		DisplayName: "Ada Admin", Email: "ada.admin@idp.example"}
	authentikDana = scimtest.Person{Name: "b", UserName: "dana", ExternalID: "9365cfc17a53590e115b3c5f96131b5bd53f61bfc22d7adf51af2937f499650e",
		DisplayName: "Dana Ortiz", Email: "dana.ortiz@idp.example"}
)

// authentikGroup is the group the Authentik rehearsal's provider pushed.
const authentikGroup = "hyperdrop-users"

// goneSubject is a person signed in through the login whom the directory
// never pushes.
const goneSubject = "1c2d3e4f-5a6b-4c7d-8e9f-0a1b2c3d4e5f"

// vendorGroup is the group the scenes push.
const vendorGroup = "Design & Research"

// people is ps keyed by their names, as a scene takes them.
func people(ps ...scimtest.Person) map[string]scimtest.Person {
	out := map[string]scimtest.Person{}
	for _, p := range ps {
		out[p.Name] = p
	}
	return out
}

// vendorFix is a whole server with a live company login of one SCIM kind
// against the fake issuer, the seeded administrator bound at boss's
// subject, and a token minted over the API; the provider reaches the
// address the mint answered. alice is bound at ann's subject and signed in
// in a browser (alice.session) beside her app's device token
// (f.aliceDevice).
type vendorFix struct {
	*scimAdminFix
	k     *oidcKindFlow
	base  string
	token string
	boss  scimtest.Person
	ann   scimtest.Person
	alice landing
}

func newVendorFix(t *testing.T, kind string) *vendorFix {
	t.Helper()
	f := newWebFixture(t, true)
	// The scenes send their requests at test speed; TestTheRate holds the
	// server's own rate.
	f.hd.scimRate = newTokenLimiter(1e6, 1e6*3600)
	k := newOIDCKindFlow(t, f, kind)
	k.live(t, false)
	x := &vendorFix{scimAdminFix: &scimAdminFix{f: f, id: k.loginID()}, k: k, boss: entraBoss, ann: entraAnn}
	switch kind {
	case "okta":
		x.boss, x.ann = oktaBoss, oktaAnn
	case "authentik":
		x.boss, x.ann = authentikAda, authentikDana
	}
	if err := f.db.BindIdentity(metadb.Identity{ProviderID: x.id, Subject: x.boss.ExternalID, Username: metadb.DefaultAdminName,
		DisplayName: x.boss.DisplayName}, false, false, time.Now()); err != nil {
		t.Fatal(err)
	}
	minted := x.mint(t)
	u, err := url.Parse(minted.URL)
	if err != nil || u.Scheme != "https" || u.Host != f.host() || u.Path != "/scim/v2" {
		t.Fatalf("the minted address %q", minted.URL)
	}
	x.base, x.token = minted.URL, minted.Token

	bindTo(t, f, x.id, "alice", x.ann.ExternalID)
	x.alice = x.signIn(t, x.ann)
	return x
}

// signIn signs p in through the login in a browser, failing unless it
// lands in the app.
func (x *vendorFix) signIn(t *testing.T, p scimtest.Person) landing {
	t.Helper()
	x.k.person(p.ExternalID, p.Email, p.DisplayName)
	l := x.k.signIn(t, true)
	landsOn(t, l.rec, "/app/")
	return l
}

// client is the replayer as the provider sends, the token bare when bare;
// answered hears each answer.
func (x *vendorFix) client(bare bool, answered func(scimtest.Answer)) *scimtest.Client {
	return &scimtest.Client{Base: x.base, Token: x.token, BareToken: bare, Answered: answered,
		HTTP: &http.Client{Transport: handlerTransport{h: x.f.h, host: x.f.host(), addr: scimAddr}}}
}

// play sends the named scene for ps and the groups, failing on any step
// the vendor would not expect answered so.
func (x *vendorFix) play(t *testing.T, name string, ps map[string]scimtest.Person, groups map[string]string) scimtest.Result {
	t.Helper()
	return x.playWith(t, name, ps, groups, false, nil)
}

func (x *vendorFix) playWith(t *testing.T, name string, ps map[string]scimtest.Person, groups map[string]string, bare bool,
	answered func(scimtest.Answer)) scimtest.Result {
	t.Helper()
	s, err := scimtest.Load(name)
	if err != nil {
		t.Fatal(err)
	}
	res, err := x.client(bare, answered).Play(context.Background(), s, ps, groups)
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	if len(res.Failed) > 0 {
		t.Fatalf("%s: failed steps %+v", name, res.Failed)
	}
	return res
}

// activationOut is the answer of an activation.
type activationOut struct {
	Provider                scimLoginRecord `json:"provider"`
	SignedOut, Made, Groups int
}

// matchAndActivate marks the match step done and activates the directory
// over the API, with the count the login's preview gave, which must be
// signOut.
func (x *vendorFix) matchAndActivate(t *testing.T, signOut int) activationOut {
	t.Helper()
	if rec := x.admin(t, "PATCH", providerPath(x.id, ""), `{"directoryMatchDone":true}`); rec.Code != http.StatusOK {
		t.Fatalf("the match step = %d %s", rec.Code, rec.Body)
	}
	got, _ := x.record(t)
	if got.Directory.Counts == nil || (*got.Directory.Counts)["signOut"] != signOut {
		t.Fatalf("the preview = %+v, want signOut %d", got.Directory.Counts, signOut)
	}
	rec := x.admin(t, "POST", directoryPath(x.id), withStepUpIn(t, `{"active":true,"signOut":`+strconv.Itoa(signOut)+`}`))
	if rec.Code != http.StatusOK {
		t.Fatalf("the activation = %d %s", rec.Code, rec.Body)
	}
	var out activationOut
	unmarshal(t, rec, &out)
	if out.Provider.Directory.State != "active" || out.SignedOut != signOut {
		t.Fatalf("the activation answered %+v", out)
	}
	return out
}

// activeEntra is a Microsoft login whose directory Entra filled with boss,
// ann and carl and the group vendorGroup of all three, then activated.
func activeEntra(t *testing.T) (*vendorFix, scimtest.Result) {
	t.Helper()
	x := newVendorFix(t, "microsoft")
	res := x.play(t, "entra-initial", people(entraBoss, entraAnn, entraCarl), map[string]string{"g": vendorGroup})
	x.matchAndActivate(t, 0)
	return x, res
}

// session is the status the web session cookie answers on GET
// /api/web/session.
func (x *vendorFix) session(t *testing.T, cookie string) int {
	t.Helper()
	return x.f.req(t, "GET", "/api/web/session", cookie, "").Code
}

// wantSignedIn fails unless alice's browser and app are both still in.
func (x *vendorFix) wantSignedIn(t *testing.T, what string) {
	t.Helper()
	if s, d := x.session(t, x.alice.session), meCode(t, x.f, x.f.aliceDevice); s != http.StatusOK || d != http.StatusOK {
		t.Fatalf("%s: alice's browser %d, her app %d; want both 200", what, s, d)
	}
}

// wantSignedOut fails unless alice holds no sign-in at all, before any
// further request reaches the server, and her browser's next request is
// then refused.
func (x *vendorFix) wantSignedOut(t *testing.T, what string) {
	t.Helper()
	u, err := x.f.db.User("alice")
	if err != nil {
		t.Fatalf("%s: alice's account: %v", what, err)
	}
	if len(u.Tokens) != 0 {
		t.Fatalf("%s: alice still holds %d sign-ins", what, len(u.Tokens))
	}
	if s := x.session(t, x.alice.session); s != http.StatusUnauthorized {
		t.Fatalf("%s: alice's browser = %d, want 401", what, s)
	}
	if d := meCode(t, x.f, x.f.aliceDevice); d != http.StatusUnauthorized {
		t.Fatalf("%s: alice's app = %d, want 401", what, d)
	}
}

// accountOf is the account bound at subject, "" for none.
func (x *vendorFix) accountOf(t *testing.T, subject string) string {
	t.Helper()
	idn, err := x.f.db.IdentityBySubject(x.id, subject)
	if errors.Is(err, metadb.ErrNoSuchIdentity) {
		return ""
	}
	if err != nil {
		t.Fatal(err)
	}
	return idn.Username
}

// row is the pushed person externalID names.
func (x *vendorFix) row(t *testing.T, externalID string) metadb.SCIMUser {
	t.Helper()
	rows, _, err := x.f.db.SCIMUsers(x.id, metadb.SCIMFilter{Attr: "externalId", Value: externalID}, 1, 10)
	if err != nil || len(rows) != 1 {
		t.Fatalf("the rows of %s = %+v, %v; want one", externalID, rows, err)
	}
	return rows[0]
}

// hyperDropGroup is the HyperDrop group following the pushed group id;
// found is false when it has none.
func (x *vendorFix) hyperDropGroup(t *testing.T, id string) (g metadb.Group, found bool) {
	t.Helper()
	sg, err := x.f.db.SCIMGroup(x.id, id, false)
	if err != nil {
		t.Fatal(err)
	}
	if sg.GroupID == "" {
		return metadb.Group{}, false
	}
	g, err = x.f.db.Group(sg.GroupID)
	if errors.Is(err, metadb.ErrNotFound) {
		return metadb.Group{}, false
	}
	if err != nil {
		t.Fatal(err)
	}
	return g, true
}

func TestEntraCycle(t *testing.T) {
	t.Parallel()
	x := newVendorFix(t, "microsoft")
	x.bound(t, "gone", goneSubject, "Gone")
	gone := x.signIn(t, scimtest.Person{ExternalID: goneSubject, Email: "gone@acme.example", DisplayName: "Gone"})
	adminBefore, err := x.f.db.User(metadb.DefaultAdminName)
	if err != nil {
		t.Fatal(err)
	}

	x.play(t, "entra-test-connection", nil, nil)
	everyone := people(entraBoss, entraAnn, entraCarl)
	groups := map[string]string{"g": vendorGroup}
	res := x.play(t, "entra-initial", everyone, groups)

	// While the directory fills, nothing changes for anyone.
	x.wantSignedIn(t, "while connecting")
	if s := x.session(t, gone.session); s != http.StatusOK {
		t.Fatalf("gone's browser while connecting = %d", s)
	}
	if sessionRenewAt(t, x.f, x.alice.session) == nil {
		t.Fatal("alice's browser lost its end while the directory fills")
	}
	if name := x.accountOf(t, entraCarl.ExternalID); name != "" {
		t.Fatalf("carl has the account %q while the directory fills", name)
	}
	if _, found := x.hyperDropGroup(t, res.GroupIDs["g"]); found {
		t.Fatal("a HyperDrop group follows the pushed group while the directory fills")
	}
	if a, err := x.f.db.User(metadb.DefaultAdminName); err != nil || len(a.Tokens) != len(adminBefore.Tokens) {
		t.Fatalf("the administrator's sign-ins went from %d to %d, %v", len(adminBefore.Tokens), len(a.Tokens), err)
	}

	out := x.matchAndActivate(t, 1)
	if out.Made != 1 || out.Groups != 1 {
		t.Fatalf("the activation made %d accounts and %d groups, want 1 and 1", out.Made, out.Groups)
	}
	if s := x.session(t, gone.session); s != http.StatusUnauthorized {
		t.Fatalf("gone's browser after the activation = %d, want 401", s)
	}
	x.wantSignedIn(t, "after the activation")
	if end := sessionRenewAt(t, x.f, x.alice.session); end != nil {
		t.Fatalf("alice's browser ends %v while the directory is active", *end)
	}
	carl := x.accountOf(t, entraCarl.ExternalID)
	if carl == "" {
		t.Fatal("the activation made carl no account")
	}
	g, found := x.hyperDropGroup(t, res.GroupIDs["g"])
	if !found || g.Members != 3 || g.Name != vendorGroup || !metadb.IsSCIMGroup(g) {
		t.Fatalf("the HyperDrop group after the activation = %+v (found %v), want %q managed with 3 members", g, found, vendorGroup)
	}

	renamed := entraAnn
	renamed.DisplayName, renamed.Email = "Ann Lee-Park", "ann.park@acme.example"
	x.play(t, "entra-update", people(renamed), nil)
	if r := x.row(t, entraAnn.ExternalID); r.DisplayName != renamed.DisplayName || r.Email != renamed.Email ||
		r.State != metadb.SCIMStateOK || !r.Active {
		t.Fatalf("ann after the update = %+v", r)
	}
	x.wantSignedIn(t, "after the update")

	x.play(t, "entra-disable", people(entraAnn), nil)
	x.wantSignedOut(t, "the disable")
	if d := meCode(t, x.f, testToken); d != http.StatusOK {
		t.Fatalf("the administrator after ann's disable = %d", d)
	}
	x.k.person(entraAnn.ExternalID, entraAnn.Email, entraAnn.DisplayName)
	landsOn(t, x.k.signIn(t, false).rec, "/app/sign-in?login=not-a-member")

	x.play(t, "entra-enable", people(entraAnn), nil)
	if s := x.session(t, x.signIn(t, entraAnn).session); s != http.StatusOK {
		t.Fatalf("ann's new browser session = %d", s)
	}

	x.play(t, "entra-member-remove", everyone, groups)
	if g, found := x.hyperDropGroup(t, res.GroupIDs["g"]); !found || g.Members != 0 {
		t.Fatalf("the HyperDrop group after the members left = %+v (found %v), want it empty", g, found)
	}

	x.play(t, "entra-group-rename", nil, groups)
	if g, found := x.hyperDropGroup(t, res.GroupIDs["g"]); !found || g.Name != vendorGroup+"updatedDisplayName" ||
		g.ExternalLabel != vendorGroup+"updatedDisplayName" {
		t.Fatalf("the HyperDrop group after the rename = %+v (found %v)", g, found)
	}

	x.play(t, "entra-hard-delete", people(entraCarl), nil)
	if _, err := x.f.db.SCIMUser(x.id, res.IDs["carl"]); !errors.Is(err, metadb.ErrNoSuchSCIM) {
		t.Fatalf("carl's row after the delete: %v, want none", err)
	}
	if _, err := x.f.db.User(carl); err != nil || x.accountOf(t, entraCarl.ExternalID) != carl {
		t.Fatalf("carl's account after the delete: %v, bound to %q", err, x.accountOf(t, entraCarl.ExternalID))
	}

	dup := x.play(t, "entra-duplicate-create", people(entraDana), nil)
	if r := x.row(t, entraDana.ExternalID); r.ID != dup.IDs["dana"] {
		t.Fatalf("dana's row %s, the create answered %s", r.ID, dup.IDs["dana"])
	}
	if x.accountOf(t, entraDana.ExternalID) == "" {
		t.Fatal("dana has no account")
	}
}

func TestAuthentikCycle(t *testing.T) {
	t.Parallel()
	x := newVendorFix(t, "authentik")
	x.bound(t, "gone", goneSubject, "Gone")
	gone := x.signIn(t, scimtest.Person{ExternalID: goneSubject, Email: "gone@idp.example", DisplayName: "Gone"})
	everyone := people(authentikAda, authentikDana)
	groups := map[string]string{"g": authentikGroup}

	res := x.play(t, "authentik-initial", everyone, groups)
	x.wantSignedIn(t, "while connecting")
	for _, p := range []scimtest.Person{authentikAda, authentikDana} {
		if r := x.row(t, p.ExternalID); r.UserName != p.UserName || r.DisplayName != p.DisplayName || r.Email != p.Email ||
			!r.Active || r.State != metadb.SCIMStateOK {
			t.Fatalf("%s after the first push = %+v", p.UserName, r)
		}
	}
	if _, found := x.hyperDropGroup(t, res.GroupIDs["g"]); found {
		t.Fatal("a HyperDrop group follows the pushed group while the directory fills")
	}

	out := x.matchAndActivate(t, 1)
	if out.Made != 0 || out.Groups != 1 {
		t.Fatalf("the activation made %d accounts and %d groups, want 0 and 1", out.Made, out.Groups)
	}
	if s := x.session(t, gone.session); s != http.StatusUnauthorized {
		t.Fatalf("gone's browser after the activation = %d, want 401", s)
	}
	x.wantSignedIn(t, "after the activation")
	if g, found := x.hyperDropGroup(t, res.GroupIDs["g"]); !found || g.Members != 2 || g.Name != authentikGroup || !metadb.IsSCIMGroup(g) {
		t.Fatalf("the HyperDrop group after the activation = %+v (found %v), want %q managed with 2 members", g, found, authentikGroup)
	}

	x.play(t, "authentik-deactivate", people(authentikDana), nil)
	x.wantSignedOut(t, "the deactivation")
	if d := meCode(t, x.f, testToken); d != http.StatusOK {
		t.Fatalf("the administrator after dana's deactivation = %d", d)
	}
	x.k.person(authentikDana.ExternalID, authentikDana.Email, authentikDana.DisplayName)
	landsOn(t, x.k.signIn(t, false).rec, "/app/sign-in?login=not-a-member")

	x.play(t, "authentik-reactivate", people(authentikDana), nil)
	again := x.signIn(t, authentikDana)
	if s := x.session(t, again.session); s != http.StatusOK {
		t.Fatalf("dana's new browser session = %d", s)
	}

	x.play(t, "authentik-member-remove", people(authentikDana), groups)
	if g, found := x.hyperDropGroup(t, res.GroupIDs["g"]); !found || g.Members != 1 {
		t.Fatalf("the HyperDrop group after dana left = %+v (found %v), want 1 member", g, found)
	}
	if s := x.session(t, again.session); s != http.StatusOK {
		t.Fatalf("dana's browser after she left the group = %d", s)
	}

	x.play(t, "authentik-member-add", people(authentikDana), groups)
	if g, found := x.hyperDropGroup(t, res.GroupIDs["g"]); !found || g.Members != 2 {
		t.Fatalf("the HyperDrop group after dana came back = %+v (found %v), want 2 members", g, found)
	}

	// A full sync deletes a person taken out of the provider's scope: she is
	// signed out and keeps her account and her identity.
	x.play(t, "authentik-delete", people(authentikDana), nil)
	if s := x.session(t, again.session); s != http.StatusUnauthorized {
		t.Fatalf("dana's browser after the delete = %d, want 401", s)
	}
	if _, err := x.f.db.User("alice"); err != nil || x.accountOf(t, authentikDana.ExternalID) != "alice" {
		t.Fatalf("dana's account after the delete: %v, bound to %q", err, x.accountOf(t, authentikDana.ExternalID))
	}
	if g, found := x.hyperDropGroup(t, res.GroupIDs["g"]); !found || g.Members != 1 {
		t.Fatalf("the HyperDrop group after dana's delete = %+v (found %v), want 1 member", g, found)
	}

	// Back in scope she is a new POST, as in the first sync: she signs in
	// again under the account she had (scimaudit_test.go pins the
	// member-returned entry this writes).
	x.play(t, "authentik-initial", people(authentikDana), nil)
	back := x.signIn(t, authentikDana)
	if s := x.session(t, back.session); s != http.StatusOK || x.accountOf(t, authentikDana.ExternalID) != "alice" {
		t.Fatalf("dana's browser after she was created again = %d, bound to %q", s, x.accountOf(t, authentikDana.ExternalID))
	}

	// Once the token is revoked, every request of a scene is refused 401 and changes nothing.
	if rec := x.admin(t, "DELETE", providerPath(x.id, "/scim-token"), withStepUpIn(t, "{}")); rec.Code != http.StatusOK {
		t.Fatalf("the revoke = %d %s", rec.Code, rec.Body)
	}
	s, err := scimtest.Load("authentik-deactivate")
	if err != nil {
		t.Fatal(err)
	}
	refused, err := x.client(false, nil).Play(context.Background(), s, people(authentikAda), nil)
	if err == nil || len(refused.Failed) == 0 {
		t.Fatalf("the deactivation after the revoke: %v, %+v; want it refused", err, refused.Failed)
	}
	for _, f := range refused.Failed {
		if f.Got != http.StatusUnauthorized {
			t.Fatalf("the deactivation after the revoke answered %+v, want 401", f)
		}
	}
	if r := x.row(t, authentikAda.ExternalID); !r.Active {
		t.Fatalf("ada after the refused deactivation = %+v", r)
	}
}

func TestEntraOnDemandDisableSignsOut(t *testing.T) {
	t.Parallel()
	x, _ := activeEntra(t)
	x.wantSignedIn(t, "after the activation")
	x.play(t, "entra-ondemand-disable", people(entraAnn), nil)
	x.wantSignedOut(t, "the on-demand disable")
	if r := x.row(t, entraAnn.ExternalID); r.Active {
		t.Fatalf("ann after the on-demand disable = %+v", r)
	}
}

// resourceIDs are the ids of the resources a list answer carries.
func resourceIDs(t *testing.T, body []byte) []string {
	t.Helper()
	var list struct {
		Resources []struct {
			ID string `json:"id"`
		} `json:"Resources"`
	}
	if err := json.Unmarshal(body, &list); err != nil {
		t.Fatalf("a list answer %s: %v", body, err)
	}
	var ids []string
	for _, r := range list.Resources {
		ids = append(ids, r.ID)
	}
	return ids
}

func TestOktaAIWCycle(t *testing.T) {
	t.Parallel()
	x := newVendorFix(t, "okta")
	everyone := people(oktaBoss, oktaAnn, oktaCarl)

	x.play(t, "okta-aiw-settings-save", nil, nil)
	x.play(t, "okta-aiw-initial", everyone, nil)
	x.wantSignedIn(t, "while connecting")
	for i := range 150 {
		off := false
		if _, _, err := x.f.db.SCIMCreateUser(x.id, metadb.SCIMUserInput{UserName: "user" + strconv.Itoa(i) + "@acme.example",
			Active: &off}, time.Now(), metadb.AnySCIMToken); err != nil {
			t.Fatal(err)
		}
	}

	// The import reads every person once, over pages of 100.
	seen, pages := map[string]int{}, 0
	x.playWith(t, "okta-aiw-import", nil, nil, false, func(a scimtest.Answer) {
		pages++
		for _, id := range resourceIDs(t, a.Body) {
			seen[id]++
		}
	})
	if pages != 2 || len(seen) != 153 {
		t.Fatalf("the import read %d people over %d pages, want 153 over 2", len(seen), pages)
	}
	for id, n := range seen {
		if n != 1 {
			t.Fatalf("the import read %s %d times", id, n)
		}
	}

	out := x.matchAndActivate(t, 0)
	if out.Made != 1 || x.accountOf(t, oktaCarl.ExternalID) == "" {
		t.Fatalf("the activation made %d accounts, carl bound to %q", out.Made, x.accountOf(t, oktaCarl.ExternalID))
	}
	x.wantSignedIn(t, "after the activation")

	x.play(t, "okta-aiw-update", people(oktaAnn), nil)
	if r := x.row(t, oktaAnn.ExternalID); r.GivenName != "Another" || r.FamilyName != "User" || r.DisplayName != oktaAnn.DisplayName ||
		r.State != metadb.SCIMStateOK || !r.Active {
		t.Fatalf("ann after the update = %+v", r)
	}
	x.wantSignedIn(t, "after the update")

	// The group push makes, fills, renames and deletes the HyperDrop group.
	var gid, hdGroup string
	x.playWith(t, "okta-aiw-group-push", everyone, map[string]string{"g": "Engineering"}, false, func(a scimtest.Answer) {
		switch a.Index {
		case 2:
			gid = resourceID(t, a.Body)
			g, found := x.hyperDropGroup(t, gid)
			if !found || g.Name != "Engineering" || g.Members != 0 {
				t.Fatalf("after the create the HyperDrop group = %+v (found %v)", g, found)
			}
			hdGroup = g.ID
		case 3:
			if g, found := x.hyperDropGroup(t, gid); !found || g.Members != 3 {
				t.Fatalf("after the fill the HyperDrop group = %+v (found %v), want 3 members", g, found)
			}
		case 4:
			if g, found := x.hyperDropGroup(t, gid); !found || g.ID != hdGroup || g.Name != "Engineering (renamed)" || g.Members != 3 {
				t.Fatalf("after the rename the HyperDrop group = %+v (found %v)", g, found)
			}
		case 5:
			if _, err := x.f.db.Group(hdGroup); !errors.Is(err, metadb.ErrNotFound) {
				t.Fatalf("after the delete the HyperDrop group: %v, want none", err)
			}
		}
	})
	if hdGroup == "" {
		t.Fatal("the group push made no HyperDrop group")
	}

	x.play(t, "okta-aiw-deactivate", people(oktaAnn), nil)
	x.wantSignedOut(t, "the deactivation")
	x.play(t, "okta-aiw-reactivate", people(oktaAnn), nil)
	if s := x.session(t, x.signIn(t, oktaAnn).session); s != http.StatusOK {
		t.Fatalf("ann's new browser session = %d", s)
	}
}

// resourceID is a resource answer's id.
func resourceID(t *testing.T, body []byte) string {
	t.Helper()
	var r struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(body, &r); err != nil || r.ID == "" {
		t.Fatalf("a resource answer %s: %v", body, err)
	}
	return r.ID
}

func TestOktaOINShapes(t *testing.T) {
	t.Parallel()
	x := newVendorFix(t, "okta")
	everyone := people(oktaBoss, oktaAnn, oktaCarl)
	x.play(t, "okta-aiw-initial", everyone, nil)
	x.matchAndActivate(t, 0)

	var gid string
	x.playWith(t, "okta-oin-members", everyone, map[string]string{"g": "Engineering"}, false, func(a scimtest.Answer) {
		switch a.Index {
		case 1:
			gid = resourceID(t, a.Body)
		case 4:
			if g, found := x.hyperDropGroup(t, gid); !found || g.Members != 3 {
				t.Fatalf("after the replace the HyperDrop group = %+v (found %v), want 3 members", g, found)
			}
		}
	})
	if g, found := x.hyperDropGroup(t, gid); !found || g.Name != "Engineering" || g.Members != 0 {
		t.Fatalf("after the members scene the HyperDrop group = %+v (found %v), want Engineering, empty", g, found)
	}

	x.playWith(t, "okta-oin-deactivate", people(oktaAnn), nil, true, nil)
	x.wantSignedOut(t, "the OIN deactivation")
}

func TestAnIdleProviderSignsNobodyOut(t *testing.T) {
	t.Parallel()
	x, _ := activeEntra(t)
	before, _ := x.record(t)
	if before.Directory.LastRequestAt == nil {
		t.Fatal("no lastRequestAt after the provider's pushes")
	}
	start := time.Now()
	ctx := context.Background()
	for day := 1; day <= 30; day++ {
		now := start.Add(time.Duration(day) * 24 * time.Hour)
		x.f.hd.recheckDue(ctx, now)
		x.f.hd.syncDuePass(ctx, now)
		x.f.hd.groupPass(ctx, now)
	}
	x.wantSignedIn(t, "after 30 silent days")
	if end := sessionRenewAt(t, x.f, x.alice.session); end != nil {
		t.Fatalf("alice's browser ends %v after 30 silent days", *end)
	}
	if d := meCode(t, x.f, testToken); d != http.StatusOK {
		t.Fatalf("the administrator after 30 silent days = %d", d)
	}
	after, _ := x.record(t)
	if after.Directory.State != "active" || !sameTime(after.Directory.LastRequestAt, before.Directory.LastRequestAt) {
		t.Fatalf("after 30 silent days the directory is %q, lastRequestAt %v, was %v", after.Directory.State,
			after.Directory.LastRequestAt, before.Directory.LastRequestAt)
	}
	for _, p := range []scimtest.Person{entraBoss, entraAnn, entraCarl} {
		if r := x.row(t, p.ExternalID); !r.Active || r.State != metadb.SCIMStateOK {
			t.Fatalf("%s after 30 silent days = %+v", p.Name, r)
		}
	}
}

func TestALockedServerKeepsAnActiveDirectory(t *testing.T) {
	t.Parallel()
	x, res := activeEntra(t)
	x.f.lockLogins(t)

	x.play(t, "entra-duplicate-create", people(entraDana), nil)
	if x.accountOf(t, entraDana.ExternalID) == "" {
		t.Fatal("a person provisioned on a locked server has no account")
	}
	x.play(t, "entra-disable", people(entraAnn), nil)
	x.wantSignedOut(t, "a disable on a locked server")
	groups := map[string]string{"g": vendorGroup}
	x.play(t, "entra-group-rename", nil, groups)
	if g, found := x.hyperDropGroup(t, res.GroupIDs["g"]); !found || g.Name != vendorGroup+"updatedDisplayName" {
		t.Fatalf("a group renamed on a locked server = %+v (found %v)", g, found)
	}

	wantLocked(t, "minting on a locked server", x.admin(t, "POST", providerPath(x.id, "/scim-token"), withStepUpIn(t, "{}")))
	if rec := x.admin(t, "POST", directoryPath(x.id), withStepUpIn(t, `{"active":false}`)); rec.Code != http.StatusOK {
		t.Fatalf("deactivating on a locked server = %d %s", rec.Code, rec.Body)
	}
	got, _ := x.record(t)
	signOut := 0
	if got.Directory.Counts != nil {
		signOut = (*got.Directory.Counts)["signOut"]
	}
	wantLocked(t, "activating on a locked server",
		x.admin(t, "POST", directoryPath(x.id), withStepUpIn(t, `{"active":true,"signOut":`+strconv.Itoa(signOut)+`}`)))
	if p := x.stored(t); p.DirectoryState != metadb.DirectoryConnecting {
		t.Fatalf("the refused activation left the directory %q", p.DirectoryState)
	}
}

func TestTheAccountStaysWhenThePersonLeaves(t *testing.T) {
	t.Parallel()
	x, _ := activeEntra(t)
	share := uploadedShare(t, x.f.h, x.f.aliceDevice, "plans", map[string]string{"plan.txt": "the plan"})
	var view struct {
		Files []struct {
			Slug string `json:"slug"`
		} `json:"files"`
	}
	unmarshal(t, doReq(t, x.f.h, "GET", "/api/shares/"+share, x.f.aliceDevice, ""), &view)
	if len(view.Files) != 1 {
		t.Fatalf("alice's share holds %+v", view.Files)
	}

	x.play(t, "entra-hard-delete", people(entraAnn), nil)
	x.wantSignedOut(t, "the hard delete")
	if _, err := x.f.db.User("alice"); err != nil {
		t.Fatalf("alice's account after the delete: %v", err)
	}
	if x.accountOf(t, entraAnn.ExternalID) != "alice" {
		t.Fatal("alice's identity went with the row")
	}
	if rec := browse(t, x.f.h, "GET", x.f.host(), "/share/"+share, ""); rec.Code >= 400 {
		t.Fatalf("alice's share link after the delete = %d", rec.Code)
	}
	if rec := browse(t, x.f.h, "GET", "files."+webAppHost, "/download/"+share+"/"+view.Files[0].Slug, ""); rec.Code != http.StatusOK ||
		rec.Body.String() != "the plan" {
		t.Fatalf("alice's download link after the delete = %d %q", rec.Code, rec.Body)
	}

	var list struct {
		Users []userOut `json:"users"`
	}
	unmarshal(t, x.admin(t, "GET", "/api/users", ""), &list)
	for _, u := range list.Users {
		if u.Username != "alice" {
			continue
		}
		if len(u.Identities) != 1 || u.Identities[0].LastCheck != "deactivated" {
			t.Fatalf("alice in the Users list = %+v, want her identity's lastCheck deactivated", u.Identities)
		}
		return
	}
	t.Fatal("alice is not in the Users list")
}

// Revoking the SCIM token signs nobody out: each person the directory
// vouched for keeps every sign-in, as the browser and Authentik specs walk
// it (activated, set inactive and active again, signed in again, out of the
// pushed group), and each sign-in the login made is given an end counted
// from the revoke, the day the person's Account names to sign in again by:
// a kept web session's LimitedWebFor, a device's LimitedDeviceFor.
func TestRevokingKeepsTheSignInsTheDirectoryVouchedFor(t *testing.T) {
	t.Parallel()
	x := newVendorFix(t, "authentik")
	groups := map[string]string{"g": authentikGroup}
	x.play(t, "authentik-initial", people(authentikAda, authentikDana), groups)
	x.matchAndActivate(t, 0)
	x.play(t, "authentik-deactivate", people(authentikDana), nil)
	x.wantSignedOut(t, "the deactivation")
	x.play(t, "authentik-reactivate", people(authentikDana), nil)
	again := x.signIn(t, authentikDana)
	x.play(t, "authentik-member-remove", people(authentikDana), groups)
	if s := x.session(t, again.session); s != http.StatusOK {
		t.Fatalf("dana's browser after she left the group = %d", s)
	}
	u, err := x.f.db.User("alice")
	if err != nil {
		t.Fatal(err)
	}
	for _, tok := range u.Tokens {
		if tok.RenewAt != nil {
			t.Fatalf("dana's %s sign-in ends %v while the directory is active", tok.Kind, tok.RenewAt)
		}
	}

	before := time.Now()
	if rec := x.admin(t, "DELETE", providerPath(x.id, "/scim-token"), withStepUpIn(t, "{}")); rec.Code != http.StatusOK {
		t.Fatalf("the revoke = %d %s", rec.Code, rec.Body)
	}
	after := time.Now()
	if s := x.session(t, again.session); s != http.StatusOK {
		t.Fatalf("dana's browser after the revoke = %d, want 200", s)
	}
	for _, path := range []string{"/api/me", "/api/me/tokens"} {
		if rec := x.f.req(t, "GET", path, again.session, ""); rec.Code != http.StatusOK {
			t.Fatalf("dana's browser reading %s after the revoke = %d %s", path, rec.Code, rec.Body)
		}
	}
	if d := meCode(t, x.f, testToken); d != http.StatusOK {
		t.Fatalf("the administrator after the revoke = %d", d)
	}
	if u, err = x.f.db.User("alice"); err != nil {
		t.Fatal(err)
	}
	web := false
	for _, tok := range u.Tokens {
		if tok.SHA256 != metadb.WebSessionHash(again.session) {
			continue
		}
		web = true
		if tok.RenewAt == nil || tok.RenewAt.Before(before.Add(metadb.LimitedWebFor).Truncate(time.Second)) ||
			tok.RenewAt.After(after.Add(metadb.LimitedWebFor)) {
			t.Fatalf("dana's browser after the revoke ends %v, want %v after the revoke", tok.RenewAt, metadb.LimitedWebFor)
		}
	}
	if !web {
		t.Fatal("dana's browser session is gone after the revoke")
	}
}
