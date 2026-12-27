package api

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"hyperdrop/server/internal/metadb"
	"hyperdrop/server/internal/scim"
	"hyperdrop/server/internal/scim/scimtest"
)

// scimAddr is the address a SCIM fixture's requests come from.
const scimAddr = "192.0.2.10:4000"

// scimFix is a handler with a microsoft company login whose directory holds
// a SCIM token (its directory connecting), the endpoint's clock a test
// moves, a rate no test reaches, and the store wrapped to count the calls
// naming each id.
type scimFix struct {
	h     http.Handler
	hd    *handler
	db    *metadb.DB
	host  string
	id    string
	token string
	clock *auditClock
	store *countingSCIMStore
}

// newSCIMFix is scimFixOn over a web fixture with the origin split live.
func newSCIMFix(t *testing.T) *scimFix {
	t.Helper()
	f := newWebFixture(t, true)
	return scimFixOn(t, f.h, f.hd, f.db, f.host())
}

// scimFixOn builds the fixture's login, token, clock and store on the
// handler hd (served as h) over db, its requests sent to host.
func scimFixOn(t *testing.T, h http.Handler, hd *handler, db *metadb.DB, host string) *scimFix {
	t.Helper()
	p, err := db.CreateLoginProvider("microsoft", 1<<30, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	clock := &auditClock{t: time.Now()}
	hd.scimClock = clock.now
	// A test sends many requests at one instant of its clock; TestTheRate
	// holds the server's own rate.
	hd.scimRate = newTokenLimiter(1e6, 1e6*3600)
	store := &countingSCIMStore{scimStore: db, ids: map[string]int{}}
	hd.scimStore = store
	x := &scimFix{h: h, hd: hd, db: db, host: host, id: p.ID, clock: clock, store: store}
	x.token = x.mint(t)
	return x
}

// newSCIMToken is a token in the shape the server mints.
func newSCIMToken(t *testing.T) string {
	t.Helper()
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return scimTokenPrefix + base64.RawURLEncoding.EncodeToString(b)
}

// mint stores a new token for the login as a mint does (its hash, and the
// lockout's SCIM keys forgotten) and answers it.
func (x *scimFix) mint(t *testing.T) string {
	t.Helper()
	tok := newSCIMToken(t)
	if err := x.db.SetSCIMToken(x.id, scimTokenHash(tok), time.Now()); err != nil {
		t.Fatal(err)
	}
	x.hd.limits.login.forgetPrefix(scimGuessPrefix)
	return tok
}

// active takes the login's directory to active.
func (x *scimFix) active(t *testing.T) {
	t.Helper()
	if err := x.db.SetDirectoryState(x.id, metadb.DirectoryActive, time.Now()); err != nil {
		t.Fatal(err)
	}
}

// req sends method path with body as a provider does: on the app host,
// from scimAddr, with the fixture's token as a bearer token; edit changes
// the request before it is served.
func (x *scimFix) req(t *testing.T, method, path, body string, edit ...func(*http.Request)) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	r.Host = x.host
	r.RemoteAddr = scimAddr
	r.Header.Set("Authorization", "Bearer "+x.token)
	r.Header.Set("User-Agent", "Okta SCIM Client 1.0.0")
	if body != "" {
		r.Header.Set("Content-Type", "application/scim+json")
	}
	for _, e := range edit {
		e(r)
	}
	rec := httptest.NewRecorder()
	x.h.ServeHTTP(rec, r)
	return rec
}

// authorization sets the request's Authorization value, none when v is "".
func authorization(v string) func(*http.Request) {
	return func(r *http.Request) {
		if v == "" {
			r.Header.Del("Authorization")
			return
		}
		r.Header.Set("Authorization", v)
	}
}

// fromAddress sends the request from addr.
func fromAddress(addr string) func(*http.Request) {
	return func(r *http.Request) { r.RemoteAddr = addr }
}

// scimJSON decodes rec's body.
func scimJSON(t *testing.T, rec *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("%d %q: %v", rec.Code, rec.Body, err)
	}
	return out
}

// wantSCIM fails unless rec answered status with SCIM's media type and
// Cache-Control: no-store, and answers its body (nil for a 204).
func wantSCIM(t *testing.T, what string, rec *httptest.ResponseRecorder, status int) map[string]any {
	t.Helper()
	if rec.Code != status {
		t.Fatalf("%s = %d %s, want %d", what, rec.Code, rec.Body, status)
	}
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("%s: Cache-Control %q", what, got)
	}
	if status == http.StatusNoContent {
		return nil
	}
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/scim+json") {
		t.Errorf("%s: Content-Type %q", what, ct)
	}
	return scimJSON(t, rec)
}

// wantSCIMError fails unless rec is a refusal in SCIM's shape with status
// and scimType ("" for none).
func wantSCIMError(t *testing.T, what string, rec *httptest.ResponseRecorder, status int, scimType string) {
	t.Helper()
	body := wantSCIM(t, what, rec, status)
	schemas, _ := body["schemas"].([]any)
	if len(schemas) != 1 || schemas[0] != scim.SchemaError || body["status"] != strconv.Itoa(status) {
		t.Errorf("%s: not SCIM's error shape: %v", what, body)
	}
	if got, _ := body["scimType"].(string); got != scimType {
		t.Errorf("%s: scimType %q, want %q", what, got, scimType)
	}
	if d, _ := body["detail"].(string); d == "" {
		t.Errorf("%s: no detail", what)
	}
}

// userBody is a POST /Users body.
func userBody(userName, externalID, displayName string, active bool) string {
	b, _ := json.Marshal(map[string]any{
		"schemas": []string{scim.SchemaUser}, "userName": userName, "externalId": externalID,
		"displayName": displayName, "active": active,
		"emails": []map[string]any{{"value": userName, "type": "work", "primary": true}},
	})
	return string(b)
}

// groupBody is a POST or PUT /Groups body with members.
func groupBody(displayName string, members ...string) string {
	list := []map[string]string{}
	for _, m := range members {
		list = append(list, map[string]string{"value": m})
	}
	b, _ := json.Marshal(map[string]any{"schemas": []string{scim.SchemaGroup}, "displayName": displayName, "members": list})
	return string(b)
}

// patchBody is a PATCH body of one operation.
func patchBody(op, path string, value any) string {
	o := map[string]any{"op": op}
	if path != "" {
		o["path"] = path
	}
	if value != nil {
		o["value"] = value
	}
	b, _ := json.Marshal(map[string]any{"schemas": []string{scim.SchemaPatchOp}, "Operations": []any{o}})
	return string(b)
}

// filterPath is the list path of resource with filter, escaped.
func filterPath(resource, filter string) string {
	return "/scim/v2/" + resource + "?filter=" + url.QueryEscape(filter)
}

// countingSCIMStore is the store, counting the calls that name a SCIM id
// by that id.
type countingSCIMStore struct {
	scimStore
	mu  sync.Mutex
	ids map[string]int
}

func (c *countingSCIMStore) saw(id string) {
	c.mu.Lock()
	c.ids[id]++
	c.mu.Unlock()
}

// named is how many calls named id.
func (c *countingSCIMStore) named(id string) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.ids[id]
}

func (c *countingSCIMStore) SCIMUser(providerID, id string) (metadb.SCIMUser, error) {
	c.saw(id)
	return c.scimStore.SCIMUser(providerID, id)
}

func (c *countingSCIMStore) SCIMUpdateUser(providerID, id string, change func(*metadb.SCIMUserInput) error, now time.Time, held metadb.SCIMHeld) (metadb.SCIMUser, metadb.SCIMEffect, error) {
	c.saw(id)
	return c.scimStore.SCIMUpdateUser(providerID, id, change, now, held)
}

func (c *countingSCIMStore) SCIMDeleteUser(providerID, id string, now time.Time, held metadb.SCIMHeld) (metadb.SCIMEffect, error) {
	c.saw(id)
	return c.scimStore.SCIMDeleteUser(providerID, id, now, held)
}

func (c *countingSCIMStore) SCIMGroup(providerID, id string, members bool) (metadb.SCIMGroup, error) {
	c.saw(id)
	return c.scimStore.SCIMGroup(providerID, id, members)
}

func (c *countingSCIMStore) SCIMUpdateGroup(providerID, id string, change func(*metadb.SCIMGroupInput) error, now time.Time, held metadb.SCIMHeld) (metadb.SCIMGroup, metadb.SCIMEffect, error) {
	c.saw(id)
	return c.scimStore.SCIMUpdateGroup(providerID, id, change, now, held)
}

func (c *countingSCIMStore) SCIMPatchGroupMembers(providerID, id string, p scim.MemberPatch, members bool, now time.Time, held metadb.SCIMHeld) (metadb.SCIMGroup, metadb.SCIMEffect, error) {
	c.saw(id)
	return c.scimStore.SCIMPatchGroupMembers(providerID, id, p, members, now, held)
}

func (c *countingSCIMStore) SCIMDeleteGroup(providerID, id string, now time.Time, held metadb.SCIMHeld) (metadb.SCIMEffect, error) {
	c.saw(id)
	return c.scimStore.SCIMDeleteGroup(providerID, id, now, held)
}

func (c *countingSCIMStore) SCIMTokenHolder() (string, string, error) {
	c.saw("holder")
	return c.scimStore.SCIMTokenHolder()
}

// users is how many users the login holds.
func (x *scimFix) users(t *testing.T) int {
	t.Helper()
	_, total, err := x.db.SCIMUsers(x.id, metadb.SCIMFilter{}, 1, 0)
	if err != nil {
		t.Fatal(err)
	}
	return total
}

// create makes a user through the endpoint and answers its id.
func (x *scimFix) create(t *testing.T, userName, externalID string) string {
	t.Helper()
	body := wantSCIM(t, "create "+userName, x.req(t, "POST", "/scim/v2/Users", userBody(userName, externalID, "", true)), 201)
	id, _ := body["id"].(string)
	if !scim.ValidID(id) {
		t.Fatalf("created id %q", id)
	}
	return id
}

// matchBy sets the attribute the fixture's login matches people by, as
// adopting details carrying it does. The match changes only while no SCIM
// token is set, so the token is revoked first and a new one minted after.
func (x *scimFix) matchBy(t *testing.T, match string) {
	t.Helper()
	if err := x.db.RevokeSCIMToken(x.id, time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := x.db.SavePendingCredentials(x.id, metadb.PendingCredentials{ClientID: "client", ClientSecret: "secret",
		Issuer: "https://login.example.com/tenant/v2.0", Label: providerLabel, Settings: metadb.ProviderSettings{SCIMMatch: match},
		Tenants: []metadb.LoginTenant{{ID: "tenant", Label: providerLabel}}}); err != nil {
		t.Fatal(err)
	}
	pc, err := x.db.PendingCredentials(x.id)
	if err != nil {
		t.Fatal(err)
	}
	if err := x.db.AdoptPendingCredentials(x.id, metadb.Adoption{Proven: pc}, time.Now()); err != nil {
		t.Fatal(err)
	}
	x.token = x.mint(t)
}

// A bad externalId (a control character, the wrong type, past its bound)
// refuses a create, PUT or PATCH where the externalId is what the login
// matches people by; where it matches them by the userName the externalId
// is dropped as if not sent, the stored one kept, and the rest of the
// request applies.
func TestABadExternalIDIsRefusedOnlyWhereItIsTheMatch(t *testing.T) {
	t.Parallel()
	badCreate := `{"schemas":["` + scim.SchemaUser + `"],"userName":"kim@example.com","externalId":"k\u0009m"}`
	badPut := `{"schemas":["` + scim.SchemaUser + `"],"userName":"Ann@Example.com","externalId":5,"displayName":"Ann Put"}`
	badPatch := patchBody("replace", "", map[string]any{"externalId": strings.Repeat("x", scim.MaxString+1), "displayName": "Ann Patch"})
	for _, match := range []string{metadb.SCIMMatchExternalID, metadb.SCIMMatchUserName} {
		x := newSCIMFix(t)
		x.matchBy(t, match)
		id := x.create(t, "Ann@Example.com", "s-ann")
		if match == metadb.SCIMMatchExternalID {
			wantSCIMError(t, match+" create", x.req(t, "POST", "/scim/v2/Users", badCreate), 400, "invalidValue")
			wantSCIMError(t, match+" put", x.req(t, "PUT", "/scim/v2/Users/"+id, badPut), 400, "invalidValue")
			wantSCIMError(t, match+" patch", x.req(t, "PATCH", "/scim/v2/Users/"+id, badPatch), 400, "invalidValue")
			if got := wantSCIM(t, "get", x.req(t, "GET", "/scim/v2/Users/"+id, ""), 200); got["displayName"] != nil {
				t.Fatalf("%s: a refused write changed %v", match, got)
			}
			continue
		}
		if got := wantSCIM(t, match+" create", x.req(t, "POST", "/scim/v2/Users", badCreate), 201); got["externalId"] != nil {
			t.Fatalf("%s: the create kept the bad externalId: %v", match, got)
		}
		if got := wantSCIM(t, match+" put", x.req(t, "PUT", "/scim/v2/Users/"+id, badPut), 200); got["displayName"] != "Ann Put" ||
			got["externalId"] != "s-ann" {
			t.Fatalf("%s: the put = %v", match, got)
		}
		if got := wantSCIM(t, match+" patch", x.req(t, "PATCH", "/scim/v2/Users/"+id, badPatch), 200); got["displayName"] != "Ann Patch" ||
			got["externalId"] != "s-ann" {
			t.Fatalf("%s: the patch = %v", match, got)
		}
	}
}

func TestUsersRoutes(t *testing.T) {
	t.Parallel()
	x := newSCIMFix(t)
	rec := x.req(t, "POST", "/scim/v2/Users", userBody("Ann@Example.com", "s-ann", "Ann Smith", true))
	created := wantSCIM(t, "create", rec, 201)
	id, _ := created["id"].(string)
	base := "https://" + x.host + "/scim/v2"
	if loc := rec.Header().Get("Location"); loc != base+"/Users/"+id || !scim.ValidID(id) {
		t.Fatalf("Location %q for id %q", loc, id)
	}
	if created["userName"] != "Ann@Example.com" || created["externalId"] != "s-ann" || created["active"] != true {
		t.Fatalf("created %v", created)
	}
	if meta, _ := created["meta"].(map[string]any); meta["location"] != base+"/Users/"+id {
		t.Fatalf("meta %v", created["meta"])
	}

	got := wantSCIM(t, "get", x.req(t, "GET", "/scim/v2/Users/"+id, ""), 200)
	if got["id"] != id || got["displayName"] != "Ann Smith" {
		t.Fatalf("get %v", got)
	}

	list := wantSCIM(t, "filter userName", x.req(t, "GET", filterPath("Users", `userName eq "ann@example.COM"`), ""), 200)
	if list["totalResults"] != float64(1) || list["startIndex"] != float64(1) || list["itemsPerPage"] != float64(1) {
		t.Fatalf("filter userName: %v", list)
	}
	if res, _ := list["Resources"].([]any); len(res) != 1 || res[0].(map[string]any)["id"] != id {
		t.Fatalf("filter userName resources: %v", list)
	}
	empty := wantSCIM(t, "filter externalId", x.req(t, "GET", filterPath("Users", `externalId eq "missing"`), ""), 200)
	if schemas, _ := empty["schemas"].([]any); empty["totalResults"] != float64(0) || len(schemas) != 1 || schemas[0] != scim.SchemaList {
		t.Fatalf("an empty list: %v", empty)
	}
	if res, ok := empty["Resources"].([]any); !ok || len(res) != 0 {
		t.Fatalf("an empty list's Resources: %v", empty)
	}
	wantSCIMError(t, "filter co", x.req(t, "GET", filterPath("Users", `userName co "a"`), ""), 400, "invalidFilter")
	wantSCIMError(t, "count not a number", x.req(t, "GET", "/scim/v2/Users?count=x", ""), 400, "invalidValue")

	put := wantSCIM(t, "put", x.req(t, "PUT", "/scim/v2/Users/"+id, userBody("Ann@Example.com", "s-ann", "Ann Jones", true)), 200)
	if put["displayName"] != "Ann Jones" {
		t.Fatalf("put %v", put)
	}
	// A PUT leaving an attribute out keeps it.
	put = wantSCIM(t, "put without displayName", x.req(t, "PUT", "/scim/v2/Users/"+id,
		`{"schemas":["`+scim.SchemaUser+`"],"userName":"Ann@Example.com","active":true}`), 200)
	if put["displayName"] != "Ann Jones" || put["externalId"] != "s-ann" {
		t.Fatalf("put without displayName %v", put)
	}
	patched := wantSCIM(t, "patch", x.req(t, "PATCH", "/scim/v2/Users/"+id, patchBody("replace", "", map[string]any{"active": "False"})), 200)
	if patched["active"] != false {
		t.Fatalf("patch %v", patched)
	}
	wantSCIMError(t, "patch op", x.req(t, "PATCH", "/scim/v2/Users/"+id, patchBody("move", "active", false)), 400, "invalidSyntax")

	wantSCIMError(t, "a second create", x.req(t, "POST", "/scim/v2/Users", userBody("ann@example.com", "s-other", "", true)), 409, "uniqueness")
	wantSCIMError(t, "a create of a held externalId", x.req(t, "POST", "/scim/v2/Users", userBody("other@example.com", "s-ann", "", true)), 409, "uniqueness")
	wantSCIMError(t, "a create without userName", x.req(t, "POST", "/scim/v2/Users", `{"externalId":"x"}`), 400, "invalidValue")

	wantSCIM(t, "delete", x.req(t, "DELETE", "/scim/v2/Users/"+id, ""), 204)
	wantSCIMError(t, "get after delete", x.req(t, "GET", "/scim/v2/Users/"+id, ""), 404, "")
	wantSCIMError(t, "delete again", x.req(t, "DELETE", "/scim/v2/Users/"+id, ""), 404, "")
}

func TestGroupsRoutes(t *testing.T) {
	t.Parallel()
	x := newSCIMFix(t)
	ann, bob := x.create(t, "ann@example.com", "s-ann"), x.create(t, "bob@example.com", "s-bob")

	rec := x.req(t, "POST", "/scim/v2/Groups", groupBody("Design", ann))
	g := wantSCIM(t, "create", rec, 201)
	id, _ := g["id"].(string)
	if rec.Header().Get("Location") != "https://"+x.host+"/scim/v2/Groups/"+id || !scim.ValidID(id) {
		t.Fatalf("Location %q", rec.Header().Get("Location"))
	}
	members := func(body map[string]any) []string {
		var out []string
		list, _ := body["members"].([]any)
		for _, m := range list {
			out = append(out, m.(map[string]any)["value"].(string))
		}
		slices.Sort(out)
		return out
	}
	if !slices.Equal(members(g), []string{ann}) {
		t.Fatalf("created %v", g)
	}
	got := wantSCIM(t, "get", x.req(t, "GET", "/scim/v2/Groups/"+id, ""), 200)
	if !slices.Equal(members(got), []string{ann}) || got["displayName"] != "Design" {
		t.Fatalf("get %v", got)
	}
	got = wantSCIM(t, "get without members", x.req(t, "GET", "/scim/v2/Groups/"+id+"?excludedAttributes=members", ""), 200)
	if _, ok := got["members"]; ok {
		t.Fatalf("excludedAttributes=members answered members: %v", got)
	}
	list := wantSCIM(t, "list without members", x.req(t, "GET", "/scim/v2/Groups?excludedAttributes=members", ""), 200)
	if res, _ := list["Resources"].([]any); len(res) != 1 {
		t.Fatalf("list %v", list)
	} else if _, ok := res[0].(map[string]any)["members"]; ok {
		t.Fatalf("a list excluding members answered them: %v", list)
	}

	patched := wantSCIM(t, "patch add", x.req(t, "PATCH", "/scim/v2/Groups/"+id,
		patchBody("add", "members", []map[string]string{{"value": bob}})), 200)
	want := []string{ann, bob}
	slices.Sort(want)
	if !slices.Equal(members(patched), want) {
		t.Fatalf("patch add %v", patched)
	}
	patched = wantSCIM(t, "patch remove", x.req(t, "PATCH", "/scim/v2/Groups/"+id,
		patchBody("remove", `members[value eq "`+ann+`"]`, nil)), 200)
	if !slices.Equal(members(patched), []string{bob}) {
		t.Fatalf("patch remove %v", patched)
	}
	put := wantSCIM(t, "put", x.req(t, "PUT", "/scim/v2/Groups/"+id, groupBody("Design Team", ann)), 200)
	if put["displayName"] != "Design Team" || !slices.Equal(members(put), []string{ann}) {
		t.Fatalf("put %v", put)
	}

	for _, f := range []string{`displayName eq "design TEAM"`, `id eq "` + id + `"`} {
		l := wantSCIM(t, f, x.req(t, "GET", filterPath("Groups", f), ""), 200)
		if res, _ := l["Resources"].([]any); l["totalResults"] != float64(1) || len(res) != 1 || res[0].(map[string]any)["id"] != id {
			t.Fatalf("%s: %v", f, l)
		}
	}
	wantSCIMError(t, "filter userName on groups", x.req(t, "GET", filterPath("Groups", `userName eq "a"`), ""), 400, "invalidFilter")
	wantSCIMError(t, "a second create", x.req(t, "POST", "/scim/v2/Groups", groupBody("design team")), 409, "uniqueness")

	wantSCIM(t, "delete", x.req(t, "DELETE", "/scim/v2/Groups/"+id, ""), 204)
	wantSCIMError(t, "get after delete", x.req(t, "GET", "/scim/v2/Groups/"+id, ""), 404, "")
}

// An id of another login's row, an id that is no UUIDv4, a path segment
// that walks and an id of 4 KiB are each 404, and a malformed one reaches
// no store call. A member value naming a group, another login's person or
// nobody is ignored.
func TestForeignAndMalformedIDsAre404(t *testing.T) {
	t.Parallel()
	f := newWebFixture(t, true)
	x := scimFixOn(t, f.h, f.hd, f.db, f.host())
	// A server holds one company login, so the second is built by hand.
	if _, err := groupsRaw(t, f.dir).Exec(`INSERT INTO login_providers(id, kind, label, issuer, default_quota_bytes,
		created_at) VALUES('other', 'okta', '', '', 0, 1)`); err != nil {
		t.Fatal(err)
	}
	other := metadb.LoginProvider{ID: "other"}
	theirs, _, err := x.db.SCIMCreateUser(other.ID, metadb.SCIMUserInput{UserName: "eve@example.com", ExternalID: "s-eve"}, time.Now(), metadb.AnySCIMToken)
	if err != nil {
		t.Fatal(err)
	}
	theirGroup, _, err := x.db.SCIMCreateGroup(other.ID, metadb.SCIMGroupInput{DisplayName: "Theirs", Members: []string{theirs.ID}}, time.Now(), metadb.AnySCIMToken)
	if err != nil {
		t.Fatal(err)
	}
	for _, res := range []struct{ path, id string }{{"Users", theirs.ID}, {"Groups", theirGroup.ID}} {
		for _, m := range []string{"GET", "PUT", "PATCH", "DELETE"} {
			body := ""
			switch {
			case m == "PUT" && res.path == "Users":
				body = userBody("eve@example.com", "s-eve", "Mallory", false)
			case m == "PUT":
				body = groupBody("Mine")
			case m == "PATCH":
				body = patchBody("replace", "displayName", "Mallory")
			}
			wantSCIMError(t, m+" another login's "+res.path, x.req(t, m, "/scim/v2/"+res.path+"/"+res.id, body), 404, "")
		}
	}
	if u, err := x.db.SCIMUser(other.ID, theirs.ID); err != nil || u.DisplayName != "" || !u.Active {
		t.Fatalf("the other login's person after the requests: %+v %v", u, err)
	}
	if g, err := x.db.SCIMGroup(other.ID, theirGroup.ID, true); err != nil || g.DisplayName != "Theirs" || len(g.Members) != 1 {
		t.Fatalf("the other login's group after the requests: %+v %v", g, err)
	}

	malformed := map[string]string{
		"a v1 UUID":          "c232ab00-9414-11ec-b3c8-9f68deced846",
		"an uppercase UUID":  strings.ToUpper("5c1e0f6a-1d2b-4c3d-8e4f-a5b6c7d8e9f0"),
		"a walking segment":  "..%2FGroups",
		"4 KiB":              strings.Repeat("a", 4096),
		"a UUID with a tail": "5c1e0f6a-1d2b-4c3d-8e4f-a5b6c7d8e9f0x",
	}
	for what, id := range malformed {
		for _, res := range []string{"Users", "Groups"} {
			for _, m := range []string{"GET", "PUT", "PATCH", "DELETE"} {
				body := ""
				if m == "PATCH" {
					body = patchBody("replace", "displayName", "x")
				} else if m == "PUT" {
					body = groupBody("x")
				}
				wantSCIMError(t, m+" "+res+" "+what, x.req(t, m, "/scim/v2/"+res+"/"+id, body), 404, "")
			}
		}
		decoded, _ := url.PathUnescape(id)
		if n := x.store.named(decoded) + x.store.named(id); n != 0 {
			t.Errorf("%s reached the store %d times", what, n)
		}
	}

	ann := x.create(t, "ann@example.com", "s-ann")
	design := wantSCIM(t, "a group", x.req(t, "POST", "/scim/v2/Groups", groupBody("Design")), 201)["id"].(string)
	g := wantSCIM(t, "a group of strangers", x.req(t, "POST", "/scim/v2/Groups",
		groupBody("Mixed", ann, design, theirs.ID, theirGroup.ID, "5c1e0f6a-1d2b-4c3d-8e4f-a5b6c7d8e9f0", "nobody")), 201)
	if list, _ := g["members"].([]any); len(list) != 1 || list[0].(map[string]any)["value"] != ann {
		t.Fatalf("members %v", g["members"])
	}
}

func TestDiscovery(t *testing.T) {
	t.Parallel()
	x := newSCIMFix(t)
	base := "https://" + x.host + "/scim/v2"
	for path, location := range map[string]string{
		"/scim/v2/ServiceProviderConfig": base + "/ServiceProviderConfig",
		"/scim/v2/ResourceTypes":         base + "/ResourceTypes/User",
		"/scim/v2/Schemas":               base + "/Schemas/" + scim.SchemaUser,
	} {
		wantSCIMError(t, path+" without the token", x.req(t, "GET", path, "", authorization("")), 401, "")
		b := wantSCIM(t, path, x.req(t, "GET", path, ""), 200)
		raw, _ := json.Marshal(b)
		if !strings.Contains(string(raw), `"location":"`+location+`"`) {
			t.Errorf("%s does not carry %s: %s", path, location, raw)
		}
	}
	if b := wantSCIM(t, "the user type", x.req(t, "GET", "/scim/v2/ResourceTypes/User", ""), 200); b["endpoint"] != "/Users" {
		t.Errorf("the user type: %v", b)
	}
	if b := wantSCIM(t, "the group schema", x.req(t, "GET", "/scim/v2/Schemas/"+scim.SchemaGroup, ""), 200); b["name"] != "Group" {
		t.Errorf("the group schema: %v", b)
	}
	wantSCIMError(t, "an unknown type", x.req(t, "GET", "/scim/v2/ResourceTypes/Device", ""), 404, "")
	wantSCIMError(t, "an unknown schema", x.req(t, "GET", "/scim/v2/Schemas/urn:x", ""), 404, "")
	wantSCIMError(t, "bulk", x.req(t, "POST", "/scim/v2/Bulk", `{"Operations":[]}`), 501, "")
	wantSCIMError(t, "me", x.req(t, "GET", "/scim/v2/Me", ""), 501, "")
	wantSCIMError(t, "an unknown path", x.req(t, "GET", "/scim/v2/Devices", ""), 404, "")
	wantSCIMError(t, "a PUT on the list", x.req(t, "PUT", "/scim/v2/Users", userBody("a@example.com", "a", "", true)), 404, "")
	wantSCIMError(t, "a POST on one user", x.req(t, "POST", "/scim/v2/Users/5c1e0f6a-1d2b-4c3d-8e4f-a5b6c7d8e9f0", "{}"), 404, "")
	wantSCIMError(t, "an unknown path without the token", x.req(t, "GET", "/scim/v2/Devices", "", authorization("")), 401, "")
}

// The endpoint keeps answering while the login is off.
func TestTheLoginOffStillAnswers(t *testing.T) {
	t.Parallel()
	x := newSCIMFix(t)
	if _, err := x.db.SetProviderEnabled(x.id, false, nil, time.Now()); err != nil {
		t.Fatal(err)
	}
	if p, err := x.db.LoginProvider(x.id); err != nil || p.Enabled {
		t.Fatalf("the login %+v %v", p, err)
	}
	x.create(t, "ann@example.com", "s-ann")
	wantSCIM(t, "a list", x.req(t, "GET", "/scim/v2/Users", ""), 200)
	if n := x.users(t); n != 1 {
		t.Fatalf("%d rows", n)
	}
}

// A request stamps the login's last SCIM request; another within the
// minute writes nothing.
func TestLastRequestAt(t *testing.T) {
	t.Parallel()
	x := newSCIMFix(t)
	last := func() *time.Time {
		p, err := x.db.LoginProvider(x.id)
		if err != nil {
			t.Fatal(err)
		}
		return p.SCIMLastRequestAt
	}
	if got := last(); got != nil {
		t.Fatalf("before any request: %v", got)
	}
	first := x.clock.now()
	wantSCIM(t, "a list", x.req(t, "GET", "/scim/v2/Users", ""), 200)
	if got := last(); got == nil || !got.Equal(first) {
		t.Fatalf("after a request: %v, want %v", got, first)
	}
	x.clock.add(30 * time.Second)
	wantSCIM(t, "a list", x.req(t, "GET", "/scim/v2/Users", ""), 200)
	if got := last(); got == nil || !got.Equal(first) {
		t.Fatalf("after a request within the minute: %v, want %v", got, first)
	}
	x.clock.add(31 * time.Second)
	wantSCIM(t, "a list", x.req(t, "GET", "/scim/v2/Users", ""), 200)
	if got := last(); got == nil || !got.Equal(x.clock.now()) {
		t.Fatalf("after a request past the minute: %v, want %v", got, x.clock.now())
	}
	// A refused request stamps nothing.
	x.clock.add(2 * time.Minute)
	wantSCIMError(t, "no token", x.req(t, "GET", "/scim/v2/Users", "", authorization("")), 401, "")
	if got := last(); got == nil || got.Equal(x.clock.now()) {
		t.Fatalf("a refused request stamped %v", got)
	}
}

// On the file origin the endpoint is not served: a GET is sent to the app
// origin, anything else refused.
func TestTheEndpointIsOnTheAppOriginOnly(t *testing.T) {
	t.Parallel()
	x := newSCIMFix(t)
	onFiles := func(r *http.Request) { r.Host = "files." + x.host }
	rec := x.req(t, "GET", "/scim/v2/Users", "", onFiles)
	if rec.Code != http.StatusPermanentRedirect || rec.Header().Get("Location") != "https://"+x.host+"/scim/v2/Users" {
		t.Fatalf("a GET on the file origin = %d %q", rec.Code, rec.Header().Get("Location"))
	}
	if rec := x.req(t, "POST", "/scim/v2/Users", userBody("a@example.com", "a", "", true), onFiles); rec.Code != http.StatusNotFound {
		t.Fatalf("a POST on the file origin = %d", rec.Code)
	}
	if n := x.users(t); n != 0 {
		t.Fatalf("%d rows", n)
	}
}

// handlerTransport serves a client's requests with h, on host, from addr.
type handlerTransport struct {
	h          http.Handler
	host, addr string
}

func (tr handlerTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	var body []byte
	if req.Body != nil {
		var err error
		if body, err = io.ReadAll(req.Body); err != nil {
			return nil, err
		}
	}
	r := httptest.NewRequest(req.Method, req.URL.String(), bytes.NewReader(body))
	r.Header = req.Header.Clone()
	r.Host = tr.host
	r.RemoteAddr = tr.addr
	rec := httptest.NewRecorder()
	tr.h.ServeHTTP(rec, r)
	return rec.Result(), nil
}

// client is a scimtest client of the fixture's endpoint.
func (x *scimFix) client(bare bool) *scimtest.Client {
	return &scimtest.Client{Base: "https://" + x.host + "/scim/v2", Token: x.token, BareToken: bare,
		HTTP: &http.Client{Transport: handlerTransport{h: x.h, host: x.host, addr: scimAddr}}}
}

var scimPeople = map[string]scimtest.Person{
	"a": {Name: "a", UserName: "ada@example.com", ExternalID: "5c1e0f6a-1d2b-4c3d-8e4f-a5b6c7d8e9f0",
		DisplayName: "Ada Lovelace", Email: "ada@example.com"},
	"b": {Name: "b", UserName: "brian.o'neil@example.com", ExternalID: "00ujl29u0le5T6Aj10h7",
		DisplayName: "Brian \"Bo\" O'Neil", Email: "brian@example.com"},
}

var scimGroupNames = map[string]string{"g": "Design & Research"}

// scenePrerequisite is the scene a vendor has played before the named one,
// so the people and groups it acts on exist.
func scenePrerequisite(name string) string {
	switch name {
	case "entra-test-connection", "entra-initial", "entra-duplicate-create",
		"okta-aiw-settings-save", "okta-aiw-initial", "okta-aiw-import", "authentik-initial":
		return ""
	}
	if strings.HasPrefix(name, "entra-") {
		return "entra-initial"
	}
	if strings.HasPrefix(name, "authentik-") {
		return "authentik-initial"
	}
	return "okta-aiw-initial"
}

// play replays the named scene against the fixture and fails on any step
// answered with a status the vendor does not expect.
func (x *scimFix) play(t *testing.T, name string, bare bool) scimtest.Result {
	t.Helper()
	s, err := scimtest.Load(name)
	if err != nil {
		t.Fatal(err)
	}
	r, err := x.client(bare).Play(context.Background(), s, scimPeople, scimGroupNames)
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	if len(r.Failed) > 0 {
		t.Fatalf("%s: failed steps %+v", name, r.Failed)
	}
	return r
}

// setAllActive sets every person of the login active or not.
func (x *scimFix) setAllActive(t *testing.T, active bool) {
	t.Helper()
	users, _, err := x.db.SCIMUsers(x.id, metadb.SCIMFilter{}, 1, scim.MaxCount)
	if err != nil {
		t.Fatal(err)
	}
	for _, u := range users {
		if _, _, err := x.db.SCIMUpdateUser(x.id, u.ID, func(in *metadb.SCIMUserInput) error {
			in.Active, in.Sent = &active, scim.AttrActive
			return nil
		}, time.Now(), metadb.AnySCIMToken); err != nil {
			t.Fatal(err)
		}
	}
}

// Every vendor scene, after the scene its vendor plays before it, is
// answered as the vendor's documents expect, okta-oin-deactivate with the
// token sent bare as Okta's Header mode sends it.
func TestEveryVendorScenePlaysAgainstTheEndpoint(t *testing.T) {
	t.Parallel()
	for _, name := range scimtest.Names() {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			x := newSCIMFix(t)
			if pre := scenePrerequisite(name); pre != "" {
				x.play(t, pre, false)
			}
			switch name {
			case "entra-enable", "okta-aiw-reactivate":
				x.setAllActive(t, false)
			case "okta-aiw-import":
				for i := range 150 {
					if _, _, err := x.db.SCIMCreateUser(x.id, metadb.SCIMUserInput{UserName: "user" + strconv.Itoa(i) + "@example.com"}, time.Now(), metadb.AnySCIMToken); err != nil {
						t.Fatal(err)
					}
				}
			}
			x.play(t, name, name == "okta-oin-deactivate")
			users, _, err := x.db.SCIMUsers(x.id, metadb.SCIMFilter{}, 1, scim.MaxCount)
			if err != nil {
				t.Fatal(err)
			}
			switch {
			case strings.Contains(name, "disable") || strings.Contains(name, "deactivate"):
				for _, u := range users {
					if u.Active {
						t.Errorf("%s left %s active", name, u.UserName)
					}
				}
			case name == "entra-enable" || name == "okta-aiw-reactivate":
				for _, u := range users {
					if !u.Active {
						t.Errorf("%s left %s inactive", name, u.UserName)
					}
				}
			case name == "entra-hard-delete" || name == "authentik-delete":
				if len(users) != 0 {
					t.Errorf("%s kept %d users", name, len(users))
				}
			}
		})
	}
}

// The email type a provider sends is kept and answered on every read, and
// a PUT that changes nothing else changes it with the address.
func TestTheEmailTypeIsKept(t *testing.T) {
	t.Parallel()
	x := newSCIMFix(t)
	body := strings.Replace(userBody("ann@example.com", "s-ann", "Ann", true), `"type":"work"`, `"type":"other"`, 1)
	created := wantSCIM(t, "the create", x.req(t, "POST", "/scim/v2/Users", body), 201)
	id, _ := created["id"].(string)
	emailType := func(what string, u map[string]any) any {
		t.Helper()
		emails, _ := u["emails"].([]any)
		if len(emails) != 1 {
			t.Fatalf("%s: emails %v", what, u["emails"])
		}
		return emails[0].(map[string]any)["type"]
	}
	if got := emailType("the create's answer", created); got != "other" {
		t.Fatalf("the create answered type %v", got)
	}
	if got := emailType("the read", wantSCIM(t, "the read", x.req(t, "GET", "/scim/v2/Users/"+id, ""), 200)); got != "other" {
		t.Fatalf("the read answered type %v", got)
	}
	list := wantSCIM(t, "the list", x.req(t, "GET", "/scim/v2/Users", ""), 200)
	if got := emailType("the list", list["Resources"].([]any)[0].(map[string]any)); got != "other" {
		t.Fatalf("the list answered type %v", got)
	}
	put := wantSCIM(t, "the put", x.req(t, "PUT", "/scim/v2/Users/"+id, userBody("ann@example.com", "s-ann", "Ann", true)), 200)
	if got := emailType("the put", put); got != "work" {
		t.Fatalf("the put answered type %v", got)
	}
}
