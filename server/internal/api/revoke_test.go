package api

import (
	"net/http"
	"strings"
	"testing"

	"hyperdrop/server/internal/metadb"
)

type revokedView struct {
	ID            string `json:"id"`
	SourceMissing bool   `json:"sourceMissing"`
	Files         []struct {
		Path string `json:"path"`
		Slug string `json:"slug"`
	} `json:"files"`
	Linked map[string]struct {
		Revoked *struct {
			At    string `json:"at"`
			Files *int   `json:"files"`
		} `json:"revoked"`
	} `json:"linked"`
}

// A non-admin with the given allowlist, signed in.
func grantedUser(t *testing.T, h http.Handler, name string, roots ...string) string {
	t.Helper()
	body := `{"username":"` + name + `","password":"pw-` + name + `-secret","quotaBytes":0,"sourceRoots":["` +
		strings.Join(roots, `","`) + `"]}`
	if len(roots) == 0 {
		body = `{"username":"` + name + `","password":"pw-` + name + `-secret","quotaBytes":0}`
	}
	if rec := doReq(t, h, "POST", "/api/users", testToken, body); rec.Code != 201 {
		t.Fatalf("create %s: %d %s", name, rec.Code, rec.Body)
	}
	token, code := login(t, h, name, "pw-"+name+"-secret")
	if code != 200 {
		t.Fatalf("login %s: %d", name, code)
	}
	return token
}

func slugOf(t *testing.T, v revokedView, path string) string {
	t.Helper()
	for _, f := range v.Files {
		if f.Path == path {
			return f.Slug
		}
	}
	t.Fatalf("no %s in %+v", path, v.Files)
	return ""
}

func TestRevokingAFolderUnpublishesItsEntriesAndRestoringBringsTheLinksBack(t *testing.T) {
	h, _, _ := linkedTestAPI(t)
	bob := grantedUser(t, h, "bob", "photo/2024")
	var made revokedView
	unmarshal(t, doReq(t, h, "POST", "/api/drops", bob, `{"source":"photo/2024","name":"trip"}`), &made)
	slugA := slugOf(t, made, "a.jpg")
	if rec := doReq(t, h, "GET", "/download/"+made.ID+"/"+slugA, "", ""); rec.Code != 200 {
		t.Fatalf("download before: %d", rec.Code)
	}

	rec := doReq(t, h, "PATCH", "/api/users/bob", testToken, `{"sourceRoots":[]}`)
	if rec.Code != 409 || !strings.Contains(rec.Body.String(), `"code":"revokes-drops"`) ||
		!strings.Contains(rec.Body.String(), `"source":"photo/2024"`) || !strings.Contains(rec.Body.String(), `"files":2`) {
		t.Fatalf("unconfirmed narrowing: %d %s", rec.Code, rec.Body)
	}
	after := doReq(t, h, "GET", "/download/"+made.ID+"/"+slugA, "", "")
	if after.Code != 200 {
		t.Fatalf("a refused edit changed the drop: %d", after.Code)
	}

	rec = doReq(t, h, "PATCH", "/api/users/bob", testToken, `{"sourceRoots":[],"confirmRevoke":true}`)
	if rec.Code != 200 {
		t.Fatalf("confirmed narrowing: %d %s", rec.Code, rec.Body)
	}
	var revoked revokedView
	unmarshal(t, doReq(t, h, "GET", "/api/drops/"+made.ID, bob, ""), &revoked)
	if len(revoked.Files) != 0 || !revoked.SourceMissing {
		t.Fatalf("revoked drop = %+v, want no files and sourceMissing", revoked)
	}
	st := revoked.Linked["photo/2024"].Revoked
	if st == nil || st.At == "" || st.Files == nil || *st.Files != 2 {
		t.Fatalf("linked state = %+v", revoked.Linked)
	}
	// The whole drop is unavailable: the public page says so and serves no bytes.
	rec = doReq(t, h, "GET", "/download/"+made.ID+"/"+slugA, "", "")
	if rec.Body.String() == "AAAA" || !(rec.Code == 404 || strings.Contains(rec.Body.String(), "not available on this server")) {
		t.Fatalf("revoked bytes served: %d %q", rec.Code, rec.Body.String())
	}
	if rec := doReq(t, h, "GET", "/download/"+made.ID+"/"+slugA, bob, ""); rec.Code != 404 {
		t.Fatalf("owner bearer fetch of a revoked entry: %d, want 404", rec.Code)
	}

	rec = doReq(t, h, "PATCH", "/api/users/bob", testToken, `{"sourceRoots":["photo"]}`)
	if rec.Code != 200 {
		t.Fatalf("widening asks nothing: %d %s", rec.Code, rec.Body)
	}
	var restored revokedView
	unmarshal(t, doReq(t, h, "GET", "/api/drops/"+made.ID, bob, ""), &restored)
	if len(restored.Linked) != 0 || slugOf(t, restored, "a.jpg") != slugA {
		t.Fatalf("restore = %+v, want the same slug back", restored)
	}
	if rec := doReq(t, h, "GET", "/download/"+made.ID+"/"+slugA, "", ""); rec.Code != 200 {
		t.Fatalf("download after restore: %d", rec.Code)
	}
}

func TestARevokedSourceLeavesTheOtherSourcesLinksAlone(t *testing.T) {
	h, _, _ := linkedTestAPI(t)
	bob := grantedUser(t, h, "bob", "photo/2024", "public-drop")
	var made revokedView
	unmarshal(t, doReq(t, h, "POST", "/api/drops", bob, `{"sources":["photo/2024","public-drop"],"name":"two"}`), &made)
	slugA := slugOf(t, made, "2024/a.jpg")
	slugIndex := slugOf(t, made, "public-drop/index.html")
	if rec := doReq(t, h, "PATCH", "/api/users/bob", testToken, `{"sourceRoots":["public-drop"],"confirmRevoke":true}`); rec.Code != 200 {
		t.Fatalf("narrow: %d %s", rec.Code, rec.Body)
	}
	if rec := doReq(t, h, "GET", "/download/"+made.ID+"/"+slugA, "", ""); rec.Code != 404 {
		t.Fatalf("revoked entry: %d, want 404", rec.Code)
	}
	if rec := doReq(t, h, "GET", "/download/"+made.ID+"/"+slugIndex, "", ""); rec.Code != 200 {
		t.Fatalf("the other source's link: %d, want 200 under the same prefixed slug", rec.Code)
	}
	var after revokedView
	unmarshal(t, doReq(t, h, "GET", "/api/drops/"+made.ID, bob, ""), &after)
	if slugOf(t, after, "public-drop/index.html") != slugIndex {
		t.Fatal("the surviving source was re-keyed")
	}
}

func TestDemotionRevokesAndPromotionRestores(t *testing.T) {
	h, _, _ := linkedTestAPI(t)
	if rec := doReq(t, h, "POST", "/api/users", testToken,
		`{"username":"carol","password":"pw-carol-secret","role":"admin"}`); rec.Code != 201 {
		t.Fatalf("create: %d %s", rec.Code, rec.Body)
	}
	carol, _ := login(t, h, "carol", "pw-carol-secret")
	var made revokedView
	unmarshal(t, doReq(t, h, "POST", "/api/drops", carol, `{"source":"photo/2024"}`), &made)
	if rec := doReq(t, h, "PATCH", "/api/users/carol", testToken, `{"role":"user"}`); rec.Code != 409 {
		t.Fatalf("demotion without confirmation: %d", rec.Code)
	}
	if rec := doReq(t, h, "PATCH", "/api/users/carol", testToken, `{"role":"user","confirmRevoke":true}`); rec.Code != 200 {
		t.Fatalf("demotion: %d %s", rec.Code, rec.Body)
	}
	var revoked revokedView
	unmarshal(t, doReq(t, h, "GET", "/api/drops/"+made.ID, carol, ""), &revoked)
	if revoked.Linked["photo/2024"].Revoked == nil {
		t.Fatalf("demoted admin's drop = %+v", revoked)
	}
	if rec := doReq(t, h, "PATCH", "/api/users/carol", testToken, `{"role":"admin"}`); rec.Code != 200 {
		t.Fatalf("promotion: %d %s", rec.Code, rec.Body)
	}
	var restored revokedView
	unmarshal(t, doReq(t, h, "GET", "/api/drops/"+made.ID, carol, ""), &restored)
	if len(restored.Linked) != 0 || len(restored.Files) != 2 {
		t.Fatalf("promotion did not restore: %+v", restored)
	}
}

func TestAMissingRootDoesNotRevoke(t *testing.T) {
	// A handler with NO roots at all stands in for a NAS whose volume is
	// unmounted this minute: an unrelated edit must not revoke a thing.
	h, hd := newTestAPIParts(t)
	if rec := doReq(t, h, "POST", "/api/users", testToken,
		`{"username":"bob","password":"pw-bob-secret","quotaBytes":0,"sourceRoots":["photo/2024"]}`); rec.Code != 201 {
		t.Fatalf("create: %d %s", rec.Code, rec.Body)
	}
	d, err := hd.db.CreateDrop(metadb.CreateOptions{Owner: "bob", Sources: []string{"photo/2024"}})
	if err != nil {
		t.Fatal(err)
	}
	bob, code := login(t, h, "bob", "pw-bob-secret")
	if code != 200 {
		t.Fatalf("login bob: %d", code)
	}
	// The list is SENT, so the revoke verdict runs, against a server with no
	// roots at all.
	rec := doReq(t, h, "PATCH", "/api/users/bob", testToken, `{"sourceRoots":["photo/2024"]}`)
	if rec.Code != 200 {
		t.Fatalf("an edit that keeps the list: %d %s", rec.Code, rec.Body)
	}
	var v revokedView
	unmarshal(t, doReq(t, h, "GET", "/api/drops/"+d.ID, bob, ""), &v)
	if len(v.Linked) != 0 {
		t.Fatalf("linked = %+v, want empty on a rootless server", v.Linked)
	}
}

func TestAHiddenGrantIsRefused(t *testing.T) {
	h := newTestAPI(t)
	rec := doReq(t, h, "POST", "/api/users", testToken,
		`{"username":"bob","quotaBytes":0,"sourceRoots":["photo/#recycle"]}`)
	if rec.Code != 400 || !strings.Contains(rec.Body.String(), "bad-source") {
		t.Fatalf("hidden grant: %d %s", rec.Code, rec.Body)
	}
}

func TestAnAdminSeesAndTouchesOnlyTheirOwnDrops(t *testing.T) {
	h, _, _ := linkedTestAPI(t)
	bob := grantedUser(t, h, "bob", "photo/2024")
	var made revokedView
	unmarshal(t, doReq(t, h, "POST", "/api/drops", bob, `{"source":"photo/2024","name":"bobs"}`), &made)
	var list struct {
		Drops []struct {
			ID    string  `json:"id"`
			Owner *string `json:"owner"`
		} `json:"drops"`
	}
	listRec := doReq(t, h, "GET", "/api/drops", testToken, "")
	if listRec.Code != 200 {
		t.Fatalf("admin list = %d %s, want 200", listRec.Code, listRec.Body)
	}
	unmarshal(t, listRec, &list)
	for _, d := range list.Drops {
		if d.ID == made.ID {
			t.Fatal("the admin's list holds another account's drop")
		}
		if d.Owner != nil {
			t.Fatal("owner travels on a drop view")
		}
	}
	for _, probe := range []struct{ method, path, body string }{
		{"GET", "/api/drops/" + made.ID, ""},
		{"PATCH", "/api/drops/" + made.ID, `{"name":"taken"}`},
		{"DELETE", "/api/drops/" + made.ID, ""},
	} {
		if rec := doReq(t, h, probe.method, probe.path, testToken, probe.body); rec.Code != 404 {
			t.Fatalf("%s %s as admin = %d, want 404", probe.method, probe.path, rec.Code)
		}
	}
	var changes struct {
		Changes []struct {
			Drop *struct{ ID string } `json:"drop"`
		} `json:"changes"`
	}
	changesRec := doReq(t, h, "GET", "/api/drops/changes?since=0", testToken, "")
	if changesRec.Code != 200 {
		t.Fatalf("admin changes = %d %s, want 200", changesRec.Code, changesRec.Body)
	}
	unmarshal(t, changesRec, &changes)
	for _, c := range changes.Changes {
		if c.Drop != nil && c.Drop.ID == made.ID {
			t.Fatal("the admin's change feed carries another account's drop")
		}
	}
}

// A bearer proves ownership of the drop it belongs to, never another
// account's: putting the admin bypass back into bearerOwns would pass every
// other suite, so this drives it directly against both gates it used to
// cross, with the owner's own bearer as the control that the fixture is
// otherwise reachable.
func TestAnAdminsBearerUnlocksNoOtherAccountsDownload(t *testing.T) {
	h, um, _ := newMultiUserAPI(t)
	bob := seedUser(t, um, "bob")

	var protected revokedView
	unmarshal(t, doReq(t, h, "POST", "/api/drops", bob, `{"name":"p","password":"hunter2"}`), &protected)
	if rec := doReq(t, h, "PUT", "/api/drops/"+protected.ID+"/files/a.txt", bob, "secret"); rec.Code != 201 {
		t.Fatalf("upload to protected drop: %d %s", rec.Code, rec.Body)
	}
	var withFile revokedView
	unmarshal(t, doReq(t, h, "GET", "/api/drops/"+protected.ID, bob, ""), &withFile)
	pSlug := slugOf(t, withFile, "a.txt")

	var caught revokedView
	unmarshal(t, doReq(t, h, "POST", "/api/drops", bob, `{"name":"inbox","catch":true}`), &caught)
	if rec := doReq(t, h, "PUT", "/catch/"+caught.ID+"/files/received.txt", "", "sent"); rec.Code != 201 {
		t.Fatalf("catch upload: %d %s", rec.Code, rec.Body)
	}
	unmarshal(t, doReq(t, h, "GET", "/api/drops/"+caught.ID, bob, ""), &caught)
	cSlug := slugOf(t, caught, "received.txt")

	protectedURL := "/download/" + protected.ID + "/" + pSlug
	catchURL := "/download/" + caught.ID + "/" + cSlug

	// The admin's bearer is a stranger to both, so it gets exactly the
	// anonymous answer: the password form on the protected drop, 404 on
	// the invisible catch.
	anon := doReq(t, h, "GET", protectedURL, "", "")
	admin := doReq(t, h, "GET", protectedURL, testToken, "")
	if admin.Code != anon.Code || admin.Body.String() != anon.Body.String() {
		t.Fatalf("admin bearer on the protected drop = %d %q, want the anonymous answer %d %q",
			admin.Code, admin.Body.String(), anon.Code, anon.Body.String())
	}
	if admin.Code != 200 || !strings.Contains(admin.Body.String(), "password") {
		t.Fatalf("anonymous/admin answer is not the password form: %d %q", admin.Code, admin.Body.String())
	}
	if rec := doReq(t, h, "GET", catchURL, testToken, ""); rec.Code != 404 {
		t.Fatalf("admin bearer on another account's catch = %d, want 404", rec.Code)
	}

	// Control: the owner's own bearer succeeds on both of the same URLs.
	if rec := doReq(t, h, "GET", protectedURL, bob, ""); rec.Code != 200 || rec.Body.String() != "secret" {
		t.Fatalf("owner bearer on the protected drop = %d %q", rec.Code, rec.Body.String())
	}
	if rec := doReq(t, h, "GET", catchURL, bob, ""); rec.Code != 200 || rec.Body.String() != "sent" {
		t.Fatalf("owner bearer on the catch = %d %q", rec.Code, rec.Body.String())
	}
}

// Only an edit to the allowlist or the role decides a revoke. An account
// holding a linked drop its list does not cover (a drop made before the list
// existed, or imported) can still be suspended and have its password reset,
// and neither edit touches that drop.
func TestAnEditLeavingTheAllowlistAloneRevokesNothing(t *testing.T) {
	h, b, _ := linkedTestAPI(t)
	grantedUser(t, h, "bob")
	d, err := b.DB.CreateDrop(metadb.CreateOptions{Name: "old", Owner: "bob", Folder: true, Sources: []string{"photo/2024"}})
	if err != nil {
		t.Fatal(err)
	}
	for _, body := range []string{`{"disabled":true}`, `{"resetPassword":true}`, `{"quotaBytes":5}`} {
		if rec := doReq(t, h, "PATCH", "/api/users/bob", testToken, body); rec.Code != 200 {
			t.Fatalf("%s: %d %s, want 200", body, rec.Code, rec.Body)
		}
	}
	drops, err := b.DB.LinkedDropsOf("bob")
	if err != nil {
		t.Fatal(err)
	}
	if len(drops) != 1 || drops[0].ID != d.ID || len(drops[0].Sources) != 1 || drops[0].Sources[0].Revoked() {
		t.Fatalf("bob's linked drops = %+v, want %s's source untouched", drops, d.ID)
	}
	rec := doReq(t, h, "PATCH", "/api/users/bob", testToken, `{"sourceRoots":["public-drop"]}`)
	if rec.Code != 409 || !strings.Contains(rec.Body.String(), `"code":"revokes-drops"`) {
		t.Fatalf("an allowlist edit still decides the revoke: %d %s", rec.Code, rec.Body)
	}
}
