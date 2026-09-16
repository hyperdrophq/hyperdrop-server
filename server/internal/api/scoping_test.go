package api

import (
	"net/http"
	"strings"
	"testing"
)

// createDropAs makes a drop with the given bearer and returns its ID.
func createDropAs(t *testing.T, h http.Handler, token, body string) string {
	t.Helper()
	rec := doReq(t, h, "POST", "/api/drops", token, body)
	if rec.Code != 201 {
		t.Fatalf("create: %d %s", rec.Code, rec.Body)
	}
	var out struct {
		ID string `json:"id"`
	}
	unmarshal(t, rec, &out)
	return out.ID
}

func TestListingIsOwnerScoped(t *testing.T) {
	h, um, _ := newMultiUserAPI(t)
	alice := seedUser(t, um, "alice")
	bob := seedUser(t, um, "bob")
	aliceID := createDropAs(t, h, alice, `{"name":"alices"}`)
	createDropAs(t, h, bob, `{"name":"bobs"}`)

	var listing struct {
		Drops []struct {
			ID    string `json:"id"`
			Owner string `json:"owner"`
		} `json:"drops"`
	}
	rec := doReq(t, h, "GET", "/api/drops", alice, "")
	unmarshal(t, rec, &listing)
	if len(listing.Drops) != 1 || listing.Drops[0].ID != aliceID {
		t.Fatalf("alice's listing: %+v", listing.Drops)
	}
	if listing.Drops[0].Owner != "" {
		t.Fatalf("owner leaked to non-admin: %+v", listing.Drops[0])
	}

	rec = doReq(t, h, "GET", "/api/drops", testToken, "")
	unmarshal(t, rec, &listing)
	if len(listing.Drops) != 2 {
		t.Fatalf("admin listing: %+v", listing.Drops)
	}
	owners := map[string]bool{}
	for _, sh := range listing.Drops {
		owners[sh.Owner] = true
	}
	if !owners["alice"] || !owners["bob"] {
		t.Fatalf("admin listing owners: %+v", listing.Drops)
	}
}

func TestCrossUserAccessIs404(t *testing.T) {
	h, um, _ := newMultiUserAPI(t)
	alice := seedUser(t, um, "alice")
	bob := seedUser(t, um, "bob")
	id := createDropAs(t, h, alice, `{"name":"private"}`)
	doReq(t, h, "PUT", "/api/drops/"+id+"/files/a.txt", alice, "hi")

	cases := []struct{ method, path, body string }{
		{"GET", "/api/drops/" + id, ""},
		{"PATCH", "/api/drops/" + id, `{"expiresInSeconds":60}`},
		{"DELETE", "/api/drops/" + id, ""},
		{"PUT", "/api/drops/" + id + "/files/evil.txt", "boo"},
		{"POST", "/api/drops/" + id + "/encoded", `{"path":"x","sourceSha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","encodeProfile":"p"}`},
		{"GET", "/api/drops/" + id + "/uploads/a.txt", ""},
	}
	for _, c := range cases {
		if rec := doReq(t, h, c.method, c.path, bob, c.body); rec.Code != 404 {
			t.Errorf("%s %s as bob = %d, want 404", c.method, c.path, rec.Code)
		}
	}
	// The drop is untouched and admin can reach it.
	if rec := doReq(t, h, "GET", "/api/drops/"+id, testToken, ""); rec.Code != 200 {
		t.Fatalf("admin get: %d", rec.Code)
	}
	if rec := doReq(t, h, "PATCH", "/api/drops/"+id, testToken, `{"expiresInSeconds":60}`); rec.Code != 200 {
		t.Fatalf("admin patch: %d %s", rec.Code, rec.Body)
	}
	if rec := doReq(t, h, "DELETE", "/api/drops/"+id, testToken, ""); rec.Code != 204 {
		t.Fatalf("admin delete: %d", rec.Code)
	}
}

func TestQuotaErrorCode(t *testing.T) {
	h, um, _ := newMultiUserAPI(t)
	alice := seedUser(t, um, "alice")
	rec := doReq(t, h, "PATCH", "/api/users/alice", testToken, `{"quotaBytes":10}`)
	if rec.Code != 200 {
		t.Fatalf("set quota: %d %s", rec.Code, rec.Body)
	}
	rec = doReq(t, h, "POST", "/api/drops", alice, `{"name":"big","reserveBytes":100}`)
	if rec.Code != 507 {
		t.Fatalf("over-quota reserve: %d %s, want 507", rec.Code, rec.Body)
	}
	var e struct {
		Code  string `json:"code"`
		Error string `json:"error"`
	}
	unmarshal(t, rec, &e)
	if e.Code != "quota" || !strings.Contains(e.Error, "quota") {
		t.Fatalf("error payload: %+v", e)
	}
	// Direct upload past quota carries the code too.
	id := createDropAs(t, h, alice, `{"name":"drip"}`)
	rec = doReq(t, h, "PUT", "/api/drops/"+id+"/files/f.bin", alice, strings.Repeat("x", 50))
	if rec.Code != 507 {
		t.Fatalf("over-quota upload: %d %s", rec.Code, rec.Body)
	}
	unmarshal(t, rec, &e)
	if e.Code != "quota" {
		t.Fatalf("upload error payload: %+v", e)
	}
}
