package api

import (
	"net/http"
	"strings"
	"testing"
)

// createShareAs makes a share with the given bearer and returns its ID.
func createShareAs(t *testing.T, h http.Handler, token, body string) string {
	t.Helper()
	rec := doReq(t, h, "POST", "/api/shares", token, body)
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
	aliceID := createShareAs(t, h, alice, `{"name":"alices"}`)
	createShareAs(t, h, bob, `{"name":"bobs"}`)

	var listing struct {
		Shares []struct {
			ID    string `json:"id"`
			Owner string `json:"owner"`
		} `json:"shares"`
	}
	rec := doReq(t, h, "GET", "/api/shares", alice, "")
	unmarshal(t, rec, &listing)
	if len(listing.Shares) != 1 || listing.Shares[0].ID != aliceID {
		t.Fatalf("alice's listing: %+v", listing.Shares)
	}
	if listing.Shares[0].Owner != "" {
		t.Fatalf("owner leaked to non-admin: %+v", listing.Shares[0])
	}

	rec = doReq(t, h, "GET", "/api/shares", testToken, "")
	unmarshal(t, rec, &listing)
	if len(listing.Shares) != 2 {
		t.Fatalf("admin listing: %+v", listing.Shares)
	}
	owners := map[string]bool{}
	for _, sh := range listing.Shares {
		owners[sh.Owner] = true
	}
	if !owners["alice"] || !owners["bob"] {
		t.Fatalf("admin listing owners: %+v", listing.Shares)
	}
}

func TestCrossUserAccessIs404(t *testing.T) {
	h, um, _ := newMultiUserAPI(t)
	alice := seedUser(t, um, "alice")
	bob := seedUser(t, um, "bob")
	id := createShareAs(t, h, alice, `{"name":"private"}`)
	doReq(t, h, "PUT", "/api/shares/"+id+"/files/a.txt", alice, "hi")

	cases := []struct{ method, path, body string }{
		{"GET", "/api/shares/" + id, ""},
		{"PATCH", "/api/shares/" + id, `{"expiresInSeconds":60}`},
		{"DELETE", "/api/shares/" + id, ""},
		{"PUT", "/api/shares/" + id + "/files/evil.txt", "boo"},
		{"POST", "/api/shares/" + id + "/encoded", `{"path":"x","sourceSha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","encodeProfile":"p"}`},
		{"GET", "/api/shares/" + id + "/uploads/a.txt", ""},
	}
	for _, c := range cases {
		if rec := doReq(t, h, c.method, c.path, bob, c.body); rec.Code != 404 {
			t.Errorf("%s %s as bob = %d, want 404", c.method, c.path, rec.Code)
		}
	}
	// The share is untouched and admin can reach it.
	if rec := doReq(t, h, "GET", "/api/shares/"+id, testToken, ""); rec.Code != 200 {
		t.Fatalf("admin get: %d", rec.Code)
	}
	if rec := doReq(t, h, "PATCH", "/api/shares/"+id, testToken, `{"expiresInSeconds":60}`); rec.Code != 200 {
		t.Fatalf("admin patch: %d %s", rec.Code, rec.Body)
	}
	if rec := doReq(t, h, "DELETE", "/api/shares/"+id, testToken, ""); rec.Code != 204 {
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
	rec = doReq(t, h, "POST", "/api/shares", alice, `{"name":"big","reserveBytes":100}`)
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
	id := createShareAs(t, h, alice, `{"name":"drip"}`)
	rec = doReq(t, h, "PUT", "/api/shares/"+id+"/files/f.bin", alice, strings.Repeat("x", 50))
	if rec.Code != 507 {
		t.Fatalf("over-quota upload: %d %s", rec.Code, rec.Body)
	}
	unmarshal(t, rec, &e)
	if e.Code != "quota" {
		t.Fatalf("upload error payload: %+v", e)
	}
}
