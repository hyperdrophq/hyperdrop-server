package api

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"hyperdrop/server/internal/metadb"
)

func TestCreateWithExpiryEchoesExpiresAt(t *testing.T) {
	h := newTestAPI(t)
	rec := doReq(t, h, "POST", "/api/drops", testToken, `{"name":"x","expiresInSeconds":3600}`)
	if rec.Code != 201 {
		t.Fatalf("create = %d %s", rec.Code, rec.Body)
	}
	if !strings.Contains(rec.Body.String(), `"expiresAt"`) {
		t.Fatalf("missing expiresAt: %s", rec.Body)
	}
}

func TestUnexpiredDropServes(t *testing.T) {
	h := newTestAPI(t)
	rec := doReq(t, h, "POST", "/api/drops", testToken, `{"name":"x"}`)
	var cr struct{ ID string }
	json.Unmarshal(rec.Body.Bytes(), &cr)
	slug := uploadGetSlug(t, h, cr.ID, "a.txt", "data")
	if got := doReq(t, h, "GET", "/download/"+cr.ID+"/"+slug, "", ""); got.Code != 200 {
		t.Fatalf("unexpired drop should serve: %d", got.Code)
	}
}

func TestExpiredDropGate404(t *testing.T) {
	h, b := newTestAPIBackend(t)
	past := time.Now().Add(-time.Hour).UTC()
	d, err := b.DB.CreateDrop(metadb.CreateOptions{ID: "expiredrop", Name: "x",
		Owner: metadb.DefaultAdminName, ExpiresAt: &past})
	if err != nil {
		t.Fatal(err)
	}
	commitFile(t, b, d.ID, "a.txt", "data")
	got, err := b.DB.Drop(d.ID)
	if err != nil {
		t.Fatal(err)
	}
	slug := got.Files[0].Slug
	for _, p := range []string{"/drop/" + d.ID, "/download/" + d.ID + "/" + slug, "/view/" + d.ID + "/" + slug, "/zip/" + d.ID} {
		if rec := doReq(t, h, "GET", p, "", ""); rec.Code != 404 {
			t.Errorf("GET %s on expired drop = %d, want 404", p, rec.Code)
		}
	}
}
