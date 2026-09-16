package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"hyperdrop/server/internal/store"
	"hyperdrop/server/internal/users"
)

const testToken = "test-token-123"

func newTestAPI(t *testing.T) http.Handler {
	t.Helper()
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	upd, _ := testDDNS(t)
	return New(st, testUsers(t), "2.0.0", testDomain(t), upd)
}

func newTestAPIStore(t *testing.T) (http.Handler, *store.Store) {
	t.Helper()
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return New(st, testUsers(t), "2.0.0", testDomain(t), nil), st
}

// newTestAPIStoreUsers is newTestAPIStore plus the users.Manager it built,
// for a test that seeds accounts beyond the admin (POST /api/users cannot
// hand a test the generated password back, so seedUser goes through the
// manager directly).
func newTestAPIStoreUsers(t *testing.T) (http.Handler, *store.Store, *users.Manager) {
	t.Helper()
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	m := testUsers(t)
	return New(st, m, "2.0.0", testDomain(t), nil), st, m
}

func doReq(t *testing.T, h http.Handler, method, path, token, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if method == http.MethodPut && strings.HasPrefix(path, "/api/drops/") && strings.Contains(path, "/files/") {
		req.Header.Set("Upload-Offset", "0")
		req.Header.Set("Upload-Total", strconv.Itoa(len(body)))
		req.Header.Set("Upload-Session", "test-session")
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func createDrop(t *testing.T, h http.Handler, name string) string {
	t.Helper()
	rec := doReq(t, h, "POST", "/api/drops", testToken, `{"name":"`+name+`"}`)
	if rec.Code != 201 {
		t.Fatalf("create status = %d body %s", rec.Code, rec.Body)
	}
	var resp struct {
		ID string `json:"id"`
	}
	json.Unmarshal(rec.Body.Bytes(), &resp)
	return resp.ID
}

func TestAuthRequired(t *testing.T) {
	h := newTestAPI(t)
	for _, tc := range []struct{ method, path string }{
		{"POST", "/api/drops"},
		{"GET", "/api/drops"},
		{"PUT", "/api/drops/x/files/a.txt"},
		{"DELETE", "/api/drops/x"},
	} {
		if rec := doReq(t, h, tc.method, tc.path, "", ""); rec.Code != 401 {
			t.Errorf("%s %s no token: status = %d, want 401", tc.method, tc.path, rec.Code)
		}
		if rec := doReq(t, h, tc.method, tc.path, "wrong", ""); rec.Code != 401 {
			t.Errorf("%s %s wrong token: status = %d, want 401", tc.method, tc.path, rec.Code)
		}
	}
	// health stays open
	if rec := doReq(t, h, "GET", "/api/health", "", ""); rec.Code != 200 {
		t.Errorf("health: status = %d, want 200", rec.Code)
	}
}

func TestCreateDrop(t *testing.T) {
	h := newTestAPI(t)
	rec := doReq(t, h, "POST", "/api/drops", testToken, `{"name":"photos"}`)
	if rec.Code != 201 {
		t.Fatalf("status = %d, want 201; body %s", rec.Code, rec.Body)
	}
	var resp struct {
		ID        string `json:"id"`
		Name      string `json:"name"`
		CreatedAt string `json:"createdAt"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("bad JSON: %v", err)
	}
	if len(resp.ID) != 10 || resp.Name != "photos" || resp.CreatedAt == "" {
		t.Errorf("resp = %+v", resp)
	}
}

func TestCreateDropEmptyBodyDefaultsName(t *testing.T) {
	h := newTestAPI(t)
	rec := doReq(t, h, "POST", "/api/drops", testToken, "")
	if rec.Code != 201 {
		t.Fatalf("status = %d, want 201; body %s", rec.Code, rec.Body)
	}
	var resp struct {
		Name string `json:"name"`
	}
	json.Unmarshal(rec.Body.Bytes(), &resp)
	if resp.Name != "" {
		t.Errorf("name = %q, want empty", resp.Name)
	}
}

func TestUploadFile(t *testing.T) {
	h := newTestAPI(t)
	id := createDrop(t, h, "docs")
	rec := doReq(t, h, "PUT", "/api/drops/"+id+"/files/docs/a.txt", testToken, "hello")
	if rec.Code != 201 {
		t.Fatalf("status = %d, want 201; body %s", rec.Code, rec.Body)
	}
	var resp struct {
		Path string `json:"path"`
		Size int64  `json:"size"`
	}
	json.Unmarshal(rec.Body.Bytes(), &resp)
	if resp.Path != "docs/a.txt" || resp.Size != 5 {
		t.Errorf("resp = %+v, want {docs/a.txt 5}", resp)
	}
}

func TestUploadToUnknownDrop404(t *testing.T) {
	h := newTestAPI(t)
	if rec := doReq(t, h, "PUT", "/api/drops/zzzzzzzzzz/files/a.txt", testToken, "x"); rec.Code != 404 {
		t.Errorf("status = %d, want 404", rec.Code)
	}
}

func TestUploadTraversal400(t *testing.T) {
	h := newTestAPI(t)
	id := createDrop(t, h, "bad")
	if rec := doReq(t, h, "PUT", "/api/drops/"+id+"/files/%2e%2e/evil.txt", testToken, "x"); rec.Code != 400 {
		t.Errorf("status = %d, want 400", rec.Code)
	}
}

func TestListDrops(t *testing.T) {
	h := newTestAPI(t)
	id := createDrop(t, h, "listed")
	doReq(t, h, "PUT", "/api/drops/"+id+"/files/a.bin", testToken, "12345678")
	rec := doReq(t, h, "GET", "/api/drops", testToken, "")
	if rec.Code != 200 {
		t.Fatalf("status = %d; body %s", rec.Code, rec.Body)
	}
	var resp struct {
		Drops []struct {
			ID        string `json:"id"`
			Name      string `json:"name"`
			TotalSize int64  `json:"totalSize"`
			Files     []struct {
				Path string `json:"path"`
				Size int64  `json:"size"`
			} `json:"files"`
		} `json:"drops"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("bad JSON: %v", err)
	}
	if len(resp.Drops) != 1 || resp.Drops[0].ID != id || resp.Drops[0].TotalSize != 8 ||
		len(resp.Drops[0].Files) != 1 || resp.Drops[0].Files[0].Path != "a.bin" {
		t.Errorf("resp = %+v", resp)
	}
}

func TestDeleteDrop(t *testing.T) {
	h := newTestAPI(t)
	id := createDrop(t, h, "gone")
	if rec := doReq(t, h, "DELETE", "/api/drops/"+id, testToken, ""); rec.Code != 204 {
		t.Fatalf("delete status = %d, want 204", rec.Code)
	}
	if rec := doReq(t, h, "DELETE", "/api/drops/"+id, testToken, ""); rec.Code != 404 {
		t.Errorf("second delete status = %d, want 404", rec.Code)
	}
}

// The Finder mount's Date Modified rides the listing, so the API must carry
// the store's commit time out to clients.
func TestDropListingCarriesCommittedAt(t *testing.T) {
	h, _ := newTestAPIStore(t)
	id := createDrop(t, h, "docs")
	if rec := doReq(t, h, "PUT", "/api/drops/"+id+"/files/a.txt", testToken, "hi"); rec.Code != 201 {
		t.Fatalf("upload status = %d body %s", rec.Code, rec.Body)
	}

	rec := doReq(t, h, "GET", "/api/drops", testToken, "")
	var out struct {
		Drops []struct {
			ModifiedAt *time.Time `json:"modifiedAt"`
			Files      []struct {
				Path        string     `json:"path"`
				CommittedAt *time.Time `json:"committedAt"`
				AddedAt     *time.Time `json:"addedAt"`
			} `json:"files"`
		} `json:"drops"`
	}
	unmarshal(t, rec, &out)
	if len(out.Drops) != 1 || len(out.Drops[0].Files) != 1 {
		t.Fatalf("listing = %+v", out)
	}
	got := out.Drops[0].Files[0].CommittedAt
	if got == nil {
		t.Fatal("committedAt missing from the listing")
	}
	if time.Since(*got) > time.Minute {
		t.Errorf("committedAt = %v, want ~now", got)
	}
	if added := out.Drops[0].Files[0].AddedAt; added == nil || !added.Equal(*got) {
		t.Fatal("listing lost first upload date")
	}
	if modified := out.Drops[0].ModifiedAt; modified == nil || modified.Before(*got) || modified.Sub(*got) >= time.Second {
		t.Fatal("listing lost drop modification date")
	}
}

// A pending manifest entry has committed nothing, so the field must be
// absent rather than a zero date.
func TestPendingFileHasNoCommittedAtInListing(t *testing.T) {
	h, _ := newTestAPIStore(t)
	rec := doReq(t, h, "POST", "/api/drops", testToken,
		`{"name":"docs","files":[{"path":"later.txt","size":3}]}`)
	if rec.Code != 201 {
		t.Fatalf("create status = %d body %s", rec.Code, rec.Body)
	}
	rec = doReq(t, h, "GET", "/api/drops", testToken, "")
	if strings.Contains(rec.Body.String(), "committedAt") {
		t.Errorf("pending entry reported a committedAt: %s", rec.Body)
	}
}
