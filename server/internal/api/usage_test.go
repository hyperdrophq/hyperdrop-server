package api

import (
	"encoding/json"
	"strings"
	"testing"

	"hyperdrop/server/internal/store"
)

// newTestAPIWithDisk builds a handler over a store with a fake
// disk: 1000 bytes total, `free` bytes free, 10% reserve.
func newTestAPIWithDisk(t *testing.T, free int64) *store.Store {
	t.Helper()
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	st.ReservePercent = 10
	st.DiskSpace = func(string) (int64, int64, error) { return free, 1000, nil }
	return st
}

type usageResp struct {
	Mode           string `json:"mode"`
	TotalBytes     int64  `json:"totalBytes"`
	UsedBytes      int64  `json:"usedBytes"`
	FreeBytes      int64  `json:"freeBytes"`
	HyperdropBytes int64  `json:"hyperdropBytes"`
	ReservePercent int    `json:"reservePercent"`
}

func TestUsageEndpointVPS(t *testing.T) {
	h := New(newTestAPIWithDisk(t, 400), testUsers(t), "2.0.0", testDomain(t), nil)

	if rec := doReq(t, h, "GET", "/api/usage", "", ""); rec.Code != 401 {
		t.Errorf("no token: status = %d, want 401", rec.Code)
	}

	id := createShare(t, h, "u")
	if rec := doReq(t, h, "PUT", "/api/shares/"+id+"/files/a.bin", testToken, "12345"); rec.Code != 201 {
		t.Fatalf("upload = %d body %s", rec.Code, rec.Body)
	}

	rec := doReq(t, h, "GET", "/api/usage", testToken, "")
	if rec.Code != 200 {
		t.Fatalf("usage = %d body %s", rec.Code, rec.Body)
	}
	var u usageResp
	json.Unmarshal(rec.Body.Bytes(), &u)
	want := usageResp{Mode: "vps", TotalBytes: 1000, UsedBytes: 600, FreeBytes: 400,
		HyperdropBytes: 5, ReservePercent: 10}
	if u != want {
		t.Errorf("usage = %+v, want %+v", u, want)
	}
}

func TestUploadRejectedWhenDiskAlmostFull(t *testing.T) {
	// 50 free of 1000, reserve 100: a 10-byte upload leaves 40 < 100 → 413.
	h := New(newTestAPIWithDisk(t, 50), testUsers(t), "2.0.0", testDomain(t), nil)
	id := createShare(t, h, "big")

	rec := doReq(t, h, "PUT", "/api/shares/"+id+"/files/big.bin", testToken,
		strings.Repeat("x", 10))
	if rec.Code != 413 {
		t.Fatalf("status = %d body %s, want 413", rec.Code, rec.Body)
	}
	if !strings.Contains(rec.Body.String(), "disk almost full") {
		t.Errorf("body should say disk almost full, got %s", rec.Body)
	}
}

func TestCreateShareWithReservation(t *testing.T) {
	// 400 free of 1000, 10% reserve (100) → 300 usable.
	st := newTestAPIWithDisk(t, 400)
	h := New(st, testUsers(t), "1.0.0", testDomain(t), nil)

	// Fits: share created, reservation held.
	rec := doReq(t, h, "POST", "/api/shares", testToken, `{"name":"a","reserveBytes":200}`)
	if rec.Code != 201 {
		t.Fatalf("fitting reservation: %d %s", rec.Code, rec.Body.String())
	}

	// Second upload of 200 no longer fits (only 100 usable) → 507 and NO share left behind.
	rec = doReq(t, h, "POST", "/api/shares", testToken, `{"name":"b","reserveBytes":200}`)
	if rec.Code != 507 {
		t.Fatalf("overcommit must 507, got %d %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "not enough space") {
		t.Fatalf("message: %s", rec.Body.String())
	}
	shares, _ := st.List()
	if len(shares) != 1 {
		t.Fatalf("rejected share must be deleted, have %d", len(shares))
	}

	// No reserveBytes → old-client behavior, always admitted.
	rec = doReq(t, h, "POST", "/api/shares", testToken, `{"name":"c"}`)
	if rec.Code != 201 {
		t.Fatalf("plain create: %d", rec.Code)
	}
}

func TestUsageReportsReserveBytes(t *testing.T) {
	h := New(newTestAPIWithDisk(t, 400), testUsers(t), "1.0.0", testDomain(t), nil)
	rec := doReq(t, h, "GET", "/api/usage", testToken, "")
	var out struct {
		ReserveBytes int64 `json:"reserveBytes"`
	}
	json.Unmarshal(rec.Body.Bytes(), &out)
	if out.ReserveBytes != 100 { // 10% of 1000; tiny disk → no floor
		t.Fatalf("reserveBytes = %d", out.ReserveBytes)
	}
}

func TestNoSpaceCarriesACode(t *testing.T) {
	// Without a code the app can only show raw wire text, so the one upload
	// failure a server owner can actually act on offered no action.
	// 400 free of 1000, 10% reserve (100) -> 300 usable.
	h := New(newTestAPIWithDisk(t, 400), testUsers(t), "1.0.0", testDomain(t), nil)
	rec := doReq(t, h, "POST", "/api/shares", testToken, `{"name":"big","reserveBytes":900}`)
	if rec.Code != 507 {
		t.Fatalf("status = %d body %s, want 507", rec.Code, rec.Body)
	}
	var out struct{ Error, Code string }
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if out.Code != "no-space" {
		t.Errorf("code = %q, want %q (body %s)", out.Code, "no-space", rec.Body)
	}
}
