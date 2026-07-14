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
	h := New(newTestAPIWithDisk(t, 400), testToken, "2.0.0")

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
	h := New(newTestAPIWithDisk(t, 50), testToken, "2.0.0")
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
