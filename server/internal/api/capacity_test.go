package api

// The capacity refusals. What matters in every one of these is not that the
// server says no, but WHICH things it still says yes to: a full server whose
// owner cannot delete anything is the dead end this exists to prevent.

import (
	"encoding/json"
	"strings"
	"testing"

	"hyperdrop/server/internal/store"
)

func errCode(t *testing.T, body string) string {
	t.Helper()
	var e struct {
		Code  string `json:"code"`
		Error string `json:"error"`
	}
	if err := json.Unmarshal([]byte(body), &e); err != nil {
		t.Fatalf("decoding error body %q: %v", body, err)
	}
	return e.Code
}

func TestShareCreationIsRefusedAtTheAdmissionLimit(t *testing.T) {
	h, st := newTestAPIStore(t)
	st.SetMaxShares(10) // admission at 9
	for i := 0; i < 9; i++ {
		createShare(t, h, "s")
	}
	rec := doReq(t, h, "POST", "/api/shares", testToken, `{"name":"one too many"}`)
	if rec.Code != 507 {
		t.Fatalf("create at the limit = %d, want 507: %s", rec.Code, rec.Body)
	}
	if got := errCode(t, rec.Body.String()); got != capacityCode {
		t.Errorf("code = %q, want %q", got, capacityCode)
	}
	// The message has to name the fix: this is the only diagnostic the owner
	// of a self-hosted box gets.
	if body := rec.Body.String(); !strings.Contains(body, "elete") {
		t.Errorf("refusal does not say what to do: %s", body)
	}
}

// Everything that is not creating a share keeps working at the admission
// limit: uploads into existing shares add no row, and the way out (delete)
// must never be gated.
func TestAtTheAdmissionLimitReadsUploadsAndDeletesStillWork(t *testing.T) {
	h, st := newTestAPIStore(t)
	st.SetMaxShares(10)
	var ids []string
	for i := 0; i < 9; i++ {
		ids = append(ids, createShare(t, h, "s"))
	}
	if !st.AtCapacity() {
		t.Fatal("9 of 10 is not at capacity")
	}
	if rec := doReq(t, h, "GET", "/api/shares", testToken, ""); rec.Code != 200 {
		t.Errorf("listing at capacity = %d, want 200", rec.Code)
	}
	if rec := doReq(t, h, "PUT", "/api/shares/"+ids[0]+"/files/a.txt", testToken, "hello"); rec.Code != 201 {
		t.Errorf("upload at capacity = %d, want 201: %s", rec.Code, rec.Body)
	}
	if rec := doReq(t, h, "PATCH", "/api/shares/"+ids[0], testToken, `{"password":"x"}`); rec.Code != 200 {
		t.Errorf("edit at capacity = %d, want 200: %s", rec.Code, rec.Body)
	}
	if rec := doReq(t, h, "DELETE", "/api/shares/"+ids[0], testToken, ""); rec.Code != 204 {
		t.Errorf("delete at capacity = %d, want 204: %s", rec.Code, rec.Body)
	}
	// And that delete got back under the limit.
	if rec := doReq(t, h, "POST", "/api/shares", testToken, `{"name":"room again"}`); rec.Code != 201 {
		t.Errorf("create after freeing a slot = %d, want 201: %s", rec.Code, rec.Body)
	}
}

// Degraded is the harder state: the index is a window, so a write to a share
// outside it has no row to update. Every write is refused, and reads and
// deletes go on working - including downloads of shares the index cannot see.
func TestDegradedServesReadsAndDeletesAndRefusesWrites(t *testing.T) {
	h, st := newTestAPIStore(t)
	var ids []string
	for i := 0; i < 4; i++ {
		id := createShare(t, h, "s")
		if rec := doReq(t, h, "PUT", "/api/shares/"+id+"/files/a.txt", testToken, "hello"); rec.Code != 201 {
			t.Fatalf("upload = %d: %s", rec.Code, rec.Body)
		}
		ids = append(ids, id)
	}
	// Rebuild under a ceiling that cannot hold them: the migrated-onto-a-
	// smaller-box case.
	st.SetMaxShares(2)
	if err := st.BuildIndexes(); err != nil {
		t.Fatal(err)
	}
	if !st.Degraded() {
		t.Fatal("4 shares under a ceiling of 2 is not degraded")
	}

	for _, tc := range []struct{ method, path, body string }{
		{"POST", "/api/shares", `{"name":"nope"}`},
		{"PUT", "/api/shares/" + ids[3] + "/files/b.txt", "data"},
		{"PATCH", "/api/shares/" + ids[3], `{"password":"x"}`},
	} {
		rec := doReq(t, h, tc.method, tc.path, testToken, tc.body)
		if rec.Code != 507 {
			t.Errorf("%s %s while degraded = %d, want 507: %s", tc.method, tc.path, rec.Code, rec.Body)
			continue
		}
		if got := errCode(t, rec.Body.String()); got != capacityCode {
			t.Errorf("%s %s: code = %q, want %q", tc.method, tc.path, got, capacityCode)
		}
	}

	// Reads work, including a share the index evicted: public links resolve
	// by id from disk and never touch the index, which is what makes
	// degrading safe instead of refusing to start.
	if rec := doReq(t, h, "GET", "/api/shares", testToken, ""); rec.Code != 200 {
		t.Errorf("listing while degraded = %d, want 200", rec.Code)
	}
	evicted := ids[0] // oldest, so outside the window
	if rec := doReq(t, h, "GET", "/api/shares/"+evicted, testToken, ""); rec.Code != 200 {
		t.Errorf("reading an evicted share = %d, want 200: %s", rec.Code, rec.Body)
	}
	if rec := doReq(t, h, "GET", "/share/"+evicted, "", ""); rec.Code != 200 && rec.Code != 302 {
		t.Errorf("public page for an evicted share = %d, want 200 or 302", rec.Code)
	}
	// And the way out is open.
	if rec := doReq(t, h, "DELETE", "/api/shares/"+evicted, testToken, ""); rec.Code != 204 {
		t.Errorf("deleting while degraded = %d, want 204: %s", rec.Code, rec.Body)
	}
}

// An unbounded store (no memory limit to reason from) never refuses: guessing
// a ceiling would be worse than the OOM it is meant to prevent.
func TestAnUnboundedStoreNeverRefuses(t *testing.T) {
	h, st := newTestAPIStore(t)
	st.SetMaxShares(0)
	for i := 0; i < 20; i++ {
		if rec := doReq(t, h, "POST", "/api/shares", testToken, `{"name":"s"}`); rec.Code != 201 {
			t.Fatalf("create %d = %d on an unbounded store: %s", i, rec.Code, rec.Body)
		}
	}
	if st.AtCapacity() || st.Degraded() {
		t.Error("an unbounded store reports capacity trouble")
	}
}

func TestCapacityMessageNamesTheState(t *testing.T) {
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	st.SetMaxShares(1000)
	if msg := capacityMessage(st); !strings.Contains(msg, "1000 shares") {
		t.Errorf("at-the-limit message does not name the ceiling: %s", msg)
	}
	// Degraded names how many shares are over, since that is what the owner
	// has to delete.
	for i := 0; i < 3; i++ {
		if _, err := st.CreateShare(store.CreateOptions{Name: "s"}); err != nil {
			t.Fatal(err)
		}
	}
	st.SetMaxShares(1)
	if err := st.BuildIndexes(); err != nil {
		t.Fatal(err)
	}
	if msg := capacityMessage(st); !strings.Contains(msg, "2 shares more") {
		t.Errorf("degraded message does not name the overshoot: %s", msg)
	}
}
