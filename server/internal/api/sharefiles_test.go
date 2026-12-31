package api

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

type leanAnswer struct {
	Shares []struct {
		ID    string                       `json:"id"`
		Files []map[string]json.RawMessage `json:"files"`
	} `json:"shares"`
	Rest []string `json:"rest"`
}

// The lean read answers each named share's whole file list with what a
// client keeps to find and reach a file, and leaves the rest of a file's
// record to the by-id read.
func TestLeanFileListsCarryOnlyWhatFindsAFile(t *testing.T) {
	h, um, _ := newMultiUserAPI(t)
	alice := seedUser(t, um, "alice")
	one := createShareAs(t, h, alice, `{"name":"one"}`)
	two := createShareAs(t, h, alice, `{"name":"two"}`)
	uploadFile(t, h, alice, one, "a.txt", "aaa")
	uploadFile(t, h, alice, one, "dir/b.txt", "bbbb")
	uploadFile(t, h, alice, two, "c.txt", "c")

	rec := doReq(t, h, "GET", "/api/shares/files?ids="+two+","+one, alice, "")
	if rec.Code != 200 {
		t.Fatalf("status %d %s", rec.Code, rec.Body)
	}
	var out leanAnswer
	unmarshal(t, rec, &out)
	if len(out.Shares) != 2 || out.Shares[0].ID != two || out.Shares[1].ID != one || len(out.Rest) != 0 {
		t.Fatalf("want two then one and no rest, got %s", rec.Body)
	}
	if n := len(out.Shares[1].Files); n != 2 {
		t.Fatalf("share one answered %d files, want 2", n)
	}
	for _, sh := range out.Shares {
		for _, f := range sh.Files {
			for _, key := range []string{"path", "size", "slug", "viewable"} {
				if _, ok := f[key]; !ok {
					t.Errorf("a lean file lacks %s: %v", key, f)
				}
			}
			for _, key := range []string{"sha256", "committedAt", "addedAt", "uploadedBy", "hasThumb"} {
				if _, ok := f[key]; ok {
					t.Errorf("a lean file carries %s: %v", key, f)
				}
			}
		}
	}

	// The by-id read still carries the whole record.
	rec = doReq(t, h, "GET", "/api/shares/"+one, alice, "")
	if !strings.Contains(rec.Body.String(), `"sha256"`) || !strings.Contains(rec.Body.String(), `"committedAt"`) {
		t.Fatalf("the by-id read lost its fields: %s", rec.Body)
	}
}

// Another account's share, an id that names nothing and a string that is
// no id are left out; they never fail the shares beside them.
func TestLeanFileListsAreOwnerScoped(t *testing.T) {
	h, um, _ := newMultiUserAPI(t)
	alice := seedUser(t, um, "alice")
	bob := seedUser(t, um, "bob")
	mine := createShareAs(t, h, alice, `{"name":"mine"}`)
	uploadFile(t, h, alice, mine, "a.txt", "a")
	theirs := createShareAs(t, h, bob, `{"name":"theirs"}`)
	uploadFile(t, h, bob, theirs, "secret.txt", "s")

	rec := doReq(t, h, "GET", "/api/shares/files?ids="+theirs+",nosuchshare1234,..%2F,"+mine, alice, "")
	if rec.Code != 200 {
		t.Fatalf("status %d %s", rec.Code, rec.Body)
	}
	var out leanAnswer
	unmarshal(t, rec, &out)
	if len(out.Shares) != 1 || out.Shares[0].ID != mine {
		t.Fatalf("want alice's share alone, got %s", rec.Body)
	}
	if strings.Contains(rec.Body.String(), "secret") || strings.Contains(rec.Body.String(), theirs) {
		t.Fatalf("another account's share leaked: %s", rec.Body)
	}
	if rec := doReq(t, h, "GET", "/api/shares/files?ids="+mine, "", ""); rec.Code != 401 {
		t.Fatalf("no token: status %d, want 401", rec.Code)
	}
}

// One answer stops at its file budget: the share that crosses it is whole,
// and the ids after it come back to be asked again.
func TestLeanFileListsStopAtTheBudget(t *testing.T) {
	was := shareFilesBudget
	shareFilesBudget = 3
	t.Cleanup(func() { shareFilesBudget = was })

	h, um, _ := newMultiUserAPI(t)
	alice := seedUser(t, um, "alice")
	var ids []string
	for i := 0; i < 3; i++ {
		id := createShareAs(t, h, alice, fmt.Sprintf(`{"name":"s%d"}`, i))
		uploadFile(t, h, alice, id, "a.txt", "a")
		uploadFile(t, h, alice, id, "b.txt", "b")
		ids = append(ids, id)
	}
	rec := doReq(t, h, "GET", "/api/shares/files?ids="+strings.Join(ids, ","), alice, "")
	var out leanAnswer
	unmarshal(t, rec, &out)
	if len(out.Shares) != 2 || len(out.Shares[1].Files) != 2 {
		t.Fatalf("want two whole shares before the budget, got %s", rec.Body)
	}
	if len(out.Rest) != 1 || out.Rest[0] != ids[2] {
		t.Fatalf("rest = %v, want the third id", out.Rest)
	}
}

// The answer is bounded by what its files weigh as well as by their number,
// so long paths cannot carry it past what a client reads of one response.
func TestLeanFileListsStopAtTheirWeight(t *testing.T) {
	was := shareFilesBytes
	shareFilesBytes = 2 * (leanFileOverhead + 40)
	t.Cleanup(func() { shareFilesBytes = was })

	h, um, _ := newMultiUserAPI(t)
	alice := seedUser(t, um, "alice")
	var ids []string
	for i := 0; i < 3; i++ {
		id := createShareAs(t, h, alice, fmt.Sprintf(`{"name":"s%d"}`, i))
		uploadFile(t, h, alice, id, "a.txt", "a")
		uploadFile(t, h, alice, id, "b.txt", "b")
		ids = append(ids, id)
	}
	rec := doReq(t, h, "GET", "/api/shares/files?ids="+strings.Join(ids, ","), alice, "")
	var out leanAnswer
	unmarshal(t, rec, &out)
	if len(out.Shares) != 1 || len(out.Shares[0].Files) != 2 {
		t.Fatalf("want the one share that crosses the weight, whole, got %s", rec.Body)
	}
	if len(out.Rest) != 2 || out.Rest[0] != ids[1] {
		t.Fatalf("rest = %v, want the second and third ids", out.Rest)
	}
}

// A share named twice is answered once.
func TestLeanFileListsReadANamedShareOnce(t *testing.T) {
	h, um, _ := newMultiUserAPI(t)
	alice := seedUser(t, um, "alice")
	id := createShareAs(t, h, alice, `{"name":"s"}`)
	uploadFile(t, h, alice, id, "a.txt", "a")
	rec := doReq(t, h, "GET", "/api/shares/files?ids="+strings.Join([]string{id, id, id}, ","), alice, "")
	var out leanAnswer
	unmarshal(t, rec, &out)
	if len(out.Shares) != 1 || len(out.Rest) != 0 {
		t.Fatalf("want the share once, got %s", rec.Body)
	}
}

func TestLeanFileListsRefuseABadQuestion(t *testing.T) {
	h, um, _ := newMultiUserAPI(t)
	alice := seedUser(t, um, "alice")
	if rec := doReq(t, h, "GET", "/api/shares/files", alice, ""); rec.Code != 400 {
		t.Fatalf("no ids: status %d, want 400", rec.Code)
	}
	many := strings.TrimSuffix(strings.Repeat("abcdefghij,", shareFilesMaxIDs+1), ",")
	if rec := doReq(t, h, "GET", "/api/shares/files?ids="+many, alice, ""); rec.Code != 400 {
		t.Fatalf("too many ids: status %d, want 400", rec.Code)
	}
}
