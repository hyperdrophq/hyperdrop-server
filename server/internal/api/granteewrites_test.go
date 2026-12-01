package api

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"hyperdrop/server/internal/metadb"
	"hyperdrop/server/internal/sharefs"
)

// committedBytes answers the committed bytes the account named holds.
func committedBytes(t *testing.T, db *metadb.DB, name string) int64 {
	t.Helper()
	u, err := db.Usage(name)
	if err != nil {
		t.Fatal(err)
	}
	return u.Bytes
}

// setQuota sets the byte quota of the account named; 0 is none.
func setQuota(t *testing.T, db *metadb.DB, name string, bytes int64) {
	t.Helper()
	if _, err := db.UpdateUser(name, metadb.Settings{QuotaBytes: &bytes}); err != nil {
		t.Fatal(err)
	}
}

// fileSum answers the hash of the committed file at rel, failing when there
// is none.
func fileSum(t *testing.T, db *metadb.DB, id, rel string) (sum, slug string) {
	t.Helper()
	f, err := db.File(id, rel)
	if err != nil || f.Pending {
		t.Fatalf("%s: %+v %v", rel, f, err)
	}
	return f.SHA256, f.Slug
}

// noFile fails when the share holds a row, committed or pending, at rel.
func noFile(t *testing.T, db *metadb.DB, id, rel string) {
	t.Helper()
	if f, err := db.File(id, rel); !errors.Is(err, metadb.ErrNotFound) {
		t.Fatalf("%s is in the share: %+v %v", rel, f, err)
	}
}

// postBatchTo posts a batch staged into publish pid.
func postBatchTo(t *testing.T, h http.Handler, id, pid, token string, body []byte) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest("POST", "/api/shares/"+id+"/batch?publish="+pid, bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/x-tar")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

// ownerFull fails unless a quota refusal says the share's owner has no room
// and names none of the owner's numbers.
func ownerFull(t *testing.T, what string, rec *httptest.ResponseRecorder) {
	t.Helper()
	var e struct {
		Error string `json:"error"`
	}
	unmarshal(t, rec, &e)
	if !strings.Contains(e.Error, "the share's owner has no room for this upload") || strings.ContainsAny(e.Error, "0123456789") {
		t.Fatalf("%s: %s, want the owner-has-no-room message with no numbers", what, rec.Body)
	}
}

// A colleague holding Add uploads into the owner's room: an upload that does
// not fit the owner's quota is refused before a byte lands, whatever the
// colleague's own quota, and one that fits grows the owner's usage and
// never the colleague's. Its refusal names none of the owner's numbers.
func TestAGranteesUploadCountsAgainstTheOwner(t *testing.T) {
	f := newRightsFix(t, metadb.Rights{Add: true})
	id, _ := f.share(t, `{"name":"Trip","folder":true}`, "held.bin", strings.Repeat("a", 9<<10))
	setQuota(t, f.b.DB, "alice", 10<<10)
	setQuota(t, f.b.DB, "hank", 0)
	before := committedBytes(t, f.b.DB, "alice")
	hank := f.tok[callerHolder]
	big := strings.Repeat("b", 2<<10)

	rec := f.do(t, "PUT", "/api/shares/"+id+"/files/big.bin", hank, big)
	wantRefusal(t, "hank's 2 KB upload", rec, http.StatusInsufficientStorage, "quota")
	ownerFull(t, "hank's 2 KB upload", rec)
	noFile(t, f.b.DB, id, "big.bin")
	if n, err := f.b.FS.PartSize(id, "big.bin"); err != nil || n != 0 {
		t.Fatalf("the refused upload staged %d bytes (%v)", n, err)
	}
	rec = postBatch(t, f.h, id, hank, tarOf(t, map[string]string{"big.bin": big}, nil), "")
	wantRefusal(t, "hank's 2 KB batch", rec, http.StatusInsufficientStorage, "quota")
	ownerFull(t, "hank's 2 KB batch", rec)
	noFile(t, f.b.DB, id, "big.bin")
	pid := openPublish(t, f.h, hank, id)
	rec = f.do(t, "PUT", "/api/shares/"+id+"/files/big.bin?publish="+pid, hank, big)
	wantRefusal(t, "hank's 2 KB staged upload", rec, http.StatusInsufficientStorage, "quota")
	ownerFull(t, "hank's 2 KB staged upload", rec)
	// The owner's own refusal still names the account's numbers.
	rec = f.do(t, "PUT", "/api/shares/"+id+"/files/big.bin", f.tok[callerOwner], big)
	wantRefusal(t, "alice's 2 KB upload", rec, http.StatusInsufficientStorage, "quota")
	if !strings.Contains(rec.Body.String(), "this account holds") {
		t.Fatalf("alice's own quota refusal lost its numbers: %s", rec.Body)
	}
	if rec := f.do(t, "DELETE", "/api/shares/"+id+"/publishes/"+pid, hank, ""); rec.Code != http.StatusNoContent {
		t.Fatalf("hank's abort = %d %s", rec.Code, rec.Body)
	}

	// hank's own quota is not what is asked: 512 bytes pass his 100.
	setQuota(t, f.b.DB, "hank", 100)
	if rec := f.do(t, "PUT", "/api/shares/"+id+"/files/small.bin", hank, strings.Repeat("c", 512)); rec.Code != http.StatusCreated {
		t.Fatalf("hank's 512 B upload = %d %s", rec.Code, rec.Body)
	}
	if got := committedBytes(t, f.b.DB, "alice"); got != before+512 {
		t.Fatalf("alice holds %d bytes, want %d", got, before+512)
	}
	if got := committedBytes(t, f.b.DB, "hank"); got != 0 {
		t.Fatalf("hank holds %d bytes, want 0", got)
	}
}

// Add puts new files and folders in a share and never replaces a file the
// share holds: not by its path, not through ?replaces= and not inside a
// batch. A slot the owner declared, still pending, counts as held.
func TestAddCannotReplaceAnExistingFile(t *testing.T) {
	f := newRightsFix(t, metadb.Rights{Add: true})
	id, _ := f.trip(t)
	hank := f.tok[callerHolder]
	sum, slug := fileSum(t, f.b.DB, id, "a.jpg")

	wantRefusal(t, "hank's PUT over a.jpg", f.do(t, "PUT", "/api/shares/"+id+"/files/a.jpg", hank, "changed!"),
		http.StatusForbidden, "not-allowed")
	wantRefusal(t, "hank's ?replaces=a.jpg", f.do(t, "PUT", "/api/shares/"+id+"/files/c.jpg?replaces=a.jpg", hank, "changed!"),
		http.StatusForbidden, "not-allowed")
	noFile(t, f.b.DB, id, "c.jpg")
	rec := postBatch(t, f.h, id, hank, tarOf(t, map[string]string{"z.txt": "zulu", "a.jpg": "changed!"}, []string{"z.txt", "a.jpg"}), "")
	wantRefusal(t, "hank's batch over a.jpg", rec, http.StatusForbidden, "not-allowed")
	if !strings.Contains(rec.Body.String(), `"committed":1`) {
		t.Fatalf("the batch's answer does not report z.txt: %s", rec.Body)
	}
	if s, sl := fileSum(t, f.b.DB, id, "a.jpg"); s != sum || sl != slug {
		t.Fatalf("a.jpg changed under Add: %s %s", s, sl)
	}
	fileSum(t, f.b.DB, id, "z.txt")

	if rec := f.do(t, "PUT", "/api/shares/"+id+"/files/dir/new.txt", hank, "new"); rec.Code != http.StatusCreated {
		t.Fatalf("hank's new file = %d %s", rec.Code, rec.Body)
	}
	if rec := f.do(t, "POST", "/api/shares/"+id+"/folders", hank, `{"path":"more"}`); rec.Code != http.StatusOK {
		t.Fatalf("hank's new folder = %d %s", rec.Code, rec.Body)
	}
	declared, _ := f.share(t, `{"name":"clip","files":[{"path":"p.txt","size":3}]}`)
	slot, err := f.b.DB.File(declared, "p.txt")
	if err != nil {
		t.Fatal(err)
	}
	wantRefusal(t, "hank's upload of the owner's declared path", f.do(t, "PUT", "/api/shares/"+declared+"/files/p.txt", hank, "pal"),
		http.StatusForbidden, "not-allowed")
	rec = postBatch(t, f.h, declared, hank, tarOf(t, map[string]string{"p.txt": "pal"}, nil), "")
	wantRefusal(t, "hank's batch over the owner's declared path", rec, http.StatusForbidden, "not-allowed")
	if got, err := f.b.DB.File(declared, "p.txt"); err != nil || !got.Pending || got.Slug != slot.Slug {
		t.Fatalf("the owner's slot after hank's refusals = %+v, %v, want it pending under slug %s", got, err, slot.Slug)
	}
}

// A pending row someone the share is shared with declared, their upload in
// flight, is theirs to go on filling with Add: another grantee holding Add
// is refused it by a chunk, a whole PUT and a batch, before anything staged
// is discarded, while one holding Edit takes it as they would a committed
// file. The declarer's next chunk lands and commits.
func TestAddTakesNoUploadSomeoneElseDeclared(t *testing.T) {
	f := newRightsFix(t, metadb.Rights{Add: true})
	f.other = &metadb.Rights{Add: true}
	id, _ := f.trip(t)
	hank, olga := f.tok[callerHolder], f.tok[callerOther]
	data := rangedBytes(8)

	if rec := putRange(t, f.h, hank, id, "clip.mp4", "sess-hank", 0, 4, 8, data[:4]); rec.Code != http.StatusAccepted {
		t.Fatalf("hank's first chunk = %d %s", rec.Code, rec.Body)
	}
	row, err := f.b.DB.File(id, "clip.mp4")
	if err != nil || !row.PendingDeclaredBy(rightsCallers[callerHolder]) {
		t.Fatalf("clip.mp4 = %+v, %v, want hank's pending row", row, err)
	}
	wantRefusal(t, "olga's chunk over hank's upload", putRange(t, f.h, olga, id, "clip.mp4", "sess-olga", 0, 4, 8, data[:4]),
		http.StatusForbidden, "not-allowed")
	wantRefusal(t, "olga's PUT over hank's upload", f.do(t, "PUT", "/api/shares/"+id+"/files/clip.mp4", olga, "olga's"),
		http.StatusForbidden, "not-allowed")
	rec := postBatch(t, f.h, id, olga, tarOf(t, map[string]string{"clip.mp4": "olga's"}, nil), "")
	wantRefusal(t, "olga's batch over hank's upload", rec, http.StatusForbidden, "not-allowed")
	rec = f.do(t, "GET", "/api/shares/"+id+"/uploads/clip.mp4?session=sess-hank", hank, "")
	var st uploadStatusOut
	unmarshal(t, rec, &st)
	if rec.Code != http.StatusOK || st.Offset != 4 || st.Complete {
		t.Fatalf("hank's upload after olga's refusals = %d %+v, want its first 4 bytes", rec.Code, st)
	}
	rec = putRange(t, f.h, hank, id, "clip.mp4", "sess-hank", 4, 8, 8, data[4:])
	if rec.Code != http.StatusCreated {
		t.Fatalf("hank's last chunk = %d %s", rec.Code, rec.Body)
	}
	if sum, slug := fileSum(t, f.b.DB, id, "clip.mp4"); sum != hexSum(data) || slug != row.Slug {
		t.Fatalf("clip.mp4 = %s %s, want hank's bytes under slug %s", sum, slug, row.Slug)
	}

	f.other = &metadb.Rights{Add: true, Edit: true}
	id, _ = f.trip(t)
	if rec := putRange(t, f.h, hank, id, "clip.mp4", "sess-hank", 0, 4, 8, data[:4]); rec.Code != http.StatusAccepted {
		t.Fatalf("hank's first chunk = %d %s", rec.Code, rec.Body)
	}
	if rec := f.do(t, "PUT", "/api/shares/"+id+"/files/clip.mp4", olga, "olga's"); rec.Code != http.StatusCreated {
		t.Fatalf("olga with Edit over hank's upload = %d %s", rec.Code, rec.Body)
	}
	if sum, _ := fileSum(t, f.b.DB, id, "clip.mp4"); sum != hexSum([]byte("olga's")) {
		t.Fatalf("clip.mp4 holds %s, want olga's bytes", sum)
	}
}

// Edit replaces a file the share holds, keeping its link, and, since it
// includes Add, adds new paths and fills a declared one still pending.
func TestEditCanReplace(t *testing.T) {
	f := newRightsFix(t, metadb.Rights{Edit: true})
	id, _ := f.trip(t)
	hank := f.tok[callerHolder]
	sum, slug := fileSum(t, f.b.DB, id, "a.jpg")

	if rec := f.do(t, "PUT", "/api/shares/"+id+"/files/a.jpg", hank, "changed!"); rec.Code != http.StatusCreated {
		t.Fatalf("hank's replace = %d %s", rec.Code, rec.Body)
	}
	if s, sl := fileSum(t, f.b.DB, id, "a.jpg"); s == sum || sl != slug {
		t.Fatalf("after hank's replace a.jpg is %s %s, want new bytes under slug %s", s, sl, slug)
	}
	if rec := postBatch(t, f.h, id, hank, tarOf(t, map[string]string{"dir/b.txt": "bravo two"}, nil), ""); rec.Code != http.StatusOK {
		t.Fatalf("hank's batch replace = %d %s", rec.Code, rec.Body)
	}
	if rec := f.do(t, "PUT", "/api/shares/"+id+"/files/new.txt", hank, "new"); rec.Code != http.StatusCreated {
		t.Fatalf("hank's new file = %d %s", rec.Code, rec.Body)
	}
	if rec := postBatch(t, f.h, id, hank, tarOf(t, map[string]string{"new2.txt": "new"}, nil), ""); rec.Code != http.StatusOK {
		t.Fatalf("hank's new file in a batch = %d %s", rec.Code, rec.Body)
	}
	fileSum(t, f.b.DB, id, "new2.txt")
	declared, _ := f.share(t, `{"name":"clip","files":[{"path":"p.txt","size":3}]}`)
	if rec := f.do(t, "PUT", "/api/shares/"+declared+"/files/p.txt", hank, "pal"); rec.Code != http.StatusCreated {
		t.Fatalf("hank's upload of a declared path = %d %s", rec.Code, rec.Body)
	}
}

// A publish's commit holds every path to the switch it needs, a new path
// Add, a replaced or deleted one Edit, and refuses the whole
// commit when one is missing: nothing goes live, nothing goes, and the
// publish stays open to be committed without it.
func TestAGranteesPublishNeedsEachRight(t *testing.T) {
	stage := func(t *testing.T, f *rightsFix, tok, id, pid string, files ...string) {
		t.Helper()
		for i := 0; i+1 < len(files); i += 2 {
			rec := f.do(t, "PUT", "/api/shares/"+id+"/files/"+files[i]+"?publish="+pid, tok, files[i+1])
			if rec.Code != http.StatusCreated {
				t.Fatalf("staging %s = %d %s", files[i], rec.Code, rec.Body)
			}
		}
	}
	commit := func(t *testing.T, f *rightsFix, tok, id, pid, body string) *httptest.ResponseRecorder {
		t.Helper()
		return f.do(t, "POST", "/api/shares/"+id+"/publishes/"+pid+"/commit", tok, body)
	}

	t.Run("replace without Edit", func(t *testing.T) {
		f := newRightsFix(t, metadb.Rights{Add: true})
		id, _ := f.trip(t)
		hank := f.tok[callerHolder]
		sum, _ := fileSum(t, f.b.DB, id, "a.jpg")
		pid := openPublish(t, f.h, hank, id)
		stage(t, f, hank, id, pid, "new.txt", "new")
		wantRefusal(t, "hank's staging over a.jpg", f.do(t, "PUT", "/api/shares/"+id+"/files/a.jpg?publish="+pid, hank, "changed!"),
			http.StatusForbidden, "not-allowed")
		wantRefusal(t, "hank's staged batch over a.jpg", postBatchTo(t, f.h, id, pid, hank, tarOf(t, map[string]string{"a.jpg": "changed!"}, nil)),
			http.StatusForbidden, "not-allowed")
		// The owner may stage into any publish on the share; the commit
		// still holds hank's switches.
		stage(t, f, f.tok[callerOwner], id, pid, "a.jpg", "changed!")
		wantRefusal(t, "the commit", commit(t, f, hank, id, pid, `{"files":["new.txt","a.jpg"]}`), http.StatusForbidden, "not-allowed")
		noFile(t, f.b.DB, id, "new.txt")
		if s, _ := fileSum(t, f.b.DB, id, "a.jpg"); s != sum {
			t.Fatal("a.jpg changed under a refused commit")
		}
		if rec := commit(t, f, hank, id, pid, `{"files":["new.txt"]}`); rec.Code != http.StatusOK {
			t.Fatalf("the commit of new.txt alone = %d %s", rec.Code, rec.Body)
		}
		fileSum(t, f.b.DB, id, "new.txt")
	})

	t.Run("delete without Edit", func(t *testing.T) {
		f := newRightsFix(t, metadb.Rights{Add: true})
		id, _ := f.trip(t)
		hank := f.tok[callerHolder]
		pid := openPublish(t, f.h, hank, id)
		stage(t, f, hank, id, pid, "c.txt", "charlie")
		wantRefusal(t, "the commit", commit(t, f, hank, id, pid, `{"files":["c.txt"],"delete":["dir/b.txt"]}`),
			http.StatusForbidden, "not-allowed")
		noFile(t, f.b.DB, id, "c.txt")
		fileSum(t, f.b.DB, id, "dir/b.txt")
		if rec := commit(t, f, hank, id, pid, `{"files":["c.txt"]}`); rec.Code != http.StatusOK {
			t.Fatalf("the commit without the delete = %d %s", rec.Code, rec.Body)
		}
		fileSum(t, f.b.DB, id, "c.txt")
	})

	t.Run("Edit adds, replaces and deletes", func(t *testing.T) {
		f := newRightsFix(t, metadb.Rights{Edit: true})
		id, _ := f.trip(t)
		hank := f.tok[callerHolder]
		pid := openPublish(t, f.h, hank, id)
		stage(t, f, hank, id, pid, "c.txt", "charlie", "a.jpg", "changed!")
		if rec := commit(t, f, hank, id, pid, `{"files":["c.txt","a.jpg"],"delete":["dir/b.txt"]}`); rec.Code != http.StatusOK {
			t.Fatalf("the add, replace and delete = %d %s", rec.Code, rec.Body)
		}
		fileSum(t, f.b.DB, id, "c.txt")
		noFile(t, f.b.DB, id, "dir/b.txt")
	})
}

// A publish is named by the person who opened it and by the share's owner:
// another grantee can neither stage into it, ask about it, commit it nor
// abort it, and its opener aborts it.
func TestAGranteeAbortsOnlyTheirOwnPublish(t *testing.T) {
	f := newRightsFix(t, metadb.Rights{Add: true})
	id, _ := f.trip(t)
	if _, _, _, err := f.b.DB.PutGrants(id, []metadb.GrantInput{
		{Kind: metadb.GrantUser, Name: "vera", Rights: metadb.Rights{Add: true}},
	}, metadb.GrantOpts{By: "alice"}); err != nil {
		t.Fatal(err)
	}
	alice, hank, vera := f.tok[callerOwner], f.tok[callerHolder], f.tok[callerViewer]
	pa, ph, pv := openPublish(t, f.h, alice, id), openPublish(t, f.h, hank, id), openPublish(t, f.h, vera, id)
	base := "/api/shares/" + id

	for _, pid := range []string{pa, pv} {
		wantRefusal(t, "hank's stage into another's publish", f.do(t, "PUT", base+"/files/x.txt?publish="+pid, hank, "x"),
			http.StatusNotFound, "no-such-publish")
		wantRefusal(t, "hank's status in another's publish", f.do(t, "GET", base+"/uploads/x.txt?publish="+pid+"&session=hank-session", hank, ""),
			http.StatusNotFound, "no-such-publish")
		wantRefusal(t, "hank's commit of another's publish", f.do(t, "POST", base+"/publishes/"+pid+"/commit", hank, `{"files":["x.txt"]}`),
			http.StatusNotFound, "no-such-publish")
		wantRefusal(t, "hank's abort of another's publish", f.do(t, "DELETE", base+"/publishes/"+pid, hank, ""),
			http.StatusNotFound, "no-such-publish")
	}
	if rec := f.do(t, "DELETE", base+"/publishes/"+ph, hank, ""); rec.Code != http.StatusNoContent {
		t.Fatalf("hank's abort of his own = %d %s", rec.Code, rec.Body)
	}
	if rec := f.do(t, "PUT", base+"/files/v.txt?publish="+pv, alice, "victor"); rec.Code != http.StatusCreated {
		t.Fatalf("alice's stage into vera's publish = %d %s", rec.Code, rec.Body)
	}
	for _, pid := range []string{pv, pa} {
		if rec := f.do(t, "DELETE", base+"/publishes/"+pid, alice, ""); rec.Code != http.StatusNoContent {
			t.Fatalf("alice's abort of %s = %d %s", pid, rec.Code, rec.Body)
		}
	}
	if f.b.FS.HasOpenPublish(id) {
		t.Fatal("a publish is still open")
	}
}

// Each upload, batch, publish and new folder a grantee commits lands in the
// share's history once, naming them, with the path or the number of files;
// the owner's own make none.
func TestGranteeUploadsAreInTheHistory(t *testing.T) {
	f := newRightsFix(t, metadb.Rights{Add: true, Edit: true})
	id, _ := f.trip(t)
	alice, hank := f.tok[callerOwner], f.tok[callerHolder]
	base := "/api/shares/" + id
	must := func(rec *httptest.ResponseRecorder, want int) {
		t.Helper()
		if rec.Code != want {
			t.Fatalf("= %d %s, want %d", rec.Code, rec.Body, want)
		}
	}
	must(f.do(t, "PUT", base+"/files/x.txt", alice, "xray"), http.StatusCreated)
	must(f.do(t, "PUT", base+"/files/one.txt", hank, "one"), http.StatusCreated)
	must(f.do(t, "PUT", base+"/files/one.txt", hank, "one again"), http.StatusCreated)
	must(postBatch(t, f.h, id, hank, tarOf(t, map[string]string{"b1.txt": "b1", "b2.txt": "b2"}, []string{"b1.txt", "b2.txt"}), ""), http.StatusOK)
	must(postBatch(t, f.h, id, hank, tarOf(t, map[string]string{"b3.txt": "b3"}, nil), ""), http.StatusOK)
	must(postBatch(t, f.h, id, alice, tarOf(t, map[string]string{"b4.txt": "b4"}, nil), ""), http.StatusOK)
	pid := openPublish(t, f.h, hank, id)
	for _, p := range []string{"p1.txt", "p2.txt", "p3.txt"} {
		must(f.do(t, "PUT", base+"/files/"+p+"?publish="+pid, hank, p), http.StatusCreated)
	}
	must(f.do(t, "POST", base+"/publishes/"+pid+"/commit", hank, `{"files":["p1.txt","p2.txt","p3.txt"],"delete":["x.txt"]}`), http.StatusOK)
	must(f.do(t, "POST", base+"/folders", hank, `{"path":"later"}`), http.StatusOK)
	mine := openPublish(t, f.h, alice, id)
	must(f.do(t, "PUT", base+"/files/p4.txt?publish="+mine, alice, "p4"), http.StatusCreated)
	must(f.do(t, "POST", base+"/publishes/"+mine+"/commit", alice, `{"files":["p4.txt"]}`), http.StatusOK)

	events, err := f.b.DB.ShareEvents(id, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for i := len(events) - 1; i >= 0; i-- {
		e := events[i]
		if e.Action == metadb.ShareEventGrant {
			continue
		}
		got = append(got, e.Actor+" "+e.Action+" "+e.Detail)
	}
	want := []string{
		"hank upload one.txt",
		"hank upload one.txt",
		"hank upload 2 files",
		"hank upload b3.txt",
		"hank upload 3 files",
		"hank delete x.txt",
		"hank upload later",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("history:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// A gallery tile strangers see is changed only with Edit: Add alone sets a
// tile for a file that has none, one at a time or in a batch, and is refused
// over a tile that exists; Edit replaces it.
func TestATileThatExistsNeedsEdit(t *testing.T) {
	small, big := aJPEG(t, 8, 6), aJPEG(t, 16, 12)
	put := func(f *rightsFix, tok, id, slug string, data []byte) *httptest.ResponseRecorder {
		return f.do(t, "PUT", "/api/shares/"+id+"/thumbs/"+slug, tok, string(data))
	}
	tile := func(f *rightsFix, id, slug string) []byte {
		t.Helper()
		data, err := f.b.FS.Thumb(id, slug)
		if err != nil {
			t.Fatalf("tile %s: %v", slug, err)
		}
		return data
	}

	f := newRightsFix(t, metadb.Rights{Add: true})
	id, a := f.trip(t)
	_, b := fileSum(t, f.b.DB, id, "dir/b.txt")
	hank := f.tok[callerHolder]
	if rec := put(f, f.tok[callerOwner], id, a, small); rec.Code != http.StatusNoContent {
		t.Fatalf("alice's tile = %d %s", rec.Code, rec.Body)
	}
	wantRefusal(t, "hank's tile over alice's", put(f, hank, id, a, big), http.StatusForbidden, "not-allowed")
	if !bytes.Equal(tile(f, id, a), small) {
		t.Fatal("hank's refused tile replaced alice's")
	}
	// A file of alice's with no tile is not hank's to put one on; a file
	// hank uploaded is, once.
	wantRefusal(t, "hank's tile on alice's file that has none", put(f, hank, id, b, small), http.StatusForbidden, "not-allowed")
	if _, err := f.b.FS.Thumb(id, b); err == nil {
		t.Fatal("hank's refused tile landed on alice's file")
	}
	uploadFile(t, f.h, hank, id, "c.txt", "charlie")
	_, c := fileSum(t, f.b.DB, id, "c.txt")
	uploadFile(t, f.h, hank, id, "d.txt", "delta")
	_, d := fileSum(t, f.b.DB, id, "d.txt")
	if rec := put(f, hank, id, d, small); rec.Code != http.StatusNoContent {
		t.Fatalf("hank's tile on his own upload = %d %s", rec.Code, rec.Body)
	}
	wantRefusal(t, "hank's second tile on his own upload", put(f, hank, id, d, big), http.StatusForbidden, "not-allowed")
	rec := f.do(t, "POST", "/api/shares/"+id+"/thumbs", hank,
		thumbTar(t, [][2]any{{a + ".jpg", big}, {b + ".jpg", big}, {c + ".jpg", small}, {d + ".jpg", big}}))
	var res sidecarBatchResult
	unmarshal(t, rec, &res)
	if rec.Code != http.StatusOK || res.Stored != 1 || len(res.Skipped) != 3 {
		t.Fatalf("hank's batch = %d %s, want c stored and a, b, d skipped", rec.Code, rec.Body)
	}
	if !bytes.Equal(tile(f, id, a), small) || !bytes.Equal(tile(f, id, c), small) || !bytes.Equal(tile(f, id, d), small) {
		t.Fatal("hank's batch replaced a tile")
	}
	if _, err := f.b.FS.Thumb(id, b); err == nil {
		t.Fatal("hank's batch put a tile on alice's file")
	}
	// When alice uploads over hank's file it is hers again.
	uploadFile(t, f.h, f.tok[callerOwner], id, "c.txt", "alice's now")
	if by, err := f.b.DB.CommittedBy(id, c); err != nil || by != "" {
		t.Fatalf("a file the owner uploaded over reads as %q's, %v", by, err)
	}

	e := newRightsFix(t, metadb.Rights{Edit: true})
	id, a = e.trip(t)
	if rec := put(e, e.tok[callerOwner], id, a, small); rec.Code != http.StatusNoContent {
		t.Fatalf("alice's tile = %d %s", rec.Code, rec.Body)
	}
	if rec := put(e, e.tok[callerHolder], id, a, big); rec.Code != http.StatusNoContent {
		t.Fatalf("an Edit holder's tile over alice's = %d %s", rec.Code, rec.Body)
	}
	if !bytes.Equal(tile(e, id, a), big) {
		t.Fatal("the Edit holder's tile did not land")
	}
}

// An upload's session is shown only to the share's owner and to a caller
// who names it: a grantee asking about a committed file, or a part still
// arriving, under another session reads none.
func TestAStatusShowsASessionOnlyToWhoNamedIt(t *testing.T) {
	f := newRightsFix(t, metadb.Rights{Add: true, Edit: true})
	id, _ := f.trip(t)
	alice, hank := f.tok[callerOwner], f.tok[callerHolder]
	status := func(tok, rel, session string) map[string]any {
		t.Helper()
		rec := f.do(t, "GET", "/api/shares/"+id+"/uploads/"+rel+"?session="+session, tok, "")
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d %s", rec.Code, rec.Body)
		}
		var out map[string]any
		unmarshal(t, rec, &out)
		return out
	}
	// a.jpg was committed by alice's upload under "test-session".
	for _, session := range []string{"hank-session", "guessed-one"} {
		if got := status(hank, "a.jpg", session); got["complete"] != true || got["session"] != nil {
			t.Fatalf("hank's status under %s = %v, want complete with no session", session, got)
		}
	}
	if got := status(hank, "a.jpg", "test-session"); got["session"] != "test-session" {
		t.Fatalf("hank's status naming the session = %v", got)
	}
	if got := status(alice, "a.jpg", "other-session"); got["session"] != "test-session" {
		t.Fatalf("alice's status = %v, want the session that committed it", got)
	}

	data := []byte("alice's own bytes")
	if rec := putRange(t, f.h, alice, id, "p.txt", "alice-session", 0, 5, len(data), data[0:5]); rec.Code != http.StatusAccepted {
		t.Fatalf("alice's first range = %d %s", rec.Code, rec.Body)
	}
	if got := status(hank, "p.txt", "hank-session"); got["complete"] != false || got["session"] != nil || got["missing"] != nil {
		t.Fatalf("hank's status of alice's part = %v, want offset 0 and nothing of hers", got)
	}
}

// A grantee who does not hold another person's upload session cannot write
// into the part that session is staging: holding Add, their range is
// refused and the part stays as staged; holding Edit, it starts the part
// over under their own session. Either way the other person's upload,
// resumed, commits their bytes alone.
func TestAGranteeCannotWriteIntoAnotherSessionsPart(t *testing.T) {
	for _, c := range []struct {
		name   string
		r      metadb.Rights
		offset float64
	}{
		{"Add", metadb.Rights{Add: true}, 5},
		{"Edit", metadb.Rights{Add: true, Edit: true}, 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newRightsFix(t, c.r)
			id, _ := f.trip(t)
			alice, hank := f.tok[callerOwner], f.tok[callerHolder]
			data := []byte("alice's own bytes")
			if rec := putRange(t, f.h, alice, id, "p.txt", "alice-session", 0, 5, len(data), data[0:5]); rec.Code != http.StatusAccepted {
				t.Fatalf("alice's first range = %d %s", rec.Code, rec.Body)
			}
			theirs := []byte("hank's spliced in!")[:len(data)]
			rec := putRange(t, f.h, hank, id, "p.txt", "hank-session", 5, len(data), len(theirs), theirs[5:len(data)])
			if c.r.Edit && rec.Code != http.StatusAccepted {
				t.Fatalf("hank's range = %d %s", rec.Code, rec.Body)
			}
			if !c.r.Edit {
				wantRefusal(t, "hank's range over alice's upload", rec, http.StatusForbidden, "not-allowed")
			}
			rec = f.do(t, "GET", "/api/shares/"+id+"/uploads/p.txt?session=alice-session", alice, "")
			var st map[string]any
			unmarshal(t, rec, &st)
			if st["complete"] != false || st["offset"] != c.offset {
				t.Fatalf("alice's status after hank's range = %s, want offset %v", rec.Body, c.offset)
			}
			if rec := putRange(t, f.h, alice, id, "p.txt", "alice-session", 0, len(data), len(data), data[0:len(data)]); rec.Code != http.StatusCreated {
				t.Fatalf("alice's whole upload = %d %s", rec.Code, rec.Body)
			}
			if got, _ := fileSum(t, f.b.DB, id, "p.txt"); got != hexSum(data) {
				t.Fatal("p.txt holds bytes other than alice's")
			}
		})
	}
}

// The open-publish limit is each opener's own: a grantee holding the most
// leaves the owner able to open one on the same share, and only the
// grantee's next is refused.
func TestThePublishLimitIsEachOpenersOwn(t *testing.T) {
	f := newRightsFix(t, metadb.Rights{Add: true})
	id, _ := f.trip(t)
	hank := f.tok[callerHolder]
	for i := 0; i < publishMaxOpen; i++ {
		openPublish(t, f.h, hank, id)
	}
	wantRefusal(t, "hank's ninth", f.do(t, "POST", "/api/shares/"+id+"/publishes", hank, `{}`), http.StatusConflict, "publish-limit")
	openPublish(t, f.h, f.tok[callerOwner], id)
	if n := f.b.FS.OpenPublishes("hank"); n != publishMaxOpen {
		t.Fatalf("hank holds %d open publishes, want %d", n, publishMaxOpen)
	}
	if n := f.b.FS.OpenPublishes("alice"); n != 1 {
		t.Fatalf("alice holds %d open publishes, want 1", n)
	}
}

// A poster an Edit holder sets is the owner's bytes, so the owner's full
// quota refuses it in the words every grantee's quota refusal uses, naming
// none of the owner's numbers; the owner's own refusal keeps them.
func TestAGranteesPosterRefusalNamesNoOwnerNumbers(t *testing.T) {
	f := newRightsFix(t, metadb.Rights{Edit: true})
	id, _ := f.trip(t)
	setQuota(t, f.b.DB, "alice", committedBytes(t, f.b.DB, "alice")+10)
	poster := string(aJPEG(t, 16, 12))

	rec := f.do(t, "PUT", "/api/shares/"+id+"/poster", f.tok[callerHolder], poster)
	wantRefusal(t, "hank's poster", rec, http.StatusInsufficientStorage, "quota")
	ownerFull(t, "hank's poster", rec)
	rec = f.do(t, "PUT", "/api/shares/"+id+"/poster", f.tok[callerOwner], poster)
	wantRefusal(t, "alice's poster", rec, http.StatusInsufficientStorage, "quota")
	if !strings.ContainsAny(rec.Body.String(), "0123456789") {
		t.Fatalf("alice's own poster refusal lost its numbers: %s", rec.Body)
	}
}

// The account's held space is the owner's account on someone else's upload:
// a grantee reads it as the owner's, still a no-space refusal; the owner
// reads it unchanged.
func TestAHeldRefusalNamesTheOwnerToAGrantee(t *testing.T) {
	held := fmt.Errorf("window: %w", sharefs.ErrAccountHeld)
	got := quotaFor(shareAccess{Access: metadb.Access{View: true}}, held)
	if !errors.Is(got, sharefs.ErrNoSpace) || strings.Contains(got.Error(), "this account") ||
		!strings.Contains(got.Error(), "the share's owner's uploads") {
		t.Fatalf("a grantee reads %q, want the owner's held space as no-space", got)
	}
	if got := quotaFor(shareAccess{Access: ownerAccess}, held); got != held {
		t.Fatalf("the owner reads %q, want %q", got, held)
	}
}

// An upload carrying ?replaces= asks for the rights it uses, judged by the
// state of its own path and of the row it names: a new path, or a pending
// row the caller declared ("own"), replacing nothing takes Add; a committed
// one, or a pending row the owner declared ("pending"), Edit; replacing
// another committed file takes Edit, and so does replacing a row still
// pending (a declared slot, or another upload in flight, whose slug may
// already be in links), which takes it away from whoever was filling it; a
// name holding no row replaces nothing. The table runs every level over
// every state, the owner's row as the reference that is always allowed (the
// owner fills a declared slot this way), and checks the answer and what the
// rows and the disk hold after.
func TestAGranteesReplaceNeedsTheRightsItUses(t *testing.T) {
	type state struct{ path, replaces string }
	A, E := metadb.Rights{Add: true}, metadb.Rights{Add: true, Edit: true}
	need := map[state]metadb.Rights{
		{"new", "absent"}: A, {"new", "same"}: A, {"new", "committed"}: E, {"new", "pending"}: E, {"new", "missing"}: A,
		{"own", "absent"}: A, {"own", "same"}: A, {"own", "committed"}: E, {"own", "pending"}: E, {"own", "missing"}: A,
		{"pending", "absent"}: E, {"pending", "same"}: E, {"pending", "committed"}: E, {"pending", "pending"}: E, {"pending", "missing"}: E,
		{"committed", "absent"}: E, {"committed", "same"}: E, {"committed", "committed"}: E, {"committed", "pending"}: E,
		{"committed", "missing"}: E,
	}
	sets := []struct {
		name  string
		owner bool
		r     metadb.Rights
	}{
		{"owner", true, metadb.Rights{}},
		{"View", false, metadb.Rights{}},
		{"View+Share", false, metadb.Rights{Share: true}},
		{"Add", false, metadb.Rights{Add: true}},
		{"Edit", false, metadb.Rights{Add: true, Edit: true}},
	}
	const body = "the new bytes"
	sum := fmt.Sprintf("%x", sha256.Sum256([]byte(body)))
	for _, set := range sets {
		t.Run(set.name, func(t *testing.T) {
			f := newRightsFix(t, set.r)
			tok := f.tok[callerHolder]
			if set.owner {
				tok = f.tok[callerOwner]
			}
			for st, needs := range need {
				id, _ := f.share(t, `{"name":"Trip","folder":true}`, "a.jpg", "photo a", "b.txt", "bravo")
				aSum, aSlug := fileSum(t, f.b.DB, id, "a.jpg")
				rel := "n.txt"
				switch st.path {
				case "pending":
					if _, err := f.b.DB.DeclareFile(id, rel, int64(len(body))); err != nil {
						t.Fatal(err)
					}
				case "own":
					// The caller's own upload in flight, which only a caller
					// who may add a file can have declared.
					var as *metadb.Rights
					if !set.owner {
						r := set.r.HeldBy(rightsCallers[callerHolder])
						as = &r
					}
					_, err := f.b.DB.DeclareFileAs(id, rel, int64(len(body)), as)
					if errors.Is(err, metadb.ErrNotAllowed) && !set.r.Add {
						continue
					}
					if err != nil {
						t.Fatal(err)
					}
				case "committed":
					rel = "b.txt"
				}
				bSum, bSlug := fileSum(t, f.b.DB, id, "b.txt")
				what := fmt.Sprintf("%s: a %s path, replaces %s", set.name, st.path, st.replaces)
				slot, err := f.b.DB.DeclareFile(id, "slot.mp4", 99)
				if err != nil {
					t.Fatal(err)
				}
				slotKept := func() {
					t.Helper()
					if got, err := f.b.DB.File(id, "slot.mp4"); err != nil || !got.Pending || got.Slug != slot.Slug {
						t.Fatalf("%s: the declared slot = %+v, %v, want it pending under slug %s", what, got, err, slot.Slug)
					}
				}
				q := map[string]string{"absent": "", "same": "?replaces=" + rel, "committed": "?replaces=a.jpg",
					"pending": "?replaces=slot.mp4", "missing": "?replaces=gone.txt"}[st.replaces]
				rec := f.do(t, "PUT", "/api/shares/"+id+"/files/"+rel+q, tok, body)
				allowed := set.owner || needs.Within(set.r)
				aKept := func() {
					t.Helper()
					if s, sl := fileSum(t, f.b.DB, id, "a.jpg"); s != aSum || sl != aSlug {
						t.Fatalf("%s: a.jpg is %s %s, want it as it was", what, s, sl)
					}
					if _, err := f.b.FS.Stat(id, "a.jpg"); err != nil {
						t.Fatalf("%s: a.jpg's bytes: %v", what, err)
					}
				}
				if !allowed {
					wantRefusal(t, what, rec, http.StatusForbidden, "not-allowed")
					aKept()
					slotKept()
					if s, sl := fileSum(t, f.b.DB, id, "b.txt"); s != bSum || sl != bSlug {
						t.Fatalf("%s: b.txt changed: %s %s", what, s, sl)
					}
					switch st.path {
					case "new":
						noFile(t, f.b.DB, id, rel)
					case "pending", "own":
						if got, err := f.b.DB.File(id, rel); err != nil || !got.Pending {
							t.Fatalf("%s: the declared path = %+v, %v, want it still pending", what, got, err)
						}
					}
					continue
				}
				wantCode := http.StatusCreated
				if st.replaces == "missing" {
					wantCode = http.StatusBadRequest
				}
				if rec.Code != wantCode {
					t.Fatalf("%s = %d %s, want %d", what, rec.Code, rec.Body, wantCode)
				}
				got, gotSlug := fileSum(t, f.b.DB, id, rel)
				if got != sum {
					t.Fatalf("%s: %s holds %s, want the new bytes", what, rel, got)
				}
				switch st.replaces {
				case "committed":
					noFile(t, f.b.DB, id, "a.jpg")
					if _, err := f.b.FS.Stat(id, "a.jpg"); !errors.Is(err, sharefs.ErrNotFound) {
						t.Fatalf("%s: a.jpg's bytes after the replace: %v, want gone", what, err)
					}
					if gotSlug != aSlug {
						t.Fatalf("%s: %s's slug %s, want a.jpg's %s", what, rel, gotSlug, aSlug)
					}
					slotKept()
				case "pending":
					aKept()
					noFile(t, f.b.DB, id, "slot.mp4")
					if gotSlug != slot.Slug {
						t.Fatalf("%s: %s's slug %s, want the declared slot's %s", what, rel, gotSlug, slot.Slug)
					}
				default:
					aKept()
					slotKept()
				}
				if rel != "b.txt" {
					if s, sl := fileSum(t, f.b.DB, id, "b.txt"); s != bSum || sl != bSlug {
						t.Fatalf("%s: b.txt changed: %s %s", what, s, sl)
					}
				}
			}
		})
	}
}
