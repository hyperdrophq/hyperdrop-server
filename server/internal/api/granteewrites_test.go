package api

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"hyperdrop/server/internal/metadb"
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

// A colleague holding Add uploads into the owner's room: an upload that does
// not fit the owner's quota is refused before a byte lands, whatever the
// colleague's own quota, and one that fits grows the owner's usage and
// never the colleague's.
func TestAGranteesUploadCountsAgainstTheOwner(t *testing.T) {
	f := newRightsFix(t, metadb.Rights{Add: true})
	id, _ := f.share(t, `{"name":"Trip","folder":true}`, "held.bin", strings.Repeat("a", 9<<10))
	setQuota(t, f.b.DB, "alice", 10<<10)
	setQuota(t, f.b.DB, "hank", 0)
	before := committedBytes(t, f.b.DB, "alice")
	hank := f.tok[callerHolder]
	big := strings.Repeat("b", 2<<10)

	wantRefusal(t, "hank's 2 KB upload", f.do(t, "PUT", "/api/shares/"+id+"/files/big.bin", hank, big),
		http.StatusInsufficientStorage, "quota")
	noFile(t, f.b.DB, id, "big.bin")
	if n, err := f.b.FS.PartSize(id, "big.bin"); err != nil || n != 0 {
		t.Fatalf("the refused upload staged %d bytes (%v)", n, err)
	}
	wantRefusal(t, "hank's 2 KB batch", postBatch(t, f.h, id, hank, tarOf(t, map[string]string{"big.bin": big}, nil), ""),
		http.StatusInsufficientStorage, "quota")
	noFile(t, f.b.DB, id, "big.bin")
	pid := openPublish(t, f.h, hank, id)
	wantRefusal(t, "hank's 2 KB staged upload", f.do(t, "PUT", "/api/shares/"+id+"/files/big.bin?publish="+pid, hank, big),
		http.StatusInsufficientStorage, "quota")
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

// Add puts new files and folders in a share, a path declared and still
// pending included, and never replaces a file the share holds: not by its
// path, not through ?replaces= and not inside a batch.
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
	if rec := f.do(t, "PUT", "/api/shares/"+declared+"/files/p.txt", hank, "pal"); rec.Code != http.StatusCreated {
		t.Fatalf("hank's upload of a declared path = %d %s", rec.Code, rec.Body)
	}
}

// Edit replaces a file the share holds, keeping its link, and adds nothing:
// a new path and a declared one still pending are Add's.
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
	wantRefusal(t, "hank's new file", f.do(t, "PUT", "/api/shares/"+id+"/files/new.txt", hank, "new"),
		http.StatusForbidden, "not-allowed")
	noFile(t, f.b.DB, id, "new.txt")
	wantRefusal(t, "hank's new file in a batch", postBatch(t, f.h, id, hank, tarOf(t, map[string]string{"new.txt": "new"}, nil), ""),
		http.StatusForbidden, "not-allowed")
	noFile(t, f.b.DB, id, "new.txt")
	declared, _ := f.share(t, `{"name":"clip","files":[{"path":"p.txt","size":3}]}`)
	wantRefusal(t, "hank's upload of a declared path", f.do(t, "PUT", "/api/shares/"+declared+"/files/p.txt", hank, "pal"),
		http.StatusForbidden, "not-allowed")
}

// A publish's commit holds every path to the switch it needs, a new path
// Add, a replaced one Edit and a deleted one Delete, and refuses the whole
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
		stage(t, f, hank, id, pid, "new.txt", "new", "a.jpg", "changed!")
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

	t.Run("delete without Delete", func(t *testing.T) {
		f := newRightsFix(t, metadb.Rights{Add: true, Edit: true})
		id, _ := f.trip(t)
		hank := f.tok[callerHolder]
		pid := openPublish(t, f.h, hank, id)
		stage(t, f, hank, id, pid, "c.txt", "charlie", "a.jpg", "changed!")
		wantRefusal(t, "the commit", commit(t, f, hank, id, pid, `{"files":["c.txt","a.jpg"],"delete":["dir/b.txt"]}`),
			http.StatusForbidden, "not-allowed")
		noFile(t, f.b.DB, id, "c.txt")
		fileSum(t, f.b.DB, id, "dir/b.txt")
		if rec := commit(t, f, hank, id, pid, `{"files":["c.txt","a.jpg"]}`); rec.Code != http.StatusOK {
			t.Fatalf("the commit without the delete = %d %s", rec.Code, rec.Body)
		}
		fileSum(t, f.b.DB, id, "c.txt")
	})

	t.Run("new without Add", func(t *testing.T) {
		f := newRightsFix(t, metadb.Rights{Edit: true, Delete: true})
		id, _ := f.trip(t)
		hank := f.tok[callerHolder]
		pid := openPublish(t, f.h, hank, id)
		stage(t, f, hank, id, pid, "c.txt", "charlie", "a.jpg", "changed!")
		wantRefusal(t, "the commit", commit(t, f, hank, id, pid, `{"files":["c.txt","a.jpg"],"delete":["dir/b.txt"]}`),
			http.StatusForbidden, "not-allowed")
		noFile(t, f.b.DB, id, "c.txt")
		fileSum(t, f.b.DB, id, "dir/b.txt")
		if rec := commit(t, f, hank, id, pid, `{"files":["a.jpg"],"delete":["dir/b.txt"]}`); rec.Code != http.StatusOK {
			t.Fatalf("the replace and delete = %d %s", rec.Code, rec.Body)
		}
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
	f := newRightsFix(t, metadb.Rights{Add: true, Edit: true, Delete: true})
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
