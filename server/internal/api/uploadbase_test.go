package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"hyperdrop/server/internal/metadb"
)

// uploadConflicts are the paths a publish-conflict answer names.
func uploadConflicts(t *testing.T, code int, body []byte) []string {
	t.Helper()
	var out struct {
		Code      string   `json:"code"`
		Conflicts []string `json:"conflicts"`
	}
	if err := json.Unmarshal(body, &out); err != nil || code != http.StatusConflict || out.Code != "publish-conflict" {
		t.Fatalf("answered %d %s, want 409 publish-conflict", code, body)
	}
	return out.Conflicts
}

// An upload naming the version it replaces takes that version's place alone,
// whichever way the file changed since, and a refused one leaves the share
// as it was.
func TestAnUploadHeldToAVersion(t *testing.T) {
	r := newEditRig(t)
	put := func(path, query, content, session string) (int, []byte) {
		rec := putRange(t, r.h, r.bob, r.id, path+query, session, 0, len(content), len(content), []byte(content))
		return rec.Code, rec.Body.Bytes()
	}
	r.put("a.txt", "first")
	r.put("b.txt", "other")

	code, body := put("a.txt", "?base="+sha("older"), "stale", "sess-stale")
	if got := uploadConflicts(t, code, body); !slices.Equal(got, []string{"a.txt"}) {
		t.Fatalf("conflicts = %v", got)
	}
	code, body = put("a.txt", "?base=none", "stale", "sess-new")
	uploadConflicts(t, code, body)
	code, body = put("gone.txt", "?base="+sha("first"), "stale", "sess-gone")
	uploadConflicts(t, code, body)
	code, body = put("b.txt", "?replaces=a.txt&base="+sha("first"), "stale", "sess-over")
	if got := uploadConflicts(t, code, body); !slices.Equal(got, []string{"b.txt"}) {
		t.Fatalf("conflicts = %v", got)
	}
	code, body = put("c.txt", "?replaces=a.txt&base="+sha("older"), "stale", "sess-moved")
	uploadConflicts(t, code, body)
	r.holds(r.id, "a.txt", "first")
	r.holds(r.id, "b.txt", "other")
	for _, path := range []string{"gone.txt", "c.txt"} {
		r.gone(path)
	}

	if code, body = put("a.txt", "?base="+sha("first"), "second", "sess-good"); code != http.StatusCreated {
		t.Fatalf("the version it names: %d %s", code, body)
	}
	// Its answer was lost, so it is sent again: the version it named is gone
	// because it replaced it.
	if code, body = put("a.txt", "?base="+sha("first"), "second", "sess-good"); code != http.StatusCreated {
		t.Fatalf("a retry of the committed upload: %d %s", code, body)
	}
	r.holds(r.id, "a.txt", "second")
	if code, body = put("new.txt", "?base=none", "fresh", "sess-fresh"); code != http.StatusCreated {
		t.Fatalf("a new path: %d %s", code, body)
	}
	if code, body = put("c.txt", "?replaces=a.txt&base="+sha("second"), "third", "sess-rename"); code != http.StatusCreated {
		t.Fatalf("a replacement under another name: %d %s", code, body)
	}
	r.holds(r.id, "c.txt", "third")
	r.gone("a.txt")
}

// The commit decides the version again: a change made while the bytes were
// arriving is not overwritten.
func TestAnUploadIsHeldToItsVersionAtTheCommit(t *testing.T) {
	r := newEditRig(t)
	r.put("a.txt", "first")
	data := []byte("mine, in two chunks")
	path := "a.txt?base=" + sha("first")
	if rec := putRange(t, r.h, r.bob, r.id, path, "sess-two", 0, 4, len(data), data[:4]); rec.Code != http.StatusAccepted {
		t.Fatalf("the first chunk: %d %s", rec.Code, rec.Body)
	}
	r.hd.uploadWhole = func() {
		r.hd.uploadWhole = nil
		if _, err := r.b.DB.CommitFile(metadb.CommitInput{ShareID: r.id, Path: "a.txt", Size: 5, SHA256: sha("their"), Mime: "text/plain", UploadSession: "x"}); err != nil {
			t.Error(err)
		}
	}
	rec := putRange(t, r.h, r.bob, r.id, path, "sess-two", 4, len(data), len(data), data[4:])
	uploadConflicts(t, rec.Code, rec.Body.Bytes())
	if f, err := r.b.DB.File(r.id, "a.txt"); err != nil || f.SHA256 != sha("their") {
		t.Fatalf("the row is %+v, %v, want the other writer's", f, err)
	}
}

// A base that is no version is refused, never taken for none, and one names
// no version of a staged upload or of a whole share.
func TestAnUploadsBaseIsWellFormed(t *testing.T) {
	r := newEditRig(t)
	r.put("a.txt", "first")
	for _, q := range []string{"?base=", "?base=ABC", "?base=" + sha("first")[:63], "?base=" + sha("first") + "&replaceAll=1",
		"?base=none&base=" + sha("first"), "?base=%ZZ", "?publish=0f0f0f0f-0f0f-4f0f-8f0f-0f0f0f0f0f0f&base=none"} {
		rec := putRange(t, r.h, r.bob, r.id, "a.txt"+q, "sess-form", 0, 1, 1, []byte("x"))
		if rec.Code != http.StatusBadRequest && rec.Code != http.StatusNotFound {
			t.Errorf("%s: %d %s", q, rec.Code, rec.Body)
		}
	}
	r.holds(r.id, "a.txt", "first")
}

// A chunk that comes while a sibling commits the same upload is answered
// with that commit: the version it names is gone because its own upload
// replaced it.
func TestALateChunkOfACommittedUploadIsNoConflict(t *testing.T) {
	for name, base := range map[string]string{"a.txt": sha("first"), "new.txt": metadb.BaseNone} {
		r := newEditRig(t)
		r.put("a.txt", "first")
		send := func() *httptest.ResponseRecorder {
			return putRange(t, r.h, r.bob, r.id, name+"?base="+base, "sess-late", 0, 6, 6, []byte("second"))
		}
		r.hd.uploadRead = func() {
			r.hd.uploadRead = nil
			if rec := send(); rec.Code != http.StatusCreated {
				t.Errorf("the sibling: %d %s", rec.Code, rec.Body)
			}
		}
		if rec := send(); rec.Code != http.StatusCreated {
			t.Errorf("%s: the late chunk: %d %s", name, rec.Code, rec.Body)
		}
		r.holds(r.id, name, "second")
	}
}

// A replacement under another name that is held to a version commits and
// takes the old file's link at once: another write to its path comes before
// both or after both.
func TestAHeldReplacementMovesTheLinkInItsCommit(t *testing.T) {
	r := newEditRig(t)
	r.put("a.txt", "first")
	was, err := r.b.DB.File(r.id, "a.txt")
	if err != nil {
		t.Fatal(err)
	}
	r.hd.uploadCommitted = func() {
		r.hd.uploadCommitted = nil
		if f, err := r.b.DB.File(r.id, "a.txt"); !errors.Is(err, metadb.ErrNotFound) {
			t.Errorf("a.txt = %+v, %v, want its row gone with the commit", f, err)
		}
		if f, err := r.b.DB.File(r.id, "c.txt"); err != nil || f.Slug != was.Slug {
			t.Errorf("c.txt = %+v, %v, want a.txt's link", f, err)
		}
	}
	rec := putRange(t, r.h, r.bob, r.id, "c.txt?replaces=a.txt&base="+sha("first"), "sess-link", 0, 4, 4, []byte("mine"))
	if rec.Code != http.StatusCreated {
		t.Fatalf("answered %d %s", rec.Code, rec.Body)
	}
	r.holds(r.id, "c.txt", "mine")
	if _, err := os.Stat(filepath.Join(r.b.FS.DataDir(), "shares", r.id, "files", "a.txt")); !os.IsNotExist(err) {
		t.Errorf("the replaced file's bytes stayed: %v", err)
	}
}

// The tile that goes with a replaced file is the one of the link the commit
// moved, though another file of the same bytes took the path meanwhile.
func TestAHeldReplacementDropsTheTileOfTheLinkItMoved(t *testing.T) {
	r := newEditRig(t)
	r.put("a.jpg", "same")
	r.put("b.jpg", "same")
	a, _ := r.b.DB.File(r.id, "a.jpg")
	b, _ := r.b.DB.File(r.id, "b.jpg")
	dir, err := r.b.FS.ShareDir(r.id)
	if err != nil {
		t.Fatal(err)
	}
	tile := func(slug string) string { return filepath.Join(dir, "thumbs", slug+".jpg") }
	if err := os.MkdirAll(filepath.Join(dir, "thumbs"), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, f := range []metadb.File{a, b} {
		if err := os.WriteFile(tile(f.Slug), []byte("tile"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	r.hd.uploadWhole = func() {
		r.hd.uploadWhole = nil
		for _, m := range [][2]string{{"a.jpg", "backup.jpg"}, {"b.jpg", "a.jpg"}} {
			if out, isErr := r.call(r.agent, "move_file", map[string]any{"from": m[0], "to": m[1]}); isErr {
				t.Errorf("move %v: %v", m, out)
			}
		}
	}
	rec := putRange(t, r.h, r.bob, r.id, "c.jpg?replaces=a.jpg&base="+sha("same"), "sess-tile", 0, 4, 4, []byte("mine"))
	if rec.Code != http.StatusCreated {
		t.Fatalf("answered %d %s", rec.Code, rec.Body)
	}
	if _, err := os.Stat(tile(b.Slug)); !os.IsNotExist(err) {
		t.Errorf("the replaced picture's tile stayed: %v", err)
	}
	if _, err := os.Stat(tile(a.Slug)); err != nil {
		t.Errorf("the renamed picture lost its tile: %v", err)
	}
}

// A repeat of a held replacement answers its commit, and leaves alone a file
// put at the replaced path since.
func TestARepeatedHeldReplacementTakesNothingMore(t *testing.T) {
	r := newEditRig(t)
	if _, _, err := r.b.DB.DeclareFileOwned(r.id, "old.txt", 4, nil); err != nil {
		t.Fatal(err)
	}
	was, err := r.b.DB.File(r.id, "old.txt")
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		rec := putRange(t, r.h, r.bob, r.id, "new.txt?replaces=old.txt&base=none", "sess-slot", 0, 4, 4, []byte("mine"))
		if rec.Code != http.StatusCreated {
			t.Fatalf("answered %d %s", rec.Code, rec.Body)
		}
		if f, err := r.b.DB.File(r.id, "new.txt"); err != nil || f.Slug != was.Slug {
			t.Fatalf("new.txt = %+v, %v, want old.txt's link", f, err)
		}
		if _, _, err := r.b.DB.DeclareFileOwned(r.id, "old.txt", 4, nil); err != nil {
			t.Fatal(err)
		}
	}
	if f, err := r.b.DB.File(r.id, "old.txt"); err != nil || !f.Pending {
		t.Fatalf("the new upload's row = %+v, %v", f, err)
	}
}

// Empty uploads stage nothing, so two of one session both reach the commit:
// the later one is answered with the earlier's.
func TestALateEmptyUploadIsNoConflict(t *testing.T) {
	r := newEditRig(t)
	send := func() *httptest.ResponseRecorder {
		return putRange(t, r.h, r.bob, r.id, "empty.txt?base=none", "sess-empty", 0, 0, 0, nil)
	}
	r.hd.uploadWhole = func() {
		r.hd.uploadWhole = nil
		if rec := send(); rec.Code != http.StatusCreated {
			t.Errorf("the sibling: %d %s", rec.Code, rec.Body)
		}
	}
	if rec := send(); rec.Code != http.StatusCreated {
		t.Errorf("the late upload: %d %s", rec.Code, rec.Body)
	}
	r.holds(r.id, "empty.txt", "")
}

// A repeat of a replacement under another name that comes between its commit
// and the move of the link is never told the upload is done before the link
// moved, and the two together move it once.
func TestARepeatedReplaceAnswersOnlyAMovedLink(t *testing.T) {
	r := newEditRig(t)
	r.put("a.txt", "first")
	was, err := r.b.DB.File(r.id, "a.txt")
	if err != nil {
		t.Fatal(err)
	}
	send := func() *httptest.ResponseRecorder {
		return putRange(t, r.h, r.bob, r.id, "c.txt?replaces=a.txt&base="+sha("first"), "sess-twice", 0, 4, 4, []byte("mine"))
	}
	slug := func(rec *httptest.ResponseRecorder) string {
		var out struct {
			Slug string `json:"slug"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || rec.Code != http.StatusCreated {
			t.Errorf("answered %d %s", rec.Code, rec.Body)
		}
		return out.Slug
	}
	// The repeat has passed the first read when the commit lands, then comes
	// again as a client told to ask does.
	r.hd.uploadRead = func() {
		r.hd.uploadRead = nil
		r.hd.uploadCommitted = func() {
			r.hd.uploadCommitted = nil
			if got := slug(send()); got != was.Slug {
				t.Errorf("the repeat answered link %s, want a.txt's %s", got, was.Slug)
			}
		}
		if got := slug(send()); got != was.Slug {
			t.Errorf("the first answered link %s, want a.txt's %s", got, was.Slug)
		}
	}
	if rec := send(); rec.Code == http.StatusCreated {
		if got := slug(rec); got != was.Slug {
			t.Errorf("the late one answered link %s, want a.txt's %s", got, was.Slug)
		}
	} else if rec.Code != http.StatusConflict || strings.Contains(rec.Body.String(), "publish-conflict") {
		t.Errorf("the late one: %d %s", rec.Code, rec.Body)
	}
	r.holds(r.id, "c.txt", "mine")
	r.gone("a.txt")
}

// Without a version too, a chunk whose sibling is between the commit and the
// move of the link is told to ask again, not that the upload is done.
func TestAChunkBesideAReplaceBeingMovedIsNotDone(t *testing.T) {
	r := newEditRig(t)
	r.put("a.txt", "first")
	send := func() *httptest.ResponseRecorder {
		return putRange(t, r.h, r.bob, r.id, "c.txt?replaces=a.txt", "sess-move", 0, 4, 4, []byte("mine"))
	}
	release, done := make(chan struct{}), make(chan struct{})
	r.hd.uploadRead = func() {
		r.hd.uploadRead = nil
		committed := make(chan struct{})
		r.hd.uploadCommitted = func() { close(committed); <-release }
		go func() { defer close(done); send() }()
		<-committed
	}
	rec := send()
	close(release)
	<-done
	if rec.Code != http.StatusConflict || strings.Contains(rec.Body.String(), `"code"`) {
		t.Errorf("answered %d %s, want an uncoded 409", rec.Code, rec.Body)
	}
	r.holds(r.id, "c.txt", "mine")
}
