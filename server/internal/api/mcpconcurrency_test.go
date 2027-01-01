package api

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"hyperdrop/server/internal/metadb"
	"hyperdrop/server/internal/sharefs"
)

// What an AI app's writes do when someone else writes the same file: a rig
// lands the other write at one exact step of a tool, between the in-process
// calls it is made of, so no test here depends on timing to meet the gap.

const (
	stepRead     = "GET /api/shares/{id}/content/{path...}"
	stepReadNote = "GET /api/shares/{id}/text"
	stepOpen     = "POST /api/shares/{id}/publishes"
	stepUpload   = "PUT /api/shares/{id}/files/{path...}"
	stepCommit   = "POST /api/shares/{id}/publishes/{pid}/commit"
)

type editRig struct {
	t            *testing.T
	h            http.Handler
	hd           *handler
	b            Backend
	bob, alice   string // device tokens
	agent, other string // bob's AI app and alice's
	id           string // bob's share, which alice may edit
}

func newEditRig(t *testing.T) *editRig {
	t.Helper()
	b := testBackend(t)
	hd := newHandler(b, "2.0.0", testDomain(t), nil, Deployment{})
	r := &editRig{t: t, h: hd.routes(), hd: hd, b: b}
	r.bob, r.alice = seedUser(t, b.DB, "bob"), seedUser(t, b.DB, "alice")
	r.agent, r.other = connectAgent(t, r.h, "bob"), connectAgent(t, r.h, "alice")
	if err := b.DB.SetWhoSeesWhom(metadb.WhoEveryone, time.Now()); err != nil {
		t.Fatal(err)
	}
	r.id = createShareAs(t, r.h, r.bob, `{"name":"docs","folder":true}`)
	if added, _, result, err := b.DB.PutGrants(r.id, []metadb.GrantInput{grantTo("alice", metadb.Rights{Add: true, Edit: true})}, metadb.GrantOpts{By: "bob"}); err != nil || len(added) != 1 {
		t.Fatalf("grant: %v, %v", result, err)
	}
	return r
}

// at runs do in place of the nth call (from 1) a tool makes to the route
// step; do calls serve to let the call through. Later calls, do's own tools
// included, are served untouched unless n is 0, which is every call.
func (r *editRig) at(step string, n int, do func(w http.ResponseWriter, serve func(http.ResponseWriter))) {
	r.t.Helper()
	routes, seen := r.hd.agentMux, 0
	var mu sync.Mutex
	mux := http.NewServeMux()
	for pattern := range agentRoutes {
		mux.HandleFunc(pattern, func(w http.ResponseWriter, req *http.Request) {
			mu.Lock()
			if pattern == step {
				seen++
			}
			mine := pattern == step && (n == 0 || seen == n)
			mu.Unlock()
			if !mine {
				routes.ServeHTTP(w, req)
				return
			}
			do(w, func(w http.ResponseWriter) { routes.ServeHTTP(w, req) })
		})
	}
	r.hd.agentMux = mux
	r.t.Cleanup(func() { r.hd.agentMux = routes })
}

// before lands write just before the nth call to step.
func (r *editRig) before(step string, n int, write func()) {
	r.t.Helper()
	r.at(step, n, func(w http.ResponseWriter, serve func(http.ResponseWriter)) { write(); serve(w) })
}

func (r *editRig) put(path, content string) {
	r.t.Helper()
	r.putIn(r.id, path, content)
}

// putIn uploads as an app does. Each upload has a session of its own: one
// that repeats a session and a size is a retry, which writes nothing.
func (r *editRig) putIn(id, path, content string) {
	r.t.Helper()
	size := fmt.Sprint(len(content))
	req := httptest.NewRequest("PUT", "/api/shares/"+id+"/files/"+path, strings.NewReader(content))
	for k, v := range map[string]string{"Authorization": "Bearer " + r.bob, "Upload-Session": "app-" + randomURLToken(16),
		"Upload-Total": size, "Upload-Range": "0-" + size} {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	r.h.ServeHTTP(rec, req)
	if rec.Code != 201 {
		r.t.Errorf("upload %s: %d %s", path, rec.Code, rec.Body)
	}
}

func (r *editRig) call(agent, tool string, args map[string]any) (map[string]any, bool) {
	r.t.Helper()
	if args["id"] == nil {
		args["id"] = r.id
	}
	return callTool(r.t, r.h, agent, tool, string(toolJSON(args)))
}

func (r *editRig) edit(agent, old, new string) (map[string]any, bool) {
	r.t.Helper()
	return r.call(agent, "edit_file", map[string]any{"path": "a.txt", "old_text": old, "new_text": new})
}

// holds checks that path's row and bytes agree and are want, and that no
// publish is left open.
func (r *editRig) holds(id, path, want string) {
	r.t.Helper()
	f, err := r.b.DB.File(id, path)
	if err != nil {
		r.t.Fatalf("%s: %v", path, err)
	}
	if got, _ := publishedBytes(r.t, r.b, id, path); got != want {
		r.t.Errorf("%s holds %.80q, want %.80q", path, got, want)
	}
	if f.Pending || f.SHA256 != sha(want) || f.Size != int64(len(want)) {
		r.t.Errorf("the row of %s does not name its bytes: %+v", path, f)
	}
	r.nothingLeft(id, path)
}

// nothingLeft checks that no write of path left a part, a quota charge, a
// pending row of the share or an open publish behind.
func (r *editRig) nothingLeft(id, path string) {
	r.t.Helper()
	if n := r.b.FS.OpenPublishes("bob") + r.b.FS.OpenPublishes("alice"); n != 0 {
		r.t.Errorf("%d publishes stay open", n)
	}
	if n, err := r.b.FS.PartSize(id, path); err != nil || n != 0 {
		r.t.Errorf("a part of %d bytes stays, %v", n, err)
	}
	if n := r.b.FS.PartCharge(id, path); n != 0 {
		r.t.Errorf("%d bytes stay charged", n)
	}
	s, err := r.b.DB.Share(id)
	if err != nil {
		r.t.Fatal(err)
	}
	for _, f := range s.Files {
		if f.Pending {
			r.t.Errorf("%s stays pending", f.Path)
		}
	}
}

func refusedWith(t *testing.T, out map[string]any, refused bool, words string) {
	t.Helper()
	if msg, _ := out["error"].(string); !refused || !strings.Contains(msg, words) {
		t.Errorf("refused %v: %v, want %q", refused, out, words)
	}
}

// Another writer changes another part of the file after edit_file read it:
// both changes stay, whichever way the other one wrote.
func TestAnEditKeepsAnotherWritersChange(t *testing.T) {
	writers := map[string]func(r *editRig){
		"an upload": func(r *editRig) { r.put("a.txt", "one\nTWO\nthree\n") },
		"another account's edit": func(r *editRig) {
			if out, refused := r.edit(r.other, "two", "TWO"); refused {
				r.t.Error(out)
			}
		},
		"a whole replacement": func(r *editRig) {
			if out, refused := r.call(r.other, "replace_file_content", map[string]any{"path": "a.txt", "text": "one\nTWO\nthree\n", "overwrite": true}); refused {
				r.t.Error(out)
			}
		},
		"a publish": func(r *editRig) {
			pid := openPublish(r.t, r.h, r.alice, r.id)
			rec := doReq(r.t, r.h, "PUT", "/api/shares/"+r.id+"/files/a.txt?publish="+pid, r.alice, "one\nTWO\nthree\n")
			if rec.Code != 201 {
				r.t.Error(rec.Code, rec.Body)
			}
			rec = doReq(r.t, r.h, "POST", "/api/shares/"+r.id+"/publishes/"+pid+"/commit", r.alice, `{"files":["a.txt"]}`)
			if rec.Code != 200 {
				r.t.Error(rec.Code, rec.Body)
			}
		},
	}
	for name, write := range writers {
		for _, step := range []string{stepOpen, stepUpload, stepCommit} {
			t.Run(name+" before "+step, func(t *testing.T) {
				t.Parallel()
				r := newEditRig(t)
				r.put("a.txt", "one\ntwo\nthree\n")
				r.before(step, 1, func() { write(r) })
				if out, refused := r.edit(r.agent, "three", "THREE"); refused {
					t.Fatal(out)
				}
				r.holds(r.id, "a.txt", "one\nTWO\nTHREE\n")
			})
		}
	}
}

// An edit made again judges old_text by what the file holds then.
func TestAnEditThatLostIsJudgedOnTheNewContent(t *testing.T) {
	for name, c := range map[string]struct{ now, words string }{
		"the same words changed": {"one\n2\nthree\n", "not in the file"},
		"the words are twice":    {"two\ntwo\n", "more than once"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			r := newEditRig(t)
			r.put("a.txt", "one\ntwo\nthree\n")
			r.before(stepCommit, 1, func() { r.put("a.txt", c.now) })
			out, refused := r.edit(r.agent, "two", "zwei")
			refusedWith(t, out, refused, c.words)
			r.holds(r.id, "a.txt", c.now)
		})
	}
}

func (r *editRig) move(from, to string) {
	r.t.Helper()
	if rec := doReq(r.t, r.h, "POST", "/api/shares/"+r.id+"/move", r.bob, string(toolJSON(map[string]string{"from": from, "to": to}))); rec.Code != 200 {
		r.t.Error(rec.Code, rec.Body)
	}
}

func (r *editRig) remove(path string) {
	r.t.Helper()
	if rec := doReq(r.t, r.h, "DELETE", "/api/shares/"+r.id+"/files/"+path, r.bob, ""); rec.Code >= 300 {
		r.t.Error(rec.Code, rec.Body)
	}
}

// gone checks that nothing of path is left, neither a row nor bytes.
func (r *editRig) gone(path string) {
	r.t.Helper()
	if f, err := r.b.DB.File(r.id, path); err == nil {
		r.t.Errorf("%s is back: %+v", path, f)
	}
	if got, ok := publishedBytes(r.t, r.b, r.id, path); ok {
		r.t.Errorf("%s has bytes again: %q", path, got)
	}
	r.nothingLeft(r.id, path)
}

// A file deleted or moved away during an edit, or during a replacement held
// to its version, stays where it went.
func TestAWriteNeverBringsAFileBack(t *testing.T) {
	for _, how := range []string{"moved", "deleted"} {
		take := func(r *editRig) {
			if how == "moved" {
				r.move("a.txt", "b.txt")
			} else {
				r.remove("a.txt")
			}
		}
		check := func(r *editRig) {
			r.gone("a.txt")
			if how == "moved" {
				r.holds(r.id, "b.txt", "one two")
			}
			r.holds(r.id, "keep.txt", "keep")
		}
		rig := func(t *testing.T) *editRig {
			r := newEditRig(t)
			r.put("a.txt", "one two")
			r.put("keep.txt", "keep")
			return r
		}
		t.Run(how+" during an edit", func(t *testing.T) {
			r := rig(t)
			r.before(stepCommit, 1, func() { take(r) })
			out, refused := r.edit(r.agent, "two", "zwei")
			refusedWith(t, out, refused, "not-found")
			check(r)
		})
		for _, text := range []string{"stale", ""} {
			t.Run(fmt.Sprintf("%s during a replacement with %q", how, text), func(t *testing.T) {
				r := rig(t)
				r.hd.uploadChecked = func() { take(r) }
				out, refused := r.call(r.agent, "replace_file_content", map[string]any{"path": "a.txt", "text": text, "base_sha256": sha("one two")})
				refusedWith(t, out, refused, "changed since")
				check(r)
			})
		}
	}
}

// A file longer than one part that changes between two parts is read again.
func TestAnEditReadsAgainAFileThatChangedMidway(t *testing.T) {
	r := newEditRig(t)
	filler := strings.Repeat("filler line\n", int(contentMaxBytes)/8)
	r.put("a.txt", "alpha\n"+filler+"omega\n")
	r.before(stepRead, 2, func() { r.put("a.txt", "ALPHA\n"+filler+"omega\n") })
	opened := 0
	r.before(stepOpen, 0, func() { opened++ })
	if out, refused := r.edit(r.agent, "omega", "OMEGA"); refused {
		t.Fatal(out)
	}
	if opened != 1 {
		t.Errorf("%d publishes opened: the change was met at a commit, not in the read", opened)
	}
	r.holds(r.id, "a.txt", "ALPHA\n"+filler+"OMEGA\n")
}

func TestAnEditGivesUpOnAFileThatKeepsChanging(t *testing.T) {
	r := newEditRig(t)
	r.put("a.txt", "0 two")
	n := 0
	r.before(stepCommit, 0, func() { n++; r.put("a.txt", fmt.Sprintf("%d two", n)) })
	out, refused := r.edit(r.agent, "two", "zwei")
	refusedWith(t, out, refused, "keeps changing")
	if n != editTries {
		t.Errorf("tried %d times", n)
	}
	r.holds(r.id, "a.txt", fmt.Sprintf("%d two", n))
}

// Two accounts, whose edits do not wait for each other, edit one file: an
// edit that says it landed is in the file, one refused is not.
func TestTwoAccountsEditOneFileAtOnce(t *testing.T) {
	r := newEditRig(t)
	const each = 8
	var body strings.Builder
	for i := range 2 * each {
		fmt.Fprintf(&body, "w%02d\n", i)
	}
	r.put("a.txt", body.String())
	refused := make([]bool, 2*each)
	var wg sync.WaitGroup
	for i := range 2 * each {
		wg.Add(1)
		go func() {
			defer wg.Done()
			out, no := r.edit([]string{r.agent, r.other}[i%2], fmt.Sprintf("w%02d", i), fmt.Sprintf("DONE%02d", i))
			if refused[i] = no; no {
				refusedWith(t, out, no, "keeps changing")
			}
		}()
	}
	wg.Wait()
	want, landed := body.String(), 0
	for i, no := range refused {
		if !no {
			landed++
			want = strings.Replace(want, fmt.Sprintf("w%02d", i), fmt.Sprintf("DONE%02d", i), 1)
		}
	}
	if landed == 0 {
		t.Error("no edit landed")
	}
	r.holds(r.id, "a.txt", want)
}

// A step that fails before the commit leaves the file as it was; a commit
// whose answer is lost says the edit may have landed, and is not repeated.
func TestAnEditThatFailsPartwayKeepsTheFileWhole(t *testing.T) {
	fail := func(w http.ResponseWriter, _ func(http.ResponseWriter)) {
		writeError(w, http.StatusInsufficientStorage, "no space")
	}
	for _, step := range []string{stepOpen, stepUpload, stepCommit} {
		t.Run(step, func(t *testing.T) {
			t.Parallel()
			r := newEditRig(t)
			r.put("a.txt", "one two")
			r.at(step, 1, fail)
			out, refused := r.edit(r.agent, "two", "zwei")
			refusedWith(t, out, refused, "no space")
			r.holds(r.id, "a.txt", "one two")
		})
	}
	t.Run("the commit's answer is lost", func(t *testing.T) {
		r := newEditRig(t)
		r.put("a.txt", "two")
		commits := 0
		r.at(stepCommit, 0, func(w http.ResponseWriter, serve func(http.ResponseWriter)) {
			commits++
			serve(&agentRecorder{header: http.Header{}})
			writeError(w, http.StatusInternalServerError, "lost")
		})
		out, refused := r.edit(r.agent, "two", "two two")
		refusedWith(t, out, refused, "may still have landed")
		if commits != 1 {
			t.Errorf("%d commits", commits)
		}
		r.holds(r.id, "a.txt", "two two")
	})
}

// wholeWriter is a tool that replaces a whole file: how it is read, called,
// and which file of which share it writes.
type wholeWriter struct {
	tool, arg, id, path string
	read                func() map[string]any
}

func (r *editRig) wholeWriters() []wholeWriter {
	r.t.Helper()
	r.put("a.txt", "first")
	page := mustTool(r.t, r.h, r.agent, "share_text", `{"name":"Page","text":"first","html":true}`)
	note := mustTool(r.t, r.h, r.agent, "share_text", `{"name":"Note","text":"first"}`)
	readFile := func(id, path string) func() map[string]any {
		return func() map[string]any {
			return mustTool(r.t, r.h, r.agent, "read_file", string(toolJSON(map[string]any{"id": id, "path": path})))
		}
	}
	pageID, noteID := page["id"].(string), note["id"].(string)
	return []wholeWriter{
		{"replace_file_content", "text", r.id, "a.txt", readFile(r.id, "a.txt")},
		{"edit_page", "html", pageID, page["file"].(string), readFile(pageID, page["file"].(string))},
		{"edit_text", "text", noteID, note["file"].(string), func() map[string]any {
			return mustTool(r.t, r.h, r.agent, "read_text", `{"id":"`+noteID+`"}`)
		}},
	}
}

func (r *editRig) write(w wholeWriter, content, base string) (map[string]any, bool) {
	r.t.Helper()
	args := map[string]any{}
	if base != "" {
		args["base_sha256"] = base
	}
	return r.writeArgs(w, content, args)
}

func (r *editRig) writeArgs(w wholeWriter, content string, args map[string]any) (map[string]any, bool) {
	r.t.Helper()
	args["id"], args[w.arg] = w.id, content
	if w.tool == "replace_file_content" {
		args["path"] = w.path
	}
	return r.call(r.agent, w.tool, args)
}

// A whole replacement that names the version it was made from is refused
// once the file holds another, one that names none is refused too, and one
// that says to overwrite replaces whatever is there.
func TestAWholeReplacementHeldToTheVersionItRead(t *testing.T) {
	r := newEditRig(t)
	for _, w := range r.wholeWriters() {
		t.Run(w.tool, func(t *testing.T) {
			base, _ := w.read()["sha256"].(string)
			if base != sha("first") {
				t.Fatalf("the read answers the hash %q", base)
			}
			out, refused := r.write(w, "second", base)
			if refused || out["sha256"] != sha("second") {
				t.Fatalf("the current version was refused: %v", out)
			}
			out, refused = r.write(w, "stale", base)
			refusedWith(t, out, refused, "changed since")
			r.holds(w.id, w.path, "second")
			for _, bad := range []any{"nonsense", "", strings.ToUpper(sha("second"))} {
				out, refused = r.writeArgs(w, "stale", map[string]any{"base_sha256": bad})
				refusedWith(t, out, refused, "base_sha256")
			}
			out, refused = r.write(w, "stale", "")
			refusedWith(t, out, refused, "base_sha256")
			out, refused = r.writeArgs(w, "stale", map[string]any{"overwrite": false})
			refusedWith(t, out, refused, "base_sha256")
			out, refused = r.writeArgs(w, "stale", map[string]any{"overwrite": true, "base_sha256": sha("second")})
			refusedWith(t, out, refused, "not both")
			r.holds(w.id, w.path, "second")
			if out, refused := r.writeArgs(w, "third", map[string]any{"overwrite": true}); refused {
				t.Fatalf("a replacement told to overwrite: %v", out)
			}
			r.holds(w.id, w.path, "third")
		})
	}
}

// The row's own transaction decides the version: a change that lands once
// every byte of the replacement is staged still wins.
func TestAStagedReplacementLosesToAnEdit(t *testing.T) {
	for _, text := range []string{"stale", ""} {
		t.Run(fmt.Sprintf("%q", text), func(t *testing.T) {
			r := newEditRig(t)
			r.put("a.txt", "first")
			r.hd.uploadWhole = func() {
				if out, refused := r.edit(r.agent, "s", "5"); refused {
					t.Error(out)
				}
			}
			out, refused := r.call(r.agent, "replace_file_content", map[string]any{"path": "a.txt", "text": text, "base_sha256": sha("first")})
			refusedWith(t, out, refused, "changed since")
			r.holds(r.id, "a.txt", "fir5t")
		})
	}
}

// A change that lands after the first check wins too.
func TestAWholeReplacementLosesToAWriteBeforeItsCommit(t *testing.T) {
	r := newEditRig(t)
	for _, w := range r.wholeWriters() {
		t.Run(w.tool, func(t *testing.T) {
			base := sha("first")
			r.hd.uploadChecked = func() { r.putIn(w.id, w.path, "other") }
			defer func() { r.hd.uploadChecked = nil }()
			out, refused := r.write(w, "stale", base)
			refusedWith(t, out, refused, "changed since")
			r.holds(w.id, w.path, "other")
		})
	}
}

// Of whole replacements made from one version at once, one lands.
func TestOneOfManyWholeReplacementsLands(t *testing.T) {
	r := newEditRig(t)
	for _, w := range r.wholeWriters() {
		t.Run(w.tool, func(t *testing.T) {
			var wg sync.WaitGroup
			refused := make([]bool, 6)
			for i := range refused {
				wg.Add(1)
				go func() {
					defer wg.Done()
					var out map[string]any
					out, refused[i] = r.write(w, fmt.Sprintf("take%d", i), sha("first"))
					// Uploads of one path at once also take each other's part.
					if msg, _ := out["error"].(string); refused[i] && !strings.Contains(msg, "changed since") && !strings.Contains(msg, "staged") && !strings.Contains(msg, "part") {
						t.Errorf("take%d: %s", i, msg)
					}
				}()
			}
			wg.Wait()
			var landed []string
			for i, no := range refused {
				if !no {
					landed = append(landed, fmt.Sprintf("take%d", i))
				}
			}
			if len(landed) != 1 {
				t.Fatalf("landed: %v", landed)
			}
			r.holds(w.id, w.path, landed[0])
		})
	}
}

// A file that changes after an uploaded replacement checked it, while that
// replacement is being written, keeps the change.
func TestAnUploadedReplacementLosesToAWriteBeforeItsCommit(t *testing.T) {
	r := newEditRig(t)
	r.put("a.txt", "first")
	params := map[string]any{"name": testReplaceFile, "arguments": map[string]any{"id": r.id, "path": "a.txt", "overwrite": true,
		"file": map[string]any{"id": "f", "size": 5, "mimeType": "text/plain"}}}
	send := func() map[string]any {
		return fileRPC(t, r.h, "/mcp", r.agent, "tools/call", true, params)["result"].(map[string]any)
	}
	state := send()["requestState"].(string)
	if rec := doJSON(t, r.h, "PUT", "/mcp/uploads", r.agent, "stale", "HyperDrop-Upload", state); rec.Code != 204 {
		t.Fatal(rec.Code, rec.Body)
	}
	params["requestState"] = state
	r.hd.uploadChecked = func() { r.put("a.txt", "other") }
	if out := send(); out["isError"] != true {
		t.Errorf("replaced a version it never saw: %v", out)
	}
	r.holds(r.id, "a.txt", "other")
}

// An empty file needs no transfer and is held to the version all the same.
func TestAnEmptyUploadedReplacementLosesToAnotherWrite(t *testing.T) {
	r := newEditRig(t)
	r.put("a.txt", "first")
	r.before(stepUpload, 1, func() { r.put("a.txt", "other") })
	out := fileRPC(t, r.h, "/mcp", r.agent, "tools/call", true, map[string]any{"name": testReplaceFile, "arguments": map[string]any{
		"id": r.id, "path": "a.txt", "overwrite": true, "file": map[string]any{"id": "f", "size": 0, "mimeType": "text/plain"}}})["result"].(map[string]any)
	if out["isError"] != true {
		t.Errorf("cleared a version it never saw: %v", out)
	}
	r.holds(r.id, "a.txt", "other")
}

// A stale version is refused before the client is asked for the bytes.
func TestAnUploadedReplacementOfAStaleVersionTakesNoBytes(t *testing.T) {
	r := newEditRig(t)
	r.put("a.txt", "second")
	out := fileRPC(t, r.h, "/mcp", r.agent, "tools/call", true, map[string]any{"name": testReplaceFile, "arguments": map[string]any{
		"id": r.id, "path": "a.txt", "base_sha256": sha("first"),
		"file": map[string]any{"id": "f", "size": 5, "mimeType": "text/plain"}}})["result"].(map[string]any)
	if out["isError"] != true || !strings.Contains(string(toolJSON(out)), "changed since") {
		t.Fatal(out)
	}
	r.holds(r.id, "a.txt", "second")
}

// The version edit_file answers is the one read_file answers, of the file's
// own bytes, and a whole replacement takes it.
func TestAnEditAnswersItsVersion(t *testing.T) {
	r := newEditRig(t)
	wide, _ := encUTF16LE.encode("\ufeffone two")
	r.put("a.txt", string(wide))
	out, refused := r.edit(r.agent, "two", "zwei")
	read := mustTool(t, r.h, r.agent, "read_file", `{"id":"`+r.id+`","path":"a.txt"}`)
	if refused || out["sha256"] == nil || out["sha256"] != read["sha256"] || read["text"] != "one zwei" {
		t.Fatal(out, read)
	}
	if out, refused := r.call(r.agent, "replace_file_content", map[string]any{"path": "a.txt", "text": "all new", "base_sha256": out["sha256"]}); refused {
		t.Fatal(out)
	}
	r.holds(r.id, "a.txt", "all new")
}

// A replacement that landed is answered so when the share cannot be read
// back after it.
func TestAReplacementThatLandedIsNeverAnsweredAsAFailure(t *testing.T) {
	r := newEditRig(t)
	r.put("a.txt", "first")
	r.at("GET /api/shares/{id}", 2, func(w http.ResponseWriter, _ func(http.ResponseWriter)) {
		writeError(w, http.StatusInternalServerError, "lost")
	})
	out, refused := r.call(r.agent, "replace_file_content", map[string]any{"path": "a.txt", "text": "second", "overwrite": true})
	if refused || out["id"] != r.id || out["file"] != "a.txt" || out["sha256"] != sha("second") {
		t.Fatal(refused, out)
	}
	r.holds(r.id, "a.txt", "second")
}

// An Add without Edit is refused for what it lacks, whatever the version.
func TestAReplacementWithoutEditIsRefusedForThat(t *testing.T) {
	r := newEditRig(t)
	r.put("a.txt", "first")
	if _, _, _, err := r.b.DB.PutGrants(r.id, []metadb.GrantInput{grantTo("alice", metadb.Rights{Add: true})}, metadb.GrantOpts{By: "bob"}); err != nil {
		t.Fatal(err)
	}
	c := &mcpCall{h: r.hd, r: httptest.NewRequest("POST", "/mcp", nil)}
	u, err := r.b.DB.User("alice")
	if err != nil {
		t.Fatal(err)
	}
	c.caller.user = u
	if err := c.putContentIn(r.id, "a.txt", []byte("new"), url.Values{"base": {sha("older")}}); err == nil || !strings.Contains(err.Error(), "not-allowed") {
		t.Fatal(err)
	}
}

// An empty replacement that takes the place of another upload's part gives
// back what that part was charged.
func TestAReplacedPartIsNoLongerCharged(t *testing.T) {
	r := newEditRig(t)
	r.put("a.txt", "first")
	r.hd.uploadChecked = func() {
		r.put("a.txt", "other")
		req := httptest.NewRequest("PUT", "/api/shares/"+r.id+"/files/a.txt", strings.NewReader("half"))
		for k, v := range map[string]string{"Authorization": "Bearer " + r.bob, "Upload-Session": "app-half-of-a-file", "Upload-Total": "8", "Upload-Range": "0-4"} {
			req.Header.Set(k, v)
		}
		rec := httptest.NewRecorder()
		if r.h.ServeHTTP(rec, req); rec.Code != 202 || r.b.FS.PartCharge(r.id, "a.txt") != 8 {
			t.Error(rec.Code, rec.Body)
		}
	}
	out, refused := r.call(r.agent, "replace_file_content", map[string]any{"path": "a.txt", "text": "", "base_sha256": sha("first")})
	refusedWith(t, out, refused, "changed since")
	r.holds(r.id, "a.txt", "other")
}

// refusedMidway commits text over a.txt, held to a version it is not, and
// runs meanwhile while text's bytes are at the path and its row is still to
// be refused. meanwhile is waited for a moment only: it may have to wait for
// the commit.
func (r *editRig) refusedMidway(text string, meanwhile func()) {
	r.t.Helper()
	wait := func() { r.t.Error("the commit never reached its row") }
	written, err := r.hd.fs.WriteOwned(r.id, "a.txt", strings.NewReader(text))
	if err != nil {
		r.t.Fatal(err)
	}
	_, err = r.hd.commitWith(metadb.CommitInput{ShareID: r.id, Path: "a.txt", UploadSession: "s", Base: sha("older")},
		func(record sharefs.Record) (sharefs.Committed, error) {
			return r.hd.fs.CommitWritten(r.id, "a.txt", written, nil, func(c sharefs.Committed) error {
				wait = startMidway(r.t, meanwhile)
				return record(c)
			}, nil)
		})
	if err == nil {
		r.t.Error("the commit was not refused")
	}
	wait()
}

// startMidway runs f beside a commit, gives it a moment to do what it can
// before the commit goes on, and answers the wait for its end.
func startMidway(t *testing.T, f func()) (wait func()) {
	t.Helper()
	done := make(chan struct{})
	go func() { defer close(done); f() }()
	select {
	case <-done:
	case <-time.After(300 * time.Millisecond):
	}
	return func() {
		t.Helper()
		select {
		case <-done:
		case <-time.After(time.Minute):
			t.Fatal("what ran beside the commit never ended")
		}
	}
}

// What a refused upload put at a path for a moment is never read as the
// file's, edited, or moved with it.
func TestARefusedUploadIsNeverSeen(t *testing.T) {
	t.Run("by a read", func(t *testing.T) {
		r := newEditRig(t)
		r.put("a.txt", "good two")
		r.refusedMidway("evil two", func() {
			if out := mustTool(t, r.h, r.agent, "read_file", `{"id":"`+r.id+`","path":"a.txt"}`); out["text"] != "good two" || out["sha256"] != sha("good two") {
				t.Errorf("read %v", out)
			}
		})
	})
	t.Run("by an edit", func(t *testing.T) {
		r := newEditRig(t)
		r.put("a.txt", "good two")
		r.refusedMidway("evil two", func() {
			if out, refused := r.edit(r.agent, "two", "zwei"); refused {
				t.Error(out)
			}
		})
		r.holds(r.id, "a.txt", "good zwei")
	})
	t.Run("by a move", func(t *testing.T) {
		r := newEditRig(t)
		r.put("a.txt", "good two")
		r.refusedMidway("evil two", func() { r.move("a.txt", "b.txt") })
		r.holds(r.id, "b.txt", "good two")
		r.gone("a.txt")
	})
	t.Run("in a batch", func(t *testing.T) {
		r := newEditRig(t)
		r.put("a.txt", "good two")
		w, err := r.hd.fs.WriteUnsynced(r.id, "a.txt", strings.NewReader("evil two"))
		if err != nil {
			t.Fatal(err)
		}
		wait := func() { t.Error("the commit never reached its rows") }
		_, err = r.hd.fs.CommitRun(r.id, []sharefs.RunEntry{{Rel: "a.txt", Expect: w.Size, Written: w}}, sharefs.RunHooks{
			Record: func([]sharefs.RunEntry, []sharefs.Committed) (int, error) {
				wait = startMidway(t, func() {
					if out, no := r.call(r.agent, "read_file", map[string]any{"path": "a.txt"}); no || out["text"] != "good two" {
						t.Errorf("read %v", out)
					}
				})
				return 0, errors.New("refused")
			}})
		wait()
		if err == nil {
			t.Error("not refused")
		}
		r.holds(r.id, "a.txt", "good two")
	})
}

// A version refused by the row itself, past every earlier check, puts back
// the bytes the path held.
func TestARefusedVersionPutsTheBytesBack(t *testing.T) {
	r := newEditRig(t)
	r.put("a.txt", "first")
	written, err := r.hd.fs.WriteOwned(r.id, "a.txt", strings.NewReader("stale"))
	if err != nil {
		t.Fatal(err)
	}
	_, err = r.hd.commitWith(metadb.CommitInput{ShareID: r.id, Path: "a.txt", UploadSession: "s", Base: sha("older")},
		func(record sharefs.Record) (sharefs.Committed, error) {
			return r.hd.fs.CommitWritten(r.id, "a.txt", written, nil, record, nil)
		})
	var conflict *metadb.ErrPublishConflict
	if !errors.As(err, &conflict) {
		t.Fatalf("the commit answered %v", err)
	}
	r.holds(r.id, "a.txt", "first")
}

// A file whose replacement could not be settled is not served, read or
// edited while it holds bytes its row does not name, and a new upload makes
// it whole.
func TestAnUnsettledFileIsServedOnlyAsItsRowNames(t *testing.T) {
	r := newEditRig(t)
	r.put("a.txt", "first")
	dir, err := r.b.FS.ShareDir(r.id)
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dir, "files", "a.txt")
	if err := os.WriteFile(file, []byte("other"), 0o600); err != nil {
		t.Fatal(err)
	}
	records := filepath.Join(r.b.FS.DataDir(), "replacing")
	if err := os.MkdirAll(records, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(records, r.id+"."+sha("a.txt")+".part"), toolJSON(map[string]string{"share": r.id, "path": "a.txt"}), 0o600); err != nil {
		t.Fatal(err)
	}
	unsettled, fatal := r.b.FS.FinishReplacements(func(id, rel string) (string, error) {
		f, err := r.b.DB.File(id, rel)
		return f.SHA256, err
	})
	if unsettled == nil || fatal != nil {
		t.Fatal(unsettled, fatal)
	}
	if out, refused := r.call(r.agent, "read_file", map[string]any{"path": "a.txt"}); !refused {
		t.Errorf("read %v", out)
	}
	if out, refused := r.edit(r.agent, "other", "edited"); !refused {
		t.Errorf("edited %v", out)
	}
	r.put("a.txt", "newer")
	r.holds(r.id, "a.txt", "newer")
	if out, refused := r.edit(r.agent, "newer", "edited"); refused {
		t.Error(out)
	}
	r.holds(r.id, "a.txt", "edited")
}

// A move settles an unsettled path first, and one that cannot be settled is
// refused before any row moves.
func TestAMoveSettlesThePathOrMovesNoRow(t *testing.T) {
	r := newEditRig(t)
	r.put("d/a.txt", "first")
	move := func(from, to string) int {
		return doReq(t, r.h, "POST", "/api/shares/"+r.id+"/move", r.bob, string(toolJSON(map[string]string{"from": from, "to": to}))).Code
	}
	r.b.FS.Unsettle(r.id, "d/a.txt")
	if code := move("d", "e"); code != 200 {
		t.Fatal("a path that is right was not moved: ", code)
	}
	r.holds(r.id, "e/a.txt", "first")

	dir, err := r.b.FS.ShareDir(r.id)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "files", "e", "a.txt"), []byte("wrong"), 0o600); err != nil {
		t.Fatal(err)
	}
	r.b.FS.Unsettle(r.id, "e/a.txt")
	before, err := r.b.DB.Share(r.id)
	if err != nil {
		t.Fatal(err)
	}
	if code := move("e", "f"); code != 409 {
		t.Error("moved a file that is not its row's: ", code)
	}
	after, err := r.b.DB.Share(r.id)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(after.ModifiedAt, before.ModifiedAt) {
		t.Error("rows moved and came back")
	}
}
