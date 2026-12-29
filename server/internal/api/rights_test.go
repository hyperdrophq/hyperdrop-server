package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"hyperdrop/server/internal/metadb"
	"hyperdrop/server/internal/shareid"
)

// The callers of a share route: its owner, a grantee holding View alone, a
// grantee holding the switches the route asks for, a grantee holding only a
// different switch, and an account that sees the others but holds no grant.
const (
	callerOwner    = "owner"
	callerViewer   = "viewer"
	callerHolder   = "holder"
	callerOther    = "other"
	callerStranger = "stranger"
	// callerEditor is the holder (hank) carrying Edit alone on a Write row.
	callerEditor = "holder with Edit"
)

var rightsCallers = map[string]string{
	callerOwner: "alice", callerViewer: "vera", callerHolder: "hank", callerOther: "olga", callerStranger: "sam",
}

// rightsFix is a server where everyone sees everyone and alice owns every
// share a test makes (share), vera holds View on each and hank the switches
// holder; olga holds the switches other when it is set; sam is in Everyone
// and holds nothing. With paused, sharing with people is paused once each
// share is granted.
type rightsFix struct {
	h      http.Handler
	b      Backend
	dir    string
	tok    map[string]string
	holder metadb.Rights
	other  *metadb.Rights
	paused bool
}

func newRightsFix(t *testing.T, holder metadb.Rights) *rightsFix {
	t.Helper()
	dir := t.TempDir()
	b := testBackendAt(t, dir)
	f := &rightsFix{h: New(b, "2.0.0", testDomain(t), nil), b: b, dir: dir,
		tok: map[string]string{}, holder: holder}
	for caller, name := range rightsCallers {
		f.tok[caller] = seedUser(t, b.DB, name)
	}
	if err := b.DB.SetWhoSeesWhom(metadb.WhoEveryone, time.Now()); err != nil {
		t.Fatal(err)
	}
	return f
}

func (f *rightsFix) do(t *testing.T, method, path, token, body string) *httptest.ResponseRecorder {
	t.Helper()
	return doReq(t, f.h, method, path, token, body)
}

// share creates one of alice's shares from the create body, uploads files
// (path, content, ...) into it, grants it, and answers its id and each
// file's slug.
func (f *rightsFix) share(t *testing.T, body string, files ...string) (string, map[string]string) {
	t.Helper()
	rec := f.do(t, "POST", "/api/shares", f.tok[callerOwner], body)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create %s = %d %s", body, rec.Code, rec.Body)
	}
	var made struct{ ID string }
	unmarshal(t, rec, &made)
	slugs := map[string]string{}
	for i := 0; i+1 < len(files); i += 2 {
		slugs[files[i]] = uploadGetSlugAs(t, f.h, f.tok[callerOwner], made.ID, files[i], files[i+1])
	}
	f.grant(t, made.ID)
	return made.ID, slugs
}

// trip is the ordinary share most rows act on: a.jpg, dir/b.txt and the
// empty folder "empty".
func (f *rightsFix) trip(t *testing.T) (string, string) {
	t.Helper()
	id, slugs := f.share(t, `{"name":"Trip","folder":true}`, "a.jpg", "photo a", "dir/b.txt", "bravo")
	if rec := f.do(t, "POST", "/api/shares/"+id+"/folders", f.tok[callerOwner], `{"path":"empty"}`); rec.Code != http.StatusOK {
		t.Fatalf("folder = %d %s", rec.Code, rec.Body)
	}
	return id, slugs["a.jpg"]
}

// grant gives vera View, hank the holder's switches and, when other is set,
// olga the other switches on id.
func (f *rightsFix) grant(t *testing.T, id string) {
	t.Helper()
	if f.paused {
		if err := f.b.DB.ResumeSharing(time.Now()); err != nil {
			t.Fatal(err)
		}
	}
	in := []metadb.GrantInput{
		{Kind: metadb.GrantUser, Name: rightsCallers[callerViewer]},
		{Kind: metadb.GrantUser, Name: rightsCallers[callerHolder], Rights: f.holder},
	}
	if f.other != nil {
		in = append(in, metadb.GrantInput{Kind: metadb.GrantUser, Name: rightsCallers[callerOther], Rights: *f.other})
	}
	_, _, res, err := f.b.DB.PutGrants(id, in, metadb.GrantOpts{By: rightsCallers[callerOwner]})
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range res {
		if r.Outcome != metadb.GrantAdded {
			t.Fatalf("grant %s on %s: %s", r.Name, id, r.Outcome)
		}
	}
	if f.paused {
		if err := f.b.DB.PauseSharing(time.Now()); err != nil {
			t.Fatal(err)
		}
	}
}

// outcome is what a route answered one caller: the status and the error's
// code ("" for none). A batch route's answer is its one id's: 200 when it
// went through, else the status its failure's code stands for.
type outcome struct {
	status int
	code   string
	body   string
}

func answered(rec *httptest.ResponseRecorder) outcome {
	var e struct {
		Code string `json:"code"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &e)
	return outcome{rec.Code, e.Code, rec.Body.String()}
}

func batchAnswered(rec *httptest.ResponseRecorder) outcome {
	if rec.Code != http.StatusOK {
		return answered(rec)
	}
	var out struct{ Failed []batchFail }
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	if len(out.Failed) == 0 {
		return outcome{http.StatusOK, "", rec.Body.String()}
	}
	status := map[string]int{"not-found": http.StatusNotFound, "not-allowed": http.StatusForbidden}[out.Failed[0].Code]
	if status == 0 {
		status = http.StatusConflict
	}
	return outcome{status, out.Failed[0].Code, rec.Body.String()}
}

func (o outcome) ok() bool { return o.status >= 200 && o.status < 300 }

// rightsRow is one share route and the right the request it sends needs.
type rightsRow struct {
	route string
	right shareRight
	run   func(t *testing.T, f *rightsFix, tok string) outcome
}

// holderRights is the switches the holder carries for a row: the one the
// row names (Edit with the Add it includes), or every switch for an
// owner-only row, which none of them reaches.
func holderRights(r shareRight) metadb.Rights {
	switch r {
	case rightAdd, rightWrite:
		return metadb.Rights{Add: true}
	case rightEdit:
		return metadb.Rights{Add: true, Edit: true}
	case rightShare:
		return metadb.Rights{Share: true}
	case rightOwner:
		return metadb.Rights{Add: true, Edit: true, Share: true}
	}
	return metadb.Rights{}
}

// otherRights is a grant short of the level a row's request needs, which
// does not reach it: Add where Edit is needed, and Share alone where Add or
// Write is. A row needing View, Share or the owner has none.
func otherRights(r shareRight) (metadb.Rights, bool) {
	switch r {
	case rightAdd, rightWrite:
		return metadb.Rights{Share: true}, true
	case rightEdit:
		return metadb.Rights{Add: true}, true
	}
	return metadb.Rights{}, false
}

func shareRouteRows(t *testing.T) []rightsRow {
	jpeg := string(aJPEG(t, 8, 6))
	simple := func(method, suffix, body string) func(*testing.T, *rightsFix, string) outcome {
		return func(t *testing.T, f *rightsFix, tok string) outcome {
			id, slug := f.trip(t)
			path := "/api/shares/" + id + strings.ReplaceAll(suffix, "{slug}", slug)
			return answered(f.do(t, method, path, tok, strings.ReplaceAll(body, "{slug}", slug)))
		}
	}
	batch := func(path, body string) func(*testing.T, *rightsFix, string) outcome {
		return func(t *testing.T, f *rightsFix, tok string) outcome {
			id, _ := f.trip(t)
			return batchAnswered(f.do(t, "POST", path, tok, strings.ReplaceAll(body, "{id}", id)))
		}
	}
	// ownerFirst runs prep as alice on the trip share, then the request.
	ownerFirst := func(prep func(t *testing.T, f *rightsFix, id, slug string), method, suffix string) func(*testing.T, *rightsFix, string) outcome {
		return func(t *testing.T, f *rightsFix, tok string) outcome {
			id, slug := f.trip(t)
			prep(t, f, id, slug)
			return answered(f.do(t, method, "/api/shares/"+id+strings.ReplaceAll(suffix, "{slug}", slug), tok, ""))
		}
	}
	mustOwner := func(t *testing.T, f *rightsFix, method, path, body string, want int) *httptest.ResponseRecorder {
		t.Helper()
		rec := f.do(t, method, path, f.tok[callerOwner], body)
		if rec.Code != want {
			t.Fatalf("alice %s %s = %d %s", method, path, rec.Code, rec.Body)
		}
		return rec
	}
	return []rightsRow{
		{"GET /api/shares/{id}", rightView, simple("GET", "", "")},
		{"DELETE /api/shares/{id}", rightOwner, simple("DELETE", "", "")},
		{"PATCH /api/shares/{id}", rightOwner, simple("PATCH", "", `{"pinned":true}`)},
		{"POST /api/shares/delete", rightOwner, batch("/api/shares/delete", `{"ids":["{id}"]}`)},
		{"POST /api/shares/edit", rightOwner, batch("/api/shares/edit", `{"ids":["{id}"],"pinned":true}`)},
		{"POST /api/shares/{id}/duplicate", rightOwner, func(t *testing.T, f *rightsFix, tok string) outcome {
			id, _ := f.trip(t)
			rec := f.do(t, "POST", "/api/shares/"+id+"/duplicate", tok, `{}`)
			if rec.Code == http.StatusCreated {
				var made struct{ ID string }
				unmarshal(t, rec, &made)
				waitCopyDone(t, f.b.DB, made.ID)
			}
			return answered(rec)
		}},
		{"POST /api/shares/{id}/file-links", rightOwner, simple("POST", "/file-links", `{"slugs":["{slug}"]}`)},
		{"DELETE /api/shares/{id}/file-links/{slug}", rightOwner, simple("DELETE", "/file-links/{slug}", "")},
		{"GET /api/shares/{id}/text", rightView, func(t *testing.T, f *rightsFix, tok string) outcome {
			id, _ := f.share(t, `{"name":"Note","text":true}`, "note.txt", "hello")
			return answered(f.do(t, "GET", "/api/shares/"+id+"/text", tok, ""))
		}},
		{"GET /api/shares/{id}/content/{path...}", rightView, simple("GET", "/content/a.jpg", "")},
		{"GET /api/shares/{id}/content", rightView, simple("GET", "/content", "")},
		{"POST /api/shares/{id}/search", rightView, simple("POST", "/search", `{"query":"x"}`)},
		{"GET /api/shares/{id}/poster", rightView, ownerFirst(func(t *testing.T, f *rightsFix, id, _ string) {
			mustOwner(t, f, "PUT", "/api/shares/"+id+"/poster", jpeg, http.StatusNoContent)
		}, "GET", "/poster")},
		{"GET /api/shares/{id}/thumbs/{slug}", rightView, ownerFirst(func(t *testing.T, f *rightsFix, id, slug string) {
			mustOwner(t, f, "PUT", "/api/shares/"+id+"/thumbs/"+slug, jpeg, http.StatusNoContent)
		}, "GET", "/thumbs/{slug}")},
		{"POST /api/shares/{id}/download-ticket", rightView, simple("POST", "/download-ticket", `{"slug":"{slug}"}`)},
		{"PUT /api/shares/{id}/poster", rightEdit, simple("PUT", "/poster", jpeg)},
		{"DELETE /api/shares/{id}/poster", rightEdit, ownerFirst(func(t *testing.T, f *rightsFix, id, _ string) {
			mustOwner(t, f, "PUT", "/api/shares/"+id+"/poster", jpeg, http.StatusNoContent)
		}, "DELETE", "/poster")},
		{"PUT /api/shares/{id}/gallery", rightEdit, simple("PUT", "/gallery", `{"items":[{"slug":"{slug}","w":8,"h":6}]}`)},
		{"POST /api/shares/{id}/move", rightEdit, simple("POST", "/move", `{"from":"a.jpg","to":"c.jpg"}`)},
		{"DELETE /api/shares/{id}/files/{path...}", rightEdit, simple("DELETE", "/files/a.jpg", "")},
		{"DELETE /api/shares/{id}/folders/{path...}", rightEdit, simple("DELETE", "/folders/empty", "")},
		{"PUT /api/shares/{id}/thumbs/{slug}", rightWrite, func(t *testing.T, f *rightsFix, tok string) outcome {
			// Without Edit a tile goes on a file the caller uploaded: one
			// who may add uploads theirs first, anyone else names the
			// owner's.
			id, slug := f.trip(t)
			if rec := f.do(t, "PUT", "/api/shares/"+id+"/files/mine.jpg", tok, jpeg); rec.Code == http.StatusCreated {
				_, slug = fileSum(t, f.b.DB, id, "mine.jpg")
			}
			return answered(f.do(t, "PUT", "/api/shares/"+id+"/thumbs/"+slug, tok, jpeg))
		}},
		{"POST /api/shares/{id}/thumbs", rightWrite, func(t *testing.T, f *rightsFix, tok string) outcome {
			id, slug := f.trip(t)
			body := thumbTar(t, [][2]any{{slug + ".jpg", []byte(jpeg)}})
			return answered(f.do(t, "POST", "/api/shares/"+id+"/thumbs", tok, body))
		}},
		{"POST /api/shares/{id}/folders", rightAdd, simple("POST", "/folders", `{"path":"new"}`)},
		{"PUT /api/shares/{id}/preparing/{path...}", rightWrite, func(t *testing.T, f *rightsFix, tok string) outcome {
			id, _ := f.share(t, `{"name":"clip","files":[{"path":"a.mp4","size":10}]}`)
			return answered(f.do(t, "PUT", "/api/shares/"+id+"/preparing/a.mp4", tok, `{"fraction":0.5,"stage":"encoding"}`))
		}},
		{"PUT /api/shares/{id}/files/{path...}", rightAdd, simple("PUT", "/files/new.txt", "new")},
		{"GET /api/shares/{id}/uploads/{path...}", rightWrite, simple("GET", "/uploads/new.txt?session=rights-session", "")},
		{"POST /api/shares/{id}/batch", rightAdd, func(t *testing.T, f *rightsFix, tok string) outcome {
			id, _ := f.trip(t)
			return answered(postBatch(t, f.h, id, tok, tarOf(t, map[string]string{"new.txt": "new"}, nil), ""))
		}},
		{"POST /api/shares/{id}/publishes", rightWrite, simple("POST", "/publishes", `{}`)},
		{"DELETE /api/shares/{id}/publishes/{pid}", rightWrite, func(t *testing.T, f *rightsFix, tok string) outcome {
			id, _ := f.trip(t)
			pid, _ := ownPublish(t, f, id, tok)
			return answered(f.do(t, "DELETE", "/api/shares/"+id+"/publishes/"+pid, tok, ""))
		}},
		{"POST /api/shares/{id}/publishes/{pid}/commit", rightWrite, func(t *testing.T, f *rightsFix, tok string) outcome {
			id, _ := f.trip(t)
			pid, opener := ownPublish(t, f, id, tok)
			if rec := f.do(t, "PUT", "/api/shares/"+id+"/files/new.txt?publish="+pid, opener, "new"); rec.Code != http.StatusCreated {
				t.Fatalf("staging new.txt = %d %s", rec.Code, rec.Body)
			}
			return answered(f.do(t, "POST", "/api/shares/"+id+"/publishes/"+pid+"/commit", tok, `{"files":["new.txt"]}`))
		}},
	}
}

// ownPublish opens a publish on share id as tok when tok may open one, and
// as the share's owner otherwise, and answers it with the token of whoever
// opened it: a publish is named only by its opener and the share's owner.
func ownPublish(t *testing.T, f *rightsFix, id, tok string) (pid, opener string) {
	t.Helper()
	rec := f.do(t, "POST", "/api/shares/"+id+"/publishes", tok, `{}`)
	if rec.Code != http.StatusCreated {
		return openPublish(t, f.h, f.tok[callerOwner], id), f.tok[callerOwner]
	}
	var out struct {
		Publish string `json:"publish"`
	}
	unmarshal(t, rec, &out)
	return out.Publish, tok
}

// shareRoutesTestedApart are the routes that name a share and whose right
// is pinned by a test of their own, each with where.
var shareRoutesTestedApart = map[string]string{
	"POST /api/shares/{id}/preview-ticket":         "previewticket_test.go: a web session's, by View",
	"POST /api/shares/{id}/open":                   "grantaccess_test.go: a web session's way in, by View",
	"GET /api/shares/{id}/people":                  "people_test.go: who reads the people of a share",
	"POST /api/shares/{id}/people":                 "people_test.go: Share, and never beyond what the caller holds",
	"PATCH /api/shares/{id}/people/{kind}/{name}":  "people_test.go: Share, and only a grant the caller added",
	"DELETE /api/shares/{id}/people/{kind}/{name}": "people_test.go: Share, and only a grant the caller added",
	"GET /api/shares/{id}/history":                 "people_test.go: the owner or an administrator",
	"POST /api/shares/{id}/owner":                  "changeowner_test.go: the owner or an administrator",
}

// Every share route names the right it needs: its owner passes, an account
// the share is not shared with gets the 404 an unknown share gets, a grantee
// holding View alone is refused 403 not-allowed on anything beyond View, and
// a grantee holding the row's switch passes (on a Write row, Add alone and
// Edit alone), and one holding only another switch is refused 403
// not-allowed; on an owner-only route no switch
// reaches.
func TestEveryShareRouteNamesItsRight(t *testing.T) {
	rows := shareRouteRows(t)
	// Every route of the mux that names a share has a row here or is one of
	// shareRoutesTestedApart, so a route added without its right fails.
	listed := map[string]bool{}
	for _, row := range rows {
		listed[row.route] = true
	}
	for _, reg := range muxRegistrations(t) {
		route := reg.Method + " " + reg.Pattern
		if !strings.HasPrefix(reg.Pattern, "/api/shares/{id}") || listed[route] {
			continue
		}
		if _, apart := shareRoutesTestedApart[route]; !apart {
			t.Errorf("%s names a share and has no row saying which right it needs", route)
		}
	}
	for route := range shareRoutesTestedApart {
		if listed[route] {
			t.Errorf("%s has a row and is also listed as tested apart", route)
		}
	}
	for _, row := range rows {
		t.Run(row.route, func(t *testing.T) {
			other, hasOther := otherRights(row.right)
			callers := []string{callerOwner, callerViewer, callerHolder, callerStranger}
			if hasOther {
				callers = append(callers, callerOther)
			}
			// A Write row passes Edit alone as well as Add alone; the
			// commit's request publishes a new path, which is Add's.
			if row.right == rightWrite && row.route != "POST /api/shares/{id}/publishes/{pid}/commit" {
				callers = append(callers, callerEditor)
			}
			for _, caller := range callers {
				t.Run(caller, func(t *testing.T) {
					holder, tok := holderRights(row.right), caller
					if caller == callerEditor {
						holder, tok = metadb.Rights{Edit: true}, callerHolder
					}
					f := newRightsFix(t, holder)
					if hasOther {
						f.other = &other
					}
					got := row.run(t, f, f.tok[tok])
					switch {
					case caller == callerOwner:
						if !got.ok() {
							t.Fatalf("owner = %d %s, want 2xx", got.status, got.body)
						}
					case caller == callerStranger:
						if got.status != http.StatusNotFound || got.code != "not-found" {
							t.Fatalf("stranger = %d %s, want 404 not-found", got.status, got.body)
						}
					case caller == callerViewer && row.right == rightView:
						if !got.ok() {
							t.Fatalf("View alone on a View route = %d %s, want 2xx", got.status, got.body)
						}
					case caller == callerViewer, caller == callerOther, caller == callerHolder && row.right == rightOwner:
						if got.status != http.StatusForbidden || got.code != "not-allowed" {
							t.Fatalf("%s = %d %s, want 403 not-allowed", caller, got.status, got.body)
						}
					default:
						if got.status == http.StatusForbidden || got.status == http.StatusNotFound {
							t.Fatalf("holder of the row's switch = %d %s", got.status, got.body)
						}
					}
				})
			}
		})
	}
}

// While sharing with people is paused a grant gives nothing: every share
// route answers the grantee holding the row's switch the 404 an unknown share
// gets, and answers its owner as it does while sharing is on.
func TestAPauseLeavesEveryShareRouteToItsOwner(t *testing.T) {
	for _, row := range shareRouteRows(t) {
		t.Run(row.route, func(t *testing.T) {
			for _, caller := range []string{callerOwner, callerHolder} {
				f := newRightsFix(t, holderRights(row.right))
				f.paused = true
				got := row.run(t, f, f.tok[caller])
				if caller == callerOwner && !got.ok() {
					t.Fatalf("owner while paused = %d %s, want 2xx", got.status, got.body)
				}
				if caller == callerHolder && (got.status != http.StatusNotFound || got.code != "not-found") {
					t.Fatalf("grantee while paused = %d %s, want 404 not-found", got.status, got.body)
				}
			}
		})
	}
}

// A grantee reads the share's content with its owner and their own
// switches, and none of what is the owner's alone: the password and whether
// one is set, a scheduled change, the pin, a linked share's server folders
// and whether they can be read, each file's direct-link key and the visitor
// count. The answer of an edit they make is the same row.
func TestAGranteeReadOfAShareHidesOwnerFields(t *testing.T) {
	f := newRightsFix(t, metadb.Rights{Edit: true})
	execRaw(t, f.dir, `INSERT INTO login_providers (id, kind, label, issuer, default_quota_bytes, enabled, created_at)
		VALUES ('p1', 'slack', 'Slack', 'https://slack.com', 0, 1, 1)`)
	execRaw(t, f.dir, `INSERT INTO user_identities (provider_id, subject, username, display_name, bound_at)
		VALUES ('p1', 'U1', 'alice', 'Alice Liddell', 1)`)
	owner := f.tok[callerOwner]
	id, slugs := f.share(t, `{"name":"Trip","folder":true,"password":"pw-secret-1"}`, "a.jpg", "photo a", "b.txt", "bravo")
	for _, body := range []string{`{"pinned":true}`, `{"expiresInSeconds":86400,"applyInSeconds":3600}`} {
		if rec := f.do(t, "PATCH", "/api/shares/"+id, owner, body); rec.Code != http.StatusOK {
			t.Fatalf("PATCH %s = %d %s", body, rec.Code, rec.Body)
		}
	}
	if rec := f.do(t, "POST", "/api/shares/"+id+"/file-links", owner, `{"slugs":["`+slugs["a.jpg"]+`"]}`); rec.Code != http.StatusOK {
		t.Fatalf("file-links = %d %s", rec.Code, rec.Body)
	}
	if err := f.b.DB.RecordVisits([]metadb.Visit{{ShareID: id, Token: [32]byte{1}}}); err != nil {
		t.Fatal(err)
	}
	linked, err := f.b.DB.CreateShare(metadb.CreateOptions{Name: "nas", Owner: "alice", Folder: true,
		Sources: []string{"photo/2024"}})
	if err != nil {
		t.Fatal(err)
	}
	f.grant(t, linked.ID)

	type row map[string]json.RawMessage
	read := func(tok, sid string) row {
		t.Helper()
		rec := f.do(t, "GET", "/api/shares/"+sid, tok, "")
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s = %d %s", sid, rec.Code, rec.Body)
		}
		var out row
		unmarshal(t, rec, &out)
		return out
	}
	fileKeys := func(r row) int {
		var files []struct {
			FileKey string `json:"fileKey"`
		}
		if err := json.Unmarshal(r["files"], &files); err != nil {
			t.Fatal(err)
		}
		n := 0
		for _, fl := range files {
			if fl.FileKey != "" {
				n++
			}
		}
		return n
	}
	ownerFields := []string{"password", "hasPassword", "pending", "pinnedAt", "visitors"}
	linkedFields := []string{"source", "sources", "sourceMissing"}

	mine := read(owner, id)
	for _, k := range ownerFields {
		if _, ok := mine[k]; !ok {
			t.Fatalf("the owner's read lacks %s, so the test proves nothing: %v", k, mine)
		}
	}
	if fileKeys(mine) != 1 || string(mine["visitors"]) != "1" {
		t.Fatalf("the owner's read: %d file keys, visitors %s", fileKeys(mine), mine["visitors"])
	}
	for _, k := range []string{"owner", "ownerName", "rights"} {
		if _, ok := mine[k]; ok {
			t.Fatalf("the owner's read carries %s: %s", k, mine[k])
		}
	}
	myLinked := read(owner, linked.ID)
	for _, k := range linkedFields {
		if _, ok := myLinked[k]; !ok {
			t.Fatalf("the owner's read of the linked share lacks %s, so the test proves nothing: %v", k, myLinked)
		}
	}

	// absent fails on each field the owner's own read of the share was
	// shown to carry above.
	absent := func(what string, got row, fields []string) {
		t.Helper()
		for _, k := range fields {
			if _, ok := got[k]; ok {
				t.Fatalf("%s carries %s: %s", what, k, got[k])
			}
		}
		if string(got["owner"]) != `"alice"` || string(got["ownerName"]) != `"Alice Liddell"` {
			t.Fatalf("%s: owner %s ownerName %s", what, got["owner"], got["ownerName"])
		}
	}
	check := func(what string, got row) {
		t.Helper()
		absent(what, got, ownerFields)
		if n := fileKeys(got); n != 0 {
			t.Fatalf("%s carries %d file keys", what, n)
		}
	}
	theirs := read(f.tok[callerViewer], id)
	check("vera's read", theirs)
	if string(theirs["rights"]) != `{"add":false,"edit":false,"share":false}` {
		t.Fatalf("vera's rights %s", theirs["rights"])
	}
	absent("vera's read of the linked share", read(f.tok[callerViewer], linked.ID), linkedFields)
	if r := read(f.tok[callerHolder], linked.ID); string(r["rights"]) != `{"add":false,"edit":false,"share":false}` {
		t.Fatalf("a linked share gives hank switches: %s", r["rights"])
	}

	rec := f.do(t, "POST", "/api/shares/"+id+"/move", f.tok[callerHolder], `{"from":"b.txt","to":"c.txt"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("hank's move = %d %s", rec.Code, rec.Body)
	}
	var moved row
	unmarshal(t, rec, &moved)
	check("hank's move answer", moved)
	if string(moved["rights"]) != `{"add":true,"edit":true,"share":false}` {
		t.Fatalf("hank's rights %s", moved["rights"])
	}
}

// An administrator holds nothing on another account's share without a
// grant: every route answers the 404 an unknown share gets, byte for byte.
func TestAnAdminWithoutAGrantGets404OnSomeoneElsesShare(t *testing.T) {
	f := newRightsFix(t, metadb.Rights{})
	id, slug := f.trip(t)
	unknown := f.do(t, "GET", "/api/shares/0192b3c4-5678-4abc-8def-0123456789ab", testToken, "")
	if unknown.Code != http.StatusNotFound {
		t.Fatalf("an unknown share = %d %s", unknown.Code, unknown.Body)
	}
	// A well-formed id naming no share is read from the database before it
	// is refused; its answer is the malformed id's.
	if none := f.do(t, "GET", "/api/shares/"+shareid.NewID(), testToken, ""); none.Code != http.StatusNotFound || none.Body.String() != unknown.Body.String() {
		t.Fatalf("a well-formed id naming no share = %d %s, want %s", none.Code, none.Body, unknown.Body)
	}
	for _, c := range []struct{ method, suffix, body string }{
		{"GET", "", ""},
		{"GET", "/text", ""},
		{"GET", "/thumbs/" + slug, ""},
		{"POST", "/move", `{"from":"a.jpg","to":"c.jpg"}`},
		{"DELETE", "/files/a.jpg", ""},
		{"PATCH", "", `{"pinned":true}`},
		{"DELETE", "", ""},
	} {
		rec := f.do(t, c.method, "/api/shares/"+id+c.suffix, testToken, c.body)
		if rec.Code != http.StatusNotFound || rec.Body.String() != unknown.Body.String() {
			t.Fatalf("the admin's %s %s = %d %s, want %s", c.method, c.suffix, rec.Code, rec.Body, unknown.Body)
		}
	}
	rec := f.do(t, "POST", "/api/shares/delete", testToken, `{"ids":["`+id+`"]}`)
	if got := batchAnswered(rec); got.status != http.StatusNotFound {
		t.Fatalf("the admin's batch delete = %s", rec.Body)
	}
	if rec := f.do(t, "GET", "/api/shares/"+id, f.tok[callerOwner], ""); rec.Code != http.StatusOK {
		t.Fatalf("the share is gone after the admin's tries: %d", rec.Code)
	}
}

// A grantee reaches a share only while its owner's account is active
// (neither suspended nor expired) and the share has not expired; a Receive
// Inbox is never theirs to read, even with a grant row on it.
func TestASuspendedOwnersShareIs404ToGrantees(t *testing.T) {
	f := newRightsFix(t, metadb.Rights{Edit: true})
	id, _ := f.trip(t)
	viewer := f.tok[callerViewer]
	if rec := f.do(t, "GET", "/api/shares/"+id, viewer, ""); rec.Code != http.StatusOK {
		t.Fatalf("vera's read = %d %s", rec.Code, rec.Body)
	}
	off, on := true, false
	if _, err := f.b.DB.UpdateUser("alice", metadb.Settings{Disabled: &off}); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ tok, method, suffix, body string }{
		{viewer, "GET", "", ""},
		{f.tok[callerHolder], "POST", "/move", `{"from":"a.jpg","to":"c.jpg"}`},
	} {
		rec := f.do(t, c.method, "/api/shares/"+id+c.suffix, c.tok, c.body)
		if rec.Code != http.StatusNotFound || errCode(t, rec.Body.String()) != "not-found" {
			t.Fatalf("%s %s with the owner suspended = %d %s, want 404 not-found", c.method, c.suffix, rec.Code, rec.Body)
		}
	}
	if _, err := f.b.DB.UpdateUser("alice", metadb.Settings{Disabled: &on}); err != nil {
		t.Fatal(err)
	}
	if rec := f.do(t, "GET", "/api/shares/"+id, viewer, ""); rec.Code != http.StatusOK {
		t.Fatalf("vera's read once alice is back = %d %s", rec.Code, rec.Body)
	}
	lapsed := time.Now().Add(-time.Minute)
	if _, err := f.b.DB.UpdateUser("alice", metadb.Settings{AccountExpiresAt: &lapsed}); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ tok, method, suffix, body string }{
		{viewer, "GET", "", ""},
		{f.tok[callerHolder], "POST", "/move", `{"from":"a.jpg","to":"c.jpg"}`},
	} {
		rec := f.do(t, c.method, "/api/shares/"+id+c.suffix, c.tok, c.body)
		if rec.Code != http.StatusNotFound || errCode(t, rec.Body.String()) != "not-found" {
			t.Fatalf("%s %s with the owner's account expired = %d %s, want 404 not-found", c.method, c.suffix, rec.Code, rec.Body)
		}
	}
	if _, err := f.b.DB.UpdateUser("alice", metadb.Settings{ClearAccountExpiry: true}); err != nil {
		t.Fatal(err)
	}
	if rec := f.do(t, "GET", "/api/shares/"+id, viewer, ""); rec.Code != http.StatusOK {
		t.Fatalf("vera's read once alice's account no longer expires = %d %s", rec.Code, rec.Body)
	}

	execRaw(t, f.dir, `UPDATE shares SET expires_at = ? WHERE id = ?`, time.Now().Add(-time.Minute).UnixNano(), id)
	if rec := f.do(t, "GET", "/api/shares/"+id, viewer, ""); rec.Code != http.StatusNotFound {
		t.Fatalf("vera's read of an expired share = %d %s, want 404", rec.Code, rec.Body)
	}

	rec := f.do(t, "POST", "/api/shares", f.tok[callerOwner], `{"name":"Inbox","receive":true}`)
	if rec.Code != http.StatusCreated {
		t.Fatalf("inbox = %d %s", rec.Code, rec.Body)
	}
	var inbox struct{ ID string }
	unmarshal(t, rec, &inbox)
	execRaw(t, f.dir, `INSERT INTO share_user_grants (share_id, username, can_add, can_edit, can_share, granted_by, granted_at)
		VALUES (?, 'vera', 1, 1, 1, 'alice', 1)`, inbox.ID)
	if rec := f.do(t, "GET", "/api/shares/"+inbox.ID, viewer, ""); rec.Code != http.StatusNotFound {
		t.Fatalf("vera's read of an inbox = %d %s, want 404", rec.Code, rec.Body)
	}
}

// Each edit and delete a grantee makes lands in the share's history once it
// has happened, naming them; the owner's own make none.
func TestGranteeEditsAreInTheHistory(t *testing.T) {
	f := newRightsFix(t, metadb.Rights{Add: true, Edit: true})
	id, slug := f.trip(t)
	jpeg := string(aJPEG(t, 8, 6))
	hank, alice := f.tok[callerHolder], f.tok[callerOwner]
	for _, c := range []struct{ tok, method, suffix, body string }{
		{alice, "POST", "/move", `{"from":"dir/b.txt","to":"dir/c.txt"}`},
		{alice, "PUT", "/poster", jpeg},
		{hank, "PUT", "/poster", jpeg},
		{hank, "DELETE", "/poster", ""},
		{hank, "PUT", "/gallery", `{"items":[{"slug":"` + slug + `","w":8,"h":6}]}`},
		{hank, "POST", "/move", `{"from":"a.jpg","to":"pics/a.jpg"}`},
		{hank, "DELETE", "/files/dir/c.txt", ""},
		{hank, "DELETE", "/folders/empty", ""},
		{alice, "DELETE", "/files/pics/a.jpg", ""},
	} {
		if rec := f.do(t, c.method, "/api/shares/"+id+c.suffix, c.tok, c.body); rec.Code/100 != 2 {
			t.Fatalf("%s %s = %d %s", c.method, c.suffix, rec.Code, rec.Body)
		}
	}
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
		"hank edit poster",
		"hank edit poster",
		"hank edit gallery order",
		"hank edit a.jpg → pics/a.jpg",
		"hank delete dir/c.txt",
		"hank delete empty",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("history:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}
