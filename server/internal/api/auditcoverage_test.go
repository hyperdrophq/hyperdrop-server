package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"hyperdrop/server/internal/auditlog"
	"hyperdrop/server/internal/linked"
	"hyperdrop/server/internal/metadb"
	"hyperdrop/server/internal/shareid"
)

// What the audit log owes each public route. A route that sends a share's
// bytes, or its page, to someone writes an Access entry for it where the
// bytes begin to leave; every other route writes none. Nothing but this file
// forces a NEW route to make that decision, so the mux is walked rather
// than a list kept in step with it by hand, as the inbox and links-off
// coverage tests do.

// byteRoutes classes every public route: "bytes" sends a share's file, its
// page or an archive of it (or takes an inbox upload) and is driven by at
// least one row of accessRows; "none" sends nothing the log records
// (decoration, a hop, a poll, a page of the server's own).
var byteRoutes = map[string]string{
	"GET /view/{id}/{path...}":        "bytes",
	"GET /download/{id}/{path...}":    "bytes",
	"GET /preview/{ticket}/{path...}": "bytes",
	"GET /site/{id}/{path...}":        "bytes",
	"GET /zip/{id}":                   "bytes",
	"GET /f/{fileKey}":                "bytes",
	"GET /f/{fileKey}/download":       "bytes",
	"POST /f/{fileKey}/unlock":        "bytes",
	"POST /unlock/{id}":               "bytes",
	"GET /share/{id}":                 "bytes",
	"PUT /receive/{id}/files/{name}":  "bytes",

	// The redirect to /site/{id}/, made on the id's shape alone.
	"GET /site/{id}":            "none",
	"GET /share/{id}/status":    "none",
	"GET /f/{fileKey}/status":   "none",
	"GET /thumb/{id}/{slug}":    "none",
	"GET /card/{id}/poster.jpg": "none",
	"GET /model-viewer":         "none",
	"GET /card.png":             "none",
	"GET /card-video.png":       "none",
	"GET /favicon.ico":          "none",
	"GET /icon.svg":             "none",
	"GET /apple-touch-icon.png": "none",
	"GET /access/{id}":          "none",
	"GET /reaccess/{id}":        "none",
	"GET /access/clear":         "none",
	// The upload page; the uploads themselves are the PUT.
	"GET /receive/{id}":             "none",
	"GET /login/{id}/start":         "none",
	"GET /login/{id}/callback":      "none",
	"POST /login/{id}/acs":          "none",
	"POST /login/{id}/slack-events": "none",
	"GET /login/{id}/metadata":      "none",
	// An AI app's endpoint, its discovery and its sign-in. A tool that reads
	// a file reaches it through the /api route it calls in process, which
	// writes the entry (apiByteRoutes, the AI app's rows).
	"PUT /mcp/uploads":       "none",
	"PUT /mcp/{key}/uploads": "none",
	"POST /mcp":              "none",
	"POST /mcp/{key}":        "none",
	"GET /mcp":               "none",
	"GET /mcp/{key}":         "none",
	"DELETE /mcp":            "none",
	"DELETE /mcp/{key}":      "none",
	"GET /.well-known/oauth-protected-resource":           "none",
	"GET /.well-known/oauth-protected-resource/mcp":       "none",
	"GET /.well-known/oauth-protected-resource/mcp/{key}": "none",
	"GET /.well-known/oauth-authorization-server":         "none",
	"POST /oauth/register":                                "none",
	"GET /oauth/authorize":                                "none",
	"POST /oauth/approve":                                 "none",
	"POST /oauth/token":                                   "none",
	// The SCIM endpoint: a directory's pushes, recorded by auditSCIMEffect.
	"GET /scim/v2/ServiceProviderConfig": "none",
	"GET /scim/v2/ResourceTypes":         "none",
	"GET /scim/v2/ResourceTypes/{name}":  "none",
	"GET /scim/v2/Schemas":               "none",
	"GET /scim/v2/Schemas/{name}":        "none",
	"GET /scim/v2/Users":                 "none",
	"POST /scim/v2/Users":                "none",
	"GET /scim/v2/Users/{id}":            "none",
	"PUT /scim/v2/Users/{id}":            "none",
	"PATCH /scim/v2/Users/{id}":          "none",
	"DELETE /scim/v2/Users/{id}":         "none",
	"GET /scim/v2/Groups":                "none",
	"POST /scim/v2/Groups":               "none",
	"GET /scim/v2/Groups/{id}":           "none",
	"PUT /scim/v2/Groups/{id}":           "none",
	"PATCH /scim/v2/Groups/{id}":         "none",
	"DELETE /scim/v2/Groups/{id}":        "none",
	"GET /scim/v2/{path...}":             "none",
	"POST /scim/v2/{path...}":            "none",
	"PUT /scim/v2/{path...}":             "none",
	"PATCH /scim/v2/{path...}":           "none",
	"DELETE /scim/v2/{path...}":          "none",
	"GET /{$}":                           "none",
	"GET /":                              "none",
	"GET /join":                          "none",
	"GET /app":                           "none",
	"GET /app/{path...}":                 "none",
	"GET /.well-known/hyperdrop-names":   "none",
}

// apiByteRoutes classes the /api routes that answer file content: those
// that send a file, or words of one, to an account (bytes), and every route cookieRoutes
// classes cookieBytes, each bytes or none.
var apiByteRoutes = map[string]string{
	"GET /api/shares/{id}/text": "bytes",
	// One part of a file, and the words around a search's matches.
	"GET /api/shares/{id}/content":           "bytes",
	"GET /api/shares/{id}/content/{path...}": "bytes",
	"POST /api/shares/{id}/search":           "bytes",
	"GET /api/sources/file":                  "bytes",
	// The owner's own sidecars and the server's log: no share's file
	// leaves to anyone but its owner or an administrator reading the
	// server's own lines.
	"GET /api/shares/{id}/poster":        "none",
	"GET /api/shares/{id}/thumbs/{slug}": "none",
	"GET /api/admin/log":                 "none",
	// The audit log's own export, which records itself as audit-exported.
	"GET /api/audit/export": "none",
}

// accessWant is one expected entry, by the fields an Access entry is judged
// on. Share and File are the share's id and the file's path ("" for none).
type accessWant struct {
	Kind, Actor, Via, Action, Share, File, Result string
	Detail                                        auditlog.Detail
}

// accessRow is one request (or a short run of them) driven against
// accessFix, and the entries it owes. Route is the pattern of the route it
// drives, as byteRoutes or apiByteRoutes keys it; Reader is who reads, one
// of the as* tags.
type accessRow struct {
	Name   string
	Route  string
	Reader string
	Do     func(t *testing.T, x *accessFix)
	Want   func(x *accessFix) []accessWant
}

// The readers a row drives a route as: the share's owner (by any
// credential), alice (a person the share is shared with) by her device
// token, a download ticket, a grant cookie, a named site grant, her web
// session or her AI app's connection (a tool of the MCP endpoint, which
// calls the route in process), a visitor by the link, and a link unfurler.
const (
	asOwner     = "owner"
	asBearer    = "bearer"
	asTicket    = "ticket"
	asGrant     = "grant cookie"
	asSiteGrant = "named site grant"
	asSession   = "web session"
	asAIApp     = "AI app"
	asVisitor   = "visitor"
	asUnfurler  = "unfurler"
)

// byteRouteReaders is every reader each bytes route admits or names, each
// of which a row of accessRows drives: a ticket only where the route spends
// one (/download), a named site grant only on /site, and a grant cookie
// wherever the gate tries one. A file link is refused while a share's links
// are off, so no grant cookie reaches it. Every /api bytes route names the
// web session: its row reads through it where cookieRoutes classes the
// route cookieJSON, and shows the refusal, with no entry, where it does not.
// Every /api bytes route a tool of the MCP endpoint calls (agentRoutes)
// names the AI app, driven through /mcp, so the in-process call is shown to
// write the entry the route writes.
var byteRouteReaders = map[string][]string{
	routeView:     {asOwner, asBearer, asGrant, asVisitor},
	routeDownload: {asOwner, asBearer, asTicket, asGrant, asVisitor},
	routePreview:  {asOwner, asTicket},
	routeSite:     {asOwner, asBearer, asGrant, asSiteGrant, asVisitor},
	routeZip:      {asOwner, asBearer, asGrant, asVisitor},
	routeFileLink: {asOwner, asBearer, asVisitor},
	routeFileDown: {asOwner, asBearer, asVisitor},
	routeFileForm: {asVisitor},
	routeUnlock:   {asVisitor},
	routeShare:    {asOwner, asBearer, asGrant, asVisitor},
	routeReceive:  {asVisitor},
	routeText:     {asOwner, asBearer, asSession, asAIApp},
	routeContent:  {asOwner, asBearer, asSession, asAIApp},
	routeSearch:   {asOwner, asBearer, asSession, asAIApp},
	routeStarts:   {asOwner, asBearer, asSession, asAIApp},
	routeSource:   {asBearer, asSession},
}

// The routes the rows drive.
const (
	routeView     = "GET /view/{id}/{path...}"
	routeDownload = "GET /download/{id}/{path...}"
	routePreview  = "GET /preview/{ticket}/{path...}"
	routeSite     = "GET /site/{id}/{path...}"
	routeZip      = "GET /zip/{id}"
	routeFileLink = "GET /f/{fileKey}"
	routeFileDown = "GET /f/{fileKey}/download"
	routeFileForm = "POST /f/{fileKey}/unlock"
	routeUnlock   = "POST /unlock/{id}"
	routeShare    = "GET /share/{id}"
	routeReceive  = "PUT /receive/{id}/files/{name}"
	routeText     = "GET /api/shares/{id}/text"
	routeContent  = "GET /api/shares/{id}/content/{path...}"
	routeStarts   = "GET /api/shares/{id}/content"
	routeSearch   = "POST /api/shares/{id}/search"
	routeSource   = "GET /api/sources/file"
)

// accessPassword is the password share's password.
const accessPassword = "MARK-share-password"

// accessUnfurler is a link unfurler's User-Agent.
const accessUnfurler = "Slackbot-LinkExpanding 1.0 (+https://api.slack.com/robots)"

// accessFix is a server holding a share of every kind the access entries
// are written for, owned by the seeded admin: a links-off share shared with
// alice (grantFix's), a stored share shared with alice, a share of one
// file, a linked share and a site of the same folder, a Live Share, a
// password share shared with alice, a text share shared with alice, a
// Receive Inbox and a full one, a site whose links are off shared with
// alice, and a file link to the stored share's a.txt and to the password
// share's. The linked and site shares are shared with alice too,
// and she may share the server folder public-share. It records every
// entry the log is handed (got), and each request comes from an address
// of its own.
type accessFix struct {
	grantFix
	clock *auditClock
	owner string // the owner's web session

	mu    sync.Mutex
	got   []auditlog.Entry
	addrs int

	ids   map[string]string // share id, by role
	slugs map[string]string // the role's file's slug
	keys  map[string]string // file key, by role
	// alice's grant cookies: the links-off share's, on each origin, and
	// the password share's and the links-off site's on the file origin.
	grantApp, grantFile, pwGrantFile, siteOffFile *http.Cookie
}

// newAccessFix builds accessFix with its audit log on when on.
func newAccessFix(t *testing.T, on bool) *accessFix {
	t.Helper()
	vol := seedLinkedVolume(t)
	roots, err := linked.NewRoots(nil, []string{vol}, nil)
	if err != nil {
		t.Fatal(err)
	}
	g := newGrantFix(t, "", true)
	g.hd.roots = roots
	g.hd.auditLog.Close()
	clock := &auditClock{t: time.Now()}
	g.hd.auditLog = auditlog.New(auditlog.Options{Dir: g.dir, Now: clock.now})
	t.Cleanup(g.hd.auditLog.Close)
	x := &accessFix{grantFix: g, clock: clock, ids: map[string]string{}, slugs: map[string]string{}, keys: map[string]string{}}
	g.hd.auditAppended = func(e auditlog.Entry) {
		x.mu.Lock()
		x.got = append(x.got, e)
		x.mu.Unlock()
	}
	x.ids["linksOff"], x.slugs["linksOff"] = g.id, g.slug

	made := func(body string) string {
		t.Helper()
		rec := doReq(t, g.h, "POST", "/api/shares", testToken, body)
		if rec.Code != http.StatusCreated {
			t.Fatalf("create %s = %d %s", body, rec.Code, rec.Body)
		}
		var out struct{ ID string }
		unmarshal(t, rec, &out)
		return out.ID
	}
	alice := func(id string) { g.grant(t, id, metadb.GrantInput{Kind: metadb.GrantUser, Name: "alice"}) }

	x.ids["stored"] = made(`{"name":"Stored"}`)
	x.slugs["stored"] = uploadGetSlug(t, g.h, x.ids["stored"], "a.txt", "alpha bytes")
	uploadGetSlug(t, g.h, x.ids["stored"], "b.txt", "bravo bytes")
	alice(x.ids["stored"])

	// A playable card's video, on a share whose links are on and on one
	// whose links are off, each shared with alice.
	x.ids["clip"] = made(`{"name":"Clip"}`)
	x.slugs["clip"] = uploadGetSlug(t, g.h, x.ids["clip"], "clip.mp4", mp4Fixture(5, 640, 480, 2048))
	alice(x.ids["clip"])
	x.ids["clipOff"] = made(`{"name":"Clip off"}`)
	x.slugs["clipOff"] = uploadGetSlug(t, g.h, x.ids["clipOff"], "clip.mp4", mp4Fixture(5, 640, 480, 2048))
	alice(x.ids["clipOff"])
	setLinksOff(t, g.h, x.ids["clipOff"], true)

	x.ids["single"] = made(`{"name":"Single"}`)
	x.slugs["single"] = uploadGetSlug(t, g.h, x.ids["single"], "solo.txt", "solo bytes")

	x.ids["linked"] = made(`{"name":"Linked","source":"public-share"}`)
	x.slugs["linked"] = onlySlug(t, g.h, x.ids["linked"])
	alice(x.ids["linked"])
	x.ids["site"] = made(`{"name":"Site","source":"public-share"}`)
	if rec := doReq(t, g.h, "PATCH", "/api/shares/"+x.ids["site"], testToken, `{"entry":"index.html"}`); rec.Code != 200 {
		t.Fatalf("site entry = %d %s", rec.Code, rec.Body)
	}
	alice(x.ids["site"])
	x.ids["siteOff"] = g.sitePage(t, "")
	setLinksOff(t, g.h, x.ids["siteOff"], true)

	x.ids["pw"] = made(`{"name":"Locked","password":"` + accessPassword + `"}`)
	x.slugs["pw"] = uploadGetSlug(t, g.h, x.ids["pw"], "a.txt", "locked bytes")
	alice(x.ids["pw"])

	x.ids["text"] = made(`{"name":"Note","text":true}`)
	x.slugs["text"] = uploadGetSlug(t, g.h, x.ids["text"], "note.txt", "the note")
	alice(x.ids["text"])

	x.ids["inbox"] = made(`{"name":"Drop","receive":true}`)
	x.ids["full"] = made(`{"name":"Full","receive":true,"maxFiles":1}`)
	if rec := x.do(t, accessReq{method: "PUT", host: hopApp, target: "/receive/" + x.ids["full"] + "/files/first.txt", body: "first"}); rec.Code != 201 {
		t.Fatalf("filling the full inbox = %d %s", rec.Code, rec.Body)
	}

	live := createLiveShare(t, g.h, testToken, `{"name":"Live","zipSize":26,"files":[`+
		`{"path":"f.txt","size":26,"mime":"text/plain","mtime":"2026-08-06T10:00:00Z"}]}`)
	x.ids["live"], x.slugs["live"] = live.ID, live.Files[0].Slug
	serveLiveShareBody(t, g.hd, live.ID, metadb.DefaultAdminName, "abcdefghijklmnopqrstuvwxyz")

	x.keys["stored"] = mintFileKey(t, g.h, testToken, x.ids["stored"], x.slugs["stored"])
	x.keys["pw"] = mintFileKey(t, g.h, testToken, x.ids["pw"], x.slugs["pw"])
	x.keys["clip"] = mintFileKey(t, g.h, testToken, x.ids["clip"], x.slugs["clip"])

	if rec := doReq(t, g.h, "PATCH", "/api/users/alice", testToken, `{"sourceRoots":["public-share"]}`); rec.Code != 200 {
		t.Fatalf("alice's server folders = %d %s", rec.Code, rec.Body)
	}

	x.grantApp, x.grantFile = g.opened(t)
	addr, _ := g.open(t, x.ids["pw"], g.session)
	x.pwGrantFile, _ = g.hop(t, x.ids["pw"], addr)
	if x.pwGrantFile == nil {
		t.Fatal("the password share's hop set no grant cookie")
	}
	addr, _ = g.open(t, x.ids["siteOff"], g.session)
	x.siteOffFile, _ = g.hop(t, x.ids["siteOff"], addr)
	if x.siteOffFile == nil {
		t.Fatal("the links-off site's hop set no grant cookie")
	}
	x.owner = g.signInAs(t, metadb.DefaultAdminName, testAdminPassword)
	if on {
		auditOn(t, g.hd)
	}
	x.next()
	return x
}

// onlySlug is the slug of share id's one file.
func onlySlug(t *testing.T, h http.Handler, id string) string {
	t.Helper()
	var sh struct {
		Files []struct{ Slug string }
	}
	unmarshal(t, doReq(t, h, "GET", "/api/shares/"+id, testToken, ""), &sh)
	if len(sh.Files) != 1 {
		t.Fatalf("share %s holds %d files, want one", id, len(sh.Files))
	}
	return sh.Files[0].Slug
}

// next forgets the entries recorded so far and moves the log's clock past
// every transfer's window, so what follows is judged alone.
func (x *accessFix) next() {
	x.mu.Lock()
	x.got = nil
	x.mu.Unlock()
	x.clock.add(auditTransferWindow + time.Second)
}

// entries is what the log has been handed since next.
func (x *accessFix) entries() []auditlog.Entry {
	x.mu.Lock()
	defer x.mu.Unlock()
	return append([]auditlog.Entry(nil), x.got...)
}

// accessReq is one request: its method, host and target; the bearer token,
// User-Agent, body, cookies and headers it carries; and whether it comes
// from the address of the request before it (same) rather than one of its
// own.
type accessReq struct {
	method, host, target string
	token, agent, body   string
	form                 bool
	cookies              []*http.Cookie
	header               map[string]string
	same                 bool
}

// do sends q and answers the recorder, failing after 5 s (a Live Share's
// transfer waits on its sharer).
func (x *accessFix) do(t *testing.T, q accessReq) *httptest.ResponseRecorder {
	t.Helper()
	if q.method == "" {
		q.method = "GET"
	}
	r := httptest.NewRequest(q.method, q.target, strings.NewReader(q.body))
	r.Host = q.host
	x.mu.Lock()
	if !q.same {
		x.addrs++
	}
	r.RemoteAddr = fmt.Sprintf("198.51.100.%d:4000", x.addrs%250+1)
	x.mu.Unlock()
	if q.token != "" {
		r.Header.Set("Authorization", "Bearer "+q.token)
	}
	if q.agent != "" {
		r.Header.Set("User-Agent", q.agent)
	}
	if q.form {
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	for k, v := range q.header {
		r.Header.Set(k, v)
	}
	for _, c := range q.cookies {
		r.AddCookie(c)
	}
	rec := httptest.NewRecorder()
	done := make(chan struct{})
	go func() {
		defer close(done)
		x.h.ServeHTTP(rec, r)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatalf("%s %s did not answer", q.method, q.target)
	}
	return rec
}

// agentConnection mints a collected AI app's connection for the account
// name, allowed by one of its devices straight in the database, so its
// sign-in writes no entry.
func (x *accessFix) agentConnection(t *testing.T, name string) string {
	t.Helper()
	u, err := x.db.User(name)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	var approver string
	for _, tok := range u.Tokens {
		if tok.Kind == "" && tok.SignInMethod != metadb.SignInMethodPhone {
			approver = tok.ID
			break
		}
	}
	if approver == "" {
		t.Fatalf("%s holds no device to allow an AI app", name)
	}
	_, raw, _, _, err := x.db.MintAgentConnectionApprovedBy(name, approver, "AI app · Claude (claude.ai)", now, now.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if err := x.db.ConfirmAgentConnection(raw, now); err != nil {
		t.Fatal(err)
	}
	return raw
}

// readTextByAIApp calls the read_text tool of the MCP endpoint on share id
// with the AI app's connection raw and fails unless the note comes back.
func (x *accessFix) readTextByAIApp(t *testing.T, raw, id string) {
	t.Helper()
	x.toolByAIApp(t, raw, "read_text", `{"id":"`+id+`"}`, "the note")
}

// toolByAIApp calls a tool of the MCP endpoint with the AI app's connection
// raw and fails unless its answer holds want.
func (x *accessFix) toolByAIApp(t *testing.T, raw, tool, args, want string) {
	t.Helper()
	rec := x.do(t, accessReq{method: "POST", host: hopApp, target: "/mcp", token: raw, agent: "Claude-User",
		body:   `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"` + tool + `","arguments":` + args + `}}`,
		header: map[string]string{"Content-Type": "application/json", "MCP-Protocol-Version": "2025-06-18"}})
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), want) || strings.Contains(rec.Body.String(), `"isError":true`) {
		t.Fatalf("%s = %d %s", tool, rec.Code, rec.Body)
	}
}

// get is a GET of target on the file origin, carrying token.
func (x *accessFix) get(t *testing.T, target, token string, cookies ...*http.Cookie) *httptest.ResponseRecorder {
	t.Helper()
	return x.do(t, accessReq{host: hopFile, target: target, token: token, cookies: cookies})
}

// ticket is a download ticket's address for role's file, issued to token.
func (x *accessFix) ticket(t *testing.T, token, role string) string {
	t.Helper()
	return ticketURL(t, x.h, token, x.ids[role], x.slugs[role])
}

// preview is a preview ticket's address for role's file, issued to the web
// session.
func (x *accessFix) preview(t *testing.T, session, role string) string {
	t.Helper()
	rec := x.req(t, "POST", "/api/shares/"+x.ids[role]+"/preview-ticket", session, `{"slug":"`+x.slugs[role]+`"}`)
	wantStatus(t, "preview-ticket", rec, 200)
	var out struct{ URL string }
	unmarshal(t, rec, &out)
	return out.URL[strings.Index(out.URL, "/preview/"):]
}

// path is a share's file address on route ("view", "download", "site").
func (x *accessFix) path(route, role string) string {
	return "/" + route + "/" + x.ids[role] + "/" + x.slugs[role]
}

// namedSitePage is the address the links-off site's page sends alice's
// grant cookie to: its page under her named site grant.
func (x *accessFix) namedSitePage(t *testing.T) string {
	t.Helper()
	rec := x.do(t, accessReq{host: hopFile, target: "/site/" + x.ids["siteOff"] + "/index.html",
		cookies: []*http.Cookie{x.siteOffFile}})
	wantStatus(t, "the links-off site's page", rec, http.StatusFound)
	return rec.Header().Get("Location")
}

// cardVideo fetches target, a playable card's video, as an unfurler does
// (its agent and ?ogmedia=1), carrying token when set, and fails unless the
// answer is the video's bytes.
func (x *accessFix) cardVideo(t *testing.T, target, token string) {
	t.Helper()
	rec := x.do(t, accessReq{host: hopFile, target: target + "?" + ogMediaParam + "=1", token: token, agent: accessUnfurler})
	wantStatus(t, "a card's video "+target, rec, 200)
	if ct := rec.Header().Get("Content-Type"); ct != "video/mp4" {
		t.Fatalf("a card's video %s was answered %q", target, ct)
	}
}

// wantStatus fails unless rec answered code.
func wantStatus(t *testing.T, what string, rec *httptest.ResponseRecorder, code int) {
	t.Helper()
	if rec.Code != code {
		t.Fatalf("%s = %d, want %d: %.300s", what, rec.Code, code, rec.Body)
	}
}

func visitorDid(action, via, share, file string) accessWant {
	return accessWant{Kind: auditlog.KindVisitor, Via: via, Action: action, Share: share, File: file, Result: "ok"}
}

func aliceDid(via, action, share, file string) accessWant {
	return accessWant{Kind: auditlog.KindUser, Actor: "alice", Via: via, Action: action, Share: share, File: file, Result: "ok"}
}

func (w accessWant) with(d auditlog.Detail) accessWant { w.Detail = d; return w }

func (w accessWant) refused(code string) accessWant { w.Result = code; return w }

// accessRows is every path that serves bytes, driven as the owner, as alice
// (the person each share is shared with) by each credential a grant is
// tried with, and as a visitor.
var accessRows = []accessRow{
	{"a visitor views a stored file", routeView, asVisitor,
		func(t *testing.T, x *accessFix) { wantStatus(t, "view", x.get(t, x.path("view", "stored"), ""), 200) },
		func(x *accessFix) []accessWant {
			return []accessWant{visitorDid(auditlog.ActFileViewed, auditlog.ViaLink, x.ids["stored"], "a.txt")}
		}},
	{"the owner views it by bearer", routeView, asOwner,
		func(t *testing.T, x *accessFix) {
			wantStatus(t, "view", x.get(t, x.path("view", "stored"), testToken), 200)
		},
		nil},
	{"alice views it by bearer", routeView, asBearer,
		func(t *testing.T, x *accessFix) {
			wantStatus(t, "view", x.get(t, x.path("view", "stored"), x.aliceDevice), 200)
		},
		func(x *accessFix) []accessWant {
			return []accessWant{aliceDid(auditlog.ViaToken, auditlog.ActFileViewed, x.ids["stored"], "a.txt")}
		}},
	{"a visitor downloads a stored file", routeDownload, asVisitor,
		func(t *testing.T, x *accessFix) {
			wantStatus(t, "download", x.get(t, x.path("download", "stored"), ""), 200)
		},
		func(x *accessFix) []accessWant {
			return []accessWant{visitorDid(auditlog.ActFileDownloaded, auditlog.ViaLink, x.ids["stored"], "a.txt")}
		}},
	{"the owner downloads it by bearer", routeDownload, asOwner,
		func(t *testing.T, x *accessFix) {
			wantStatus(t, "download", x.get(t, x.path("download", "stored"), testToken), 200)
		},
		nil},
	{"the owner downloads it by ticket", routeDownload, asOwner,
		func(t *testing.T, x *accessFix) {
			wantStatus(t, "download", x.get(t, x.ticket(t, testToken, "stored"), ""), 200)
		},
		nil},
	{"alice downloads it by bearer", routeDownload, asBearer,
		func(t *testing.T, x *accessFix) {
			wantStatus(t, "download", x.get(t, x.path("download", "stored"), x.aliceDevice), 200)
		},
		func(x *accessFix) []accessWant {
			return []accessWant{aliceDid(auditlog.ViaToken, auditlog.ActFileDownloaded, x.ids["stored"], "a.txt")}
		}},
	{"alice downloads it by ticket", routeDownload, asTicket,
		func(t *testing.T, x *accessFix) {
			wantStatus(t, "download", x.get(t, x.ticket(t, x.aliceDevice, "stored"), ""), 200)
		},
		func(x *accessFix) []accessWant {
			return []accessWant{aliceDid(auditlog.ViaTicket, auditlog.ActFileDownloaded, x.ids["stored"], "a.txt")}
		}},
	{"alice previews a links-off share's file in the web app", routePreview, asTicket,
		func(t *testing.T, x *accessFix) {
			wantStatus(t, "preview", x.get(t, x.preview(t, x.session, "linksOff"), ""), 200)
		},
		func(x *accessFix) []accessWant {
			return []accessWant{aliceDid(auditlog.ViaTicket, auditlog.ActFileViewed, x.ids["linksOff"], "a.txt")}
		}},
	{"the owner previews a file in the web app", routePreview, asOwner,
		func(t *testing.T, x *accessFix) {
			wantStatus(t, "preview", x.get(t, x.preview(t, x.owner, "stored"), ""), 200)
		},
		nil},
	{"alice views a links-off share by her grant cookie", routeView, asGrant,
		func(t *testing.T, x *accessFix) {
			wantStatus(t, "view", x.get(t, x.path("view", "linksOff"), "", x.grantFile), 200)
		},
		func(x *accessFix) []accessWant {
			return []accessWant{aliceDid(auditlog.ViaGrant, auditlog.ActFileViewed, x.ids["linksOff"], "a.txt")}
		}},
	{"alice downloads a links-off share by bearer", routeDownload, asBearer,
		func(t *testing.T, x *accessFix) {
			wantStatus(t, "download", x.get(t, x.path("download", "linksOff"), x.aliceDevice), 200)
		},
		func(x *accessFix) []accessWant {
			return []accessWant{aliceDid(auditlog.ViaToken, auditlog.ActFileDownloaded, x.ids["linksOff"], "a.txt")}
		}},
	{"alice downloads a links-off share by ticket", routeDownload, asTicket,
		func(t *testing.T, x *accessFix) {
			wantStatus(t, "download", x.get(t, x.ticket(t, x.aliceDevice, "linksOff"), ""), 200)
		},
		func(x *accessFix) []accessWant {
			return []accessWant{aliceDid(auditlog.ViaTicket, auditlog.ActFileDownloaded, x.ids["linksOff"], "a.txt")}
		}},
	{"the owner downloads a links-off share by bearer", routeDownload, asOwner,
		func(t *testing.T, x *accessFix) {
			wantStatus(t, "download", x.get(t, x.path("download", "linksOff"), testToken), 200)
		},
		nil},
	{"alice views a password share by her grant cookie", routeView, asGrant,
		func(t *testing.T, x *accessFix) {
			wantStatus(t, "view", x.get(t, x.path("view", "pw"), "", x.pwGrantFile), 200)
		},
		func(x *accessFix) []accessWant {
			return []accessWant{aliceDid(auditlog.ViaGrant, auditlog.ActFileViewed, x.ids["pw"], "a.txt")}
		}},
	{"a visitor views a password share with its password in the address", routeView, asVisitor,
		func(t *testing.T, x *accessFix) {
			wantStatus(t, "view", x.get(t, x.path("view", "pw")+"?pw="+url.QueryEscape(accessPassword), ""), 200)
		},
		func(x *accessFix) []accessWant {
			return []accessWant{
				visitorDid(auditlog.ActPasswordPassed, auditlog.ViaLink, x.ids["pw"], ""),
				visitorDid(auditlog.ActFileViewed, auditlog.ViaLink, x.ids["pw"], "a.txt"),
			}
		}},
	{"a visitor views a linked share's file", routeView, asVisitor,
		func(t *testing.T, x *accessFix) { wantStatus(t, "view", x.get(t, x.path("view", "linked"), ""), 200) },
		func(x *accessFix) []accessWant {
			return []accessWant{visitorDid(auditlog.ActFileViewed, auditlog.ViaLink, x.ids["linked"], "index.html")}
		}},
	{"a visitor downloads a linked share's file", routeDownload, asVisitor,
		func(t *testing.T, x *accessFix) {
			wantStatus(t, "download", x.get(t, x.path("download", "linked"), ""), 200)
		},
		func(x *accessFix) []accessWant {
			return []accessWant{visitorDid(auditlog.ActFileDownloaded, auditlog.ViaLink, x.ids["linked"], "index.html")}
		}},
	{"the owner downloads a linked share's file by bearer", routeDownload, asOwner,
		func(t *testing.T, x *accessFix) {
			wantStatus(t, "download", x.get(t, x.path("download", "linked"), testToken), 200)
		},
		nil},
	{"a visitor opens a site's page", routeSite, asVisitor,
		func(t *testing.T, x *accessFix) {
			wantStatus(t, "site", x.get(t, "/site/"+x.ids["site"]+"/index.html", ""), 200)
		},
		func(x *accessFix) []accessWant {
			return []accessWant{visitorDid(auditlog.ActFileViewed, auditlog.ViaLink, x.ids["site"], "index.html")}
		}},
	{"a visitor downloads a stored share's zip", routeZip, asVisitor,
		func(t *testing.T, x *accessFix) { wantStatus(t, "zip", x.get(t, "/zip/"+x.ids["stored"], ""), 200) },
		func(x *accessFix) []accessWant {
			return []accessWant{visitorDid(auditlog.ActZipDownloaded, auditlog.ViaLink, x.ids["stored"], "").
				with(auditlog.Zipped{Files: 2})}
		}},
	{"the owner downloads it by bearer", routeZip, asOwner,
		func(t *testing.T, x *accessFix) {
			wantStatus(t, "zip", x.get(t, "/zip/"+x.ids["stored"], testToken), 200)
		},
		nil},
	{"alice downloads a links-off share's zip by her grant cookie", routeZip, asGrant,
		func(t *testing.T, x *accessFix) {
			wantStatus(t, "zip", x.get(t, "/zip/"+x.ids["linksOff"], "", x.grantFile), 200)
		},
		func(x *accessFix) []accessWant {
			return []accessWant{aliceDid(auditlog.ViaGrant, auditlog.ActZipDownloaded, x.ids["linksOff"], "").
				with(auditlog.Zipped{Files: 2})}
		}},
	{"a visitor downloads a linked share's zip", routeZip, asVisitor,
		func(t *testing.T, x *accessFix) { wantStatus(t, "zip", x.get(t, "/zip/"+x.ids["linked"], ""), 200) },
		func(x *accessFix) []accessWant {
			return []accessWant{visitorDid(auditlog.ActZipDownloaded, auditlog.ViaLink, x.ids["linked"], "").
				with(auditlog.Zipped{Files: 1})}
		}},
	{"a visitor downloads a Live Share's zip", routeZip, asVisitor,
		func(t *testing.T, x *accessFix) { wantStatus(t, "zip", x.get(t, "/zip/"+x.ids["live"], ""), 200) },
		func(x *accessFix) []accessWant {
			return []accessWant{visitorDid(auditlog.ActZipDownloaded, auditlog.ViaLink, x.ids["live"], "").
				with(auditlog.Zipped{Files: 1})}
		}},
	{"a visitor views a Live Share's file", routeView, asVisitor,
		func(t *testing.T, x *accessFix) {
			wantStatus(t, "live view", x.get(t, x.path("view", "live"), ""), 200)
		},
		func(x *accessFix) []accessWant {
			return []accessWant{visitorDid(auditlog.ActLiveRelayed, auditlog.ViaLink, x.ids["live"], "f.txt")}
		}},
	{"the owner downloads a Live Share's file by bearer", routeDownload, asOwner,
		func(t *testing.T, x *accessFix) {
			wantStatus(t, "live download", x.get(t, x.path("download", "live"), testToken), 200)
		},
		nil},
	{"a visitor views a file link", routeFileLink, asVisitor,
		func(t *testing.T, x *accessFix) {
			wantStatus(t, "file link", x.get(t, "/f/"+x.keys["stored"], ""), 200)
		},
		func(x *accessFix) []accessWant {
			return []accessWant{visitorDid(auditlog.ActFileViewed, auditlog.ViaFileLink, x.ids["stored"], "a.txt")}
		}},
	{"a visitor downloads by a file link", routeFileDown, asVisitor,
		func(t *testing.T, x *accessFix) {
			wantStatus(t, "file link download", x.get(t, "/f/"+x.keys["stored"]+"/download", ""), 200)
		},
		func(x *accessFix) []accessWant {
			return []accessWant{visitorDid(auditlog.ActFileDownloaded, auditlog.ViaFileLink, x.ids["stored"], "a.txt")}
		}},
	{"the owner reads a file link by bearer", routeFileLink, asOwner,
		func(t *testing.T, x *accessFix) {
			wantStatus(t, "file link", x.get(t, "/f/"+x.keys["stored"], testToken), 200)
		},
		nil},
	{"a visitor opens a share of one file and the file it is sent to", routeShare, asVisitor,
		func(t *testing.T, x *accessFix) {
			rec := x.do(t, accessReq{host: hopApp, target: "/share/" + x.ids["single"]})
			wantStatus(t, "share page", rec, http.StatusFound)
			to, err := url.Parse(rec.Header().Get("Location"))
			if err != nil || to.Host != hopFile {
				t.Fatalf("the share page sent the visitor to %q", rec.Header().Get("Location"))
			}
			wantStatus(t, "its file", x.do(t, accessReq{host: to.Host, target: to.RequestURI(), same: true}), 200)
		},
		func(x *accessFix) []accessWant {
			return []accessWant{
				visitorDid(auditlog.ActShareOpened, auditlog.ViaLink, x.ids["single"], ""),
				visitorDid(auditlog.ActFileViewed, auditlog.ViaLink, x.ids["single"], "solo.txt"),
			}
		}},
	{"a visitor opens a listing", routeShare, asVisitor,
		func(t *testing.T, x *accessFix) {
			wantStatus(t, "listing", x.do(t, accessReq{host: hopApp, target: "/share/" + x.ids["stored"]}), 200)
		},
		func(x *accessFix) []accessWant {
			return []accessWant{visitorDid(auditlog.ActShareOpened, auditlog.ViaLink, x.ids["stored"], "")}
		}},
	{"a visitor opens a site share", routeShare, asVisitor,
		func(t *testing.T, x *accessFix) {
			wantStatus(t, "site redirect", x.do(t, accessReq{host: hopApp, target: "/share/" + x.ids["site"]}), http.StatusFound)
		},
		func(x *accessFix) []accessWant {
			return []accessWant{visitorDid(auditlog.ActShareOpened, auditlog.ViaLink, x.ids["site"], "")}
		}},
	{"alice opens a links-off share by her grant cookie", routeShare, asGrant,
		func(t *testing.T, x *accessFix) {
			wantStatus(t, "share page", x.do(t, accessReq{host: hopApp, target: "/share/" + x.ids["linksOff"],
				cookies: []*http.Cookie{x.grantApp}}), 200)
		},
		func(x *accessFix) []accessWant {
			return []accessWant{aliceDid(auditlog.ViaGrant, auditlog.ActShareOpened, x.ids["linksOff"], "")}
		}},
	{"an unfurler gets cards, and ?ogmedia=1 on a file that is no card's video is a card too", routeShare, asUnfurler,
		func(t *testing.T, x *accessFix) {
			for _, q := range []accessReq{
				{host: hopApp, target: "/share/" + x.ids["stored"]},
				{host: hopFile, target: x.path("view", "stored")},
				{host: hopFile, target: "/f/" + x.keys["stored"]},
				{host: hopFile, target: x.path("view", "stored") + "?" + ogMediaParam + "=1"},
				{host: hopFile, target: x.path("download", "stored") + "?" + ogMediaParam + "=1"},
				{host: hopFile, target: x.path("download", "stored") + "?" + ogMediaParam + "=1", token: x.aliceDevice},
				{host: hopFile, target: x.path("download", "linksOff") + "?" + ogMediaParam + "=1", token: x.aliceDevice},
				{host: hopFile, target: "/f/" + x.keys["stored"] + "?" + ogMediaParam + "=1"},
				{host: hopFile, target: "/f/" + x.keys["stored"] + "/download?" + ogMediaParam + "=1"},
				{host: hopFile, target: "/zip/" + x.ids["stored"]},
			} {
				q.agent = accessUnfurler
				rec := x.do(t, q)
				wantStatus(t, "an unfurler's "+q.target, rec, 200)
				if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/html") || strings.Contains(rec.Body.String(), "alpha bytes") {
					t.Errorf("an unfurler's %s was answered %q, not the card", q.target, ct)
				}
			}
		},
		nil},
	{"an unfurler fetches a card's video on /view", routeView, asUnfurler,
		func(t *testing.T, x *accessFix) { x.cardVideo(t, x.path("view", "clip"), "") },
		func(x *accessFix) []accessWant {
			return []accessWant{visitorDid(auditlog.ActFileViewed, auditlog.ViaLink, x.ids["clip"], "clip.mp4")}
		}},
	{"an unfurler fetches a card's video on /download", routeDownload, asUnfurler,
		func(t *testing.T, x *accessFix) { x.cardVideo(t, x.path("download", "clip"), "") },
		func(x *accessFix) []accessWant {
			return []accessWant{visitorDid(auditlog.ActFileDownloaded, auditlog.ViaLink, x.ids["clip"], "clip.mp4")}
		}},
	{"an unfurler fetches a card's video on /site", routeSite, asUnfurler,
		func(t *testing.T, x *accessFix) { x.cardVideo(t, "/site/"+x.ids["clip"]+"/clip.mp4", "") },
		func(x *accessFix) []accessWant {
			return []accessWant{visitorDid(auditlog.ActFileViewed, auditlog.ViaLink, x.ids["clip"], "clip.mp4")}
		}},
	{"an unfurler fetches a card's video by its file link", routeFileLink, asUnfurler,
		func(t *testing.T, x *accessFix) { x.cardVideo(t, "/f/"+x.keys["clip"], "") },
		func(x *accessFix) []accessWant {
			return []accessWant{visitorDid(auditlog.ActFileViewed, auditlog.ViaFileLink, x.ids["clip"], "clip.mp4")}
		}},
	{"alice's bearer with an unfurler's agent is alice, on a links-off share", routeDownload, asUnfurler,
		func(t *testing.T, x *accessFix) { x.cardVideo(t, x.path("download", "clipOff"), x.aliceDevice) },
		func(x *accessFix) []accessWant {
			return []accessWant{aliceDid(auditlog.ViaToken, auditlog.ActFileDownloaded, x.ids["clipOff"], "clip.mp4")}
		}},
	{"a visitor passes the password form", routeUnlock, asVisitor,
		func(t *testing.T, x *accessFix) {
			wantStatus(t, "unlock", x.do(t, accessReq{method: "POST", host: hopApp, target: "/unlock/" + x.ids["pw"],
				form: true, body: url.Values{"password": {accessPassword}}.Encode()}), http.StatusSeeOther)
		},
		func(x *accessFix) []accessWant {
			return []accessWant{visitorDid(auditlog.ActPasswordPassed, auditlog.ViaLink, x.ids["pw"], "")}
		}},
	{"a visitor's wrong password on the form", routeUnlock, asVisitor,
		func(t *testing.T, x *accessFix) {
			wantStatus(t, "unlock", x.do(t, accessReq{method: "POST", host: hopApp, target: "/unlock/" + x.ids["pw"],
				form: true, body: url.Values{"password": {"MARK-wrong"}}.Encode()}), http.StatusUnauthorized)
		},
		func(x *accessFix) []accessWant {
			return []accessWant{visitorDid(auditlog.ActPasswordWrong, auditlog.ViaLink, x.ids["pw"], "").refused("wrong-password")}
		}},
	{"a visitor passes a file link's password form", routeFileForm, asVisitor,
		func(t *testing.T, x *accessFix) {
			wantStatus(t, "file link unlock", x.do(t, accessReq{method: "POST", host: hopFile, target: "/f/" + x.keys["pw"] + "/unlock",
				form: true, body: url.Values{"password": {accessPassword}}.Encode()}), http.StatusSeeOther)
		},
		func(x *accessFix) []accessWant {
			return []accessWant{visitorDid(auditlog.ActPasswordPassed, auditlog.ViaFileLink, x.ids["pw"], "")}
		}},
	{"a visitor's wrong password on a file link's form", routeFileForm, asVisitor,
		func(t *testing.T, x *accessFix) {
			wantStatus(t, "file link unlock", x.do(t, accessReq{method: "POST", host: hopFile, target: "/f/" + x.keys["pw"] + "/unlock",
				form: true, body: url.Values{"password": {"MARK-wrong"}}.Encode()}), http.StatusUnauthorized)
		},
		func(x *accessFix) []accessWant {
			return []accessWant{visitorDid(auditlog.ActPasswordWrong, auditlog.ViaFileLink, x.ids["pw"], "").refused("wrong-password")}
		}},
	{"a visitor uploads into a Receive Inbox", routeReceive, asVisitor,
		func(t *testing.T, x *accessFix) {
			wantStatus(t, "upload", x.do(t, accessReq{method: "PUT", host: hopApp,
				target: "/receive/" + x.ids["inbox"] + "/files/hello.txt", body: "hi there"}), http.StatusCreated)
		},
		func(x *accessFix) []accessWant {
			return []accessWant{visitorDid(auditlog.ActInboxUpload, auditlog.ViaInbox, x.ids["inbox"], "hello.txt").
				with(auditlog.Uploaded{Name: "hello.txt", Bytes: 8})}
		}},
	{"a visitor's upload into a full Receive Inbox", routeReceive, asVisitor,
		func(t *testing.T, x *accessFix) {
			wantStatus(t, "upload", x.do(t, accessReq{method: "PUT", host: hopApp,
				target: "/receive/" + x.ids["full"] + "/files/more.txt", body: "more"}), http.StatusRequestEntityTooLarge)
		},
		func(x *accessFix) []accessWant {
			return []accessWant{visitorDid(auditlog.ActInboxUpload, auditlog.ViaInbox, x.ids["full"], "").
				refused("receive-full").with(auditlog.Uploaded{Name: "more.txt", Bytes: 4})}
		}},
	{"alice reads a text share by bearer", routeText, asBearer,
		func(t *testing.T, x *accessFix) {
			wantStatus(t, "text", x.do(t, accessReq{host: hopApp, target: "/api/shares/" + x.ids["text"] + "/text", token: x.aliceDevice}), 200)
		},
		func(x *accessFix) []accessWant {
			return []accessWant{aliceDid(auditlog.ViaToken, auditlog.ActFileViewed, x.ids["text"], "note.txt")}
		}},
	{"alice reads a text share in the web app", routeText, asSession,
		func(t *testing.T, x *accessFix) {
			wantStatus(t, "text", x.req(t, "GET", "/api/shares/"+x.ids["text"]+"/text", x.session, ""), 200)
		},
		func(x *accessFix) []accessWant {
			return []accessWant{aliceDid(auditlog.ViaWebSession, auditlog.ActFileViewed, x.ids["text"], "note.txt")}
		}},
	{"the owner reads a text share", routeText, asOwner,
		func(t *testing.T, x *accessFix) {
			wantStatus(t, "text", x.do(t, accessReq{host: hopApp, target: "/api/shares/" + x.ids["text"] + "/text", token: testToken}), 200)
		},
		nil},
	{"alice's AI app reads a text share", routeText, asAIApp,
		func(t *testing.T, x *accessFix) {
			x.readTextByAIApp(t, x.agentConnection(t, "alice"), x.ids["text"])
		},
		func(x *accessFix) []accessWant {
			return []accessWant{aliceDid(auditlog.ViaAIApp, auditlog.ActFileViewed, x.ids["text"], "note.txt")}
		}},
	{"the owner's AI app reads a text share", routeText, asOwner,
		func(t *testing.T, x *accessFix) {
			x.readTextByAIApp(t, x.agentConnection(t, metadb.DefaultAdminName), x.ids["text"])
		},
		nil},
	{"alice reads part of a file by bearer", routeContent, asBearer,
		func(t *testing.T, x *accessFix) {
			wantStatus(t, "content", x.do(t, accessReq{host: hopApp, target: "/api/shares/" + x.ids["linksOff"] + "/content/a.txt?limit=16", token: x.aliceDevice}), 200)
		},
		func(x *accessFix) []accessWant {
			return []accessWant{aliceDid(auditlog.ViaToken, auditlog.ActFileViewed, x.ids["linksOff"], "a.txt")}
		}},
	{"alice reads part of a file in the web app", routeContent, asSession,
		func(t *testing.T, x *accessFix) {
			wantStatus(t, "content", x.req(t, "GET", "/api/shares/"+x.ids["stored"]+"/content/a.txt", x.session, ""), 200)
		},
		func(x *accessFix) []accessWant {
			return []accessWant{aliceDid(auditlog.ViaWebSession, auditlog.ActFileViewed, x.ids["stored"], "a.txt")}
		}},
	{"the owner reads part of a file", routeContent, asOwner,
		func(t *testing.T, x *accessFix) {
			wantStatus(t, "content", x.do(t, accessReq{host: hopApp, target: "/api/shares/" + x.ids["stored"] + "/content/a.txt", token: testToken}), 200)
		},
		nil},
	{"alice's AI app reads a linked file", routeContent, asAIApp,
		func(t *testing.T, x *accessFix) {
			x.toolByAIApp(t, x.agentConnection(t, "alice"), "read_file", `{"id":"`+x.ids["linked"]+`","path":"index.html"}`, "html")
		},
		func(x *accessFix) []accessWant {
			return []accessWant{aliceDid(auditlog.ViaAIApp, auditlog.ActFileViewed, x.ids["linked"], "index.html")}
		}},
	{"alice asks for part of a video, which answers none of it", routeContent, asBearer,
		func(t *testing.T, x *accessFix) {
			wantStatus(t, "content", x.do(t, accessReq{host: hopApp, target: "/api/shares/" + x.ids["clip"] + "/content/clip.mp4", token: x.aliceDevice}), 200)
		},
		nil},
	{"alice reads how a share's files start by bearer", routeStarts, asBearer,
		func(t *testing.T, x *accessFix) {
			wantStatus(t, "starts", x.do(t, accessReq{host: hopApp, target: "/api/shares/" + x.ids["stored"] + "/content", token: x.aliceDevice}), 200)
		},
		func(x *accessFix) []accessWant {
			return []accessWant{aliceDid(auditlog.ViaToken, auditlog.ActFileViewed, x.ids["stored"], "a.txt"),
				aliceDid(auditlog.ViaToken, auditlog.ActFileViewed, x.ids["stored"], "b.txt")}
		}},
	{"alice reads how a share's files start in the web app", routeStarts, asSession,
		func(t *testing.T, x *accessFix) {
			wantStatus(t, "starts", x.req(t, "GET", "/api/shares/"+x.ids["stored"]+"/content", x.session, ""), 200)
		},
		func(x *accessFix) []accessWant {
			return []accessWant{aliceDid(auditlog.ViaWebSession, auditlog.ActFileViewed, x.ids["stored"], "a.txt"),
				aliceDid(auditlog.ViaWebSession, auditlog.ActFileViewed, x.ids["stored"], "b.txt")}
		}},
	{"alice's AI app peeks at a share's files", routeStarts, asAIApp,
		func(t *testing.T, x *accessFix) {
			x.toolByAIApp(t, x.agentConnection(t, "alice"), "peek_files", `{"id":"`+x.ids["stored"]+`"}`, "bravo bytes")
		},
		func(x *accessFix) []accessWant {
			return []accessWant{aliceDid(auditlog.ViaAIApp, auditlog.ActFileViewed, x.ids["stored"], "a.txt"),
				aliceDid(auditlog.ViaAIApp, auditlog.ActFileViewed, x.ids["stored"], "b.txt")}
		}},
	{"the owner reads how a share's files start", routeStarts, asOwner,
		func(t *testing.T, x *accessFix) {
			wantStatus(t, "starts", x.do(t, accessReq{host: hopApp, target: "/api/shares/" + x.ids["stored"] + "/content", token: testToken}), 200)
		},
		nil},
	{"alice searches a share by bearer: the file that matched", routeSearch, asBearer,
		func(t *testing.T, x *accessFix) {
			wantStatus(t, "search", x.do(t, accessReq{method: "POST", host: hopApp, target: "/api/shares/" + x.ids["stored"] + "/search",
				token: x.aliceDevice, body: `{"query":"bravo"}`}), 200)
		},
		func(x *accessFix) []accessWant {
			return []accessWant{aliceDid(auditlog.ViaToken, auditlog.ActFileViewed, x.ids["stored"], "b.txt")}
		}},
	{"alice searches a share in the web app", routeSearch, asSession,
		func(t *testing.T, x *accessFix) {
			wantStatus(t, "search", x.req(t, "POST", "/api/shares/"+x.ids["stored"]+"/search", x.session, `{"query":"alpha"}`), 200)
		},
		func(x *accessFix) []accessWant {
			return []accessWant{aliceDid(auditlog.ViaWebSession, auditlog.ActFileViewed, x.ids["stored"], "a.txt")}
		}},
	{"the owner searches a share", routeSearch, asOwner,
		func(t *testing.T, x *accessFix) {
			wantStatus(t, "search", x.do(t, accessReq{method: "POST", host: hopApp, target: "/api/shares/" + x.ids["stored"] + "/search",
				token: testToken, body: `{"query":"bytes"}`}), 200)
		},
		nil},
	{"alice's AI app searches a share", routeSearch, asAIApp,
		func(t *testing.T, x *accessFix) {
			x.toolByAIApp(t, x.agentConnection(t, "alice"), "search_files", `{"id":"`+x.ids["stored"]+`","query":"ALPHA"}`, "alpha bytes")
		},
		func(x *accessFix) []accessWant {
			return []accessWant{aliceDid(auditlog.ViaAIApp, auditlog.ActFileViewed, x.ids["stored"], "a.txt")}
		}},
	{"alice reads a file in a server folder", routeSource, asBearer,
		func(t *testing.T, x *accessFix) {
			wantStatus(t, "source", x.do(t, accessReq{host: hopApp, target: "/api/sources/file?path=public-share/index.html",
				token: x.aliceDevice}), 200)
		},
		func(x *accessFix) []accessWant {
			return []accessWant{aliceDid(auditlog.ViaToken, auditlog.ActFileDownloaded, "", "public-share/index.html")}
		}},
	{"the owner opens a site's page by bearer", routeSite, asOwner,
		func(t *testing.T, x *accessFix) {
			wantStatus(t, "site", x.get(t, "/site/"+x.ids["site"]+"/index.html", testToken), 200)
		},
		nil},
	{"alice opens a site's page by bearer", routeSite, asBearer,
		func(t *testing.T, x *accessFix) {
			wantStatus(t, "site", x.get(t, "/site/"+x.ids["site"]+"/index.html", x.aliceDevice), 200)
		},
		func(x *accessFix) []accessWant {
			return []accessWant{aliceDid(auditlog.ViaToken, auditlog.ActFileViewed, x.ids["site"], "index.html")}
		}},
	{"alice opens a links-off site's page by her grant cookie", routeSite, asGrant,
		func(t *testing.T, x *accessFix) {
			named := x.namedSitePage(t)
			wantStatus(t, "the named page", x.do(t, accessReq{host: hopFile, target: named,
				cookies: []*http.Cookie{x.siteOffFile}, same: true}), 200)
		},
		func(x *accessFix) []accessWant {
			return []accessWant{aliceDid(auditlog.ViaGrant, auditlog.ActFileViewed, x.ids["siteOff"], "index.html")}
		}},
	{"a links-off site's stylesheet by its named site grant", routeSite, asSiteGrant,
		func(t *testing.T, x *accessFix) {
			style := strings.TrimSuffix(x.namedSitePage(t), "index.html") + "style.css"
			wantStatus(t, "the stylesheet", x.do(t, accessReq{host: hopFile, target: style, same: true,
				header: map[string]string{"Sec-Fetch-Dest": "style", "Sec-Fetch-Mode": "no-cors", "Sec-Fetch-Site": "cross-site"}}), 200)
		},
		func(x *accessFix) []accessWant {
			return []accessWant{aliceDid(auditlog.ViaGrant, auditlog.ActFileViewed, x.ids["siteOff"], "style.css")}
		}},
	{"alice views a linked share's file by bearer", routeView, asBearer,
		func(t *testing.T, x *accessFix) {
			wantStatus(t, "view", x.get(t, x.path("view", "linked"), x.aliceDevice), 200)
		},
		func(x *accessFix) []accessWant {
			return []accessWant{aliceDid(auditlog.ViaToken, auditlog.ActFileViewed, x.ids["linked"], "index.html")}
		}},
	{"alice downloads a linked share's zip by bearer", routeZip, asBearer,
		func(t *testing.T, x *accessFix) {
			wantStatus(t, "zip", x.get(t, "/zip/"+x.ids["linked"], x.aliceDevice), 200)
		},
		func(x *accessFix) []accessWant {
			return []accessWant{aliceDid(auditlog.ViaToken, auditlog.ActZipDownloaded, x.ids["linked"], "").
				with(auditlog.Zipped{Files: 1})}
		}},
	{"alice downloads a links-off share by her grant cookie", routeDownload, asGrant,
		func(t *testing.T, x *accessFix) {
			wantStatus(t, "download", x.get(t, x.path("download", "linksOff"), "", x.grantFile), 200)
		},
		func(x *accessFix) []accessWant {
			return []accessWant{aliceDid(auditlog.ViaGrant, auditlog.ActFileDownloaded, x.ids["linksOff"], "a.txt")}
		}},
	{"the owner opens a listing by bearer", routeShare, asOwner,
		func(t *testing.T, x *accessFix) {
			wantStatus(t, "listing", x.do(t, accessReq{host: hopApp, target: "/share/" + x.ids["stored"], token: testToken}), 200)
		},
		nil},
	{"alice opens a listing by bearer", routeShare, asBearer,
		func(t *testing.T, x *accessFix) {
			wantStatus(t, "listing", x.do(t, accessReq{host: hopApp, target: "/share/" + x.ids["stored"], token: x.aliceDevice}), 200)
		},
		func(x *accessFix) []accessWant {
			return []accessWant{aliceDid(auditlog.ViaToken, auditlog.ActShareOpened, x.ids["stored"], "")}
		}},
	{"alice downloads a stored share's zip by bearer", routeZip, asBearer,
		func(t *testing.T, x *accessFix) {
			wantStatus(t, "zip", x.get(t, "/zip/"+x.ids["stored"], x.aliceDevice), 200)
		},
		func(x *accessFix) []accessWant {
			return []accessWant{aliceDid(auditlog.ViaToken, auditlog.ActZipDownloaded, x.ids["stored"], "").
				with(auditlog.Zipped{Files: 2})}
		}},
	{"alice reads a file link by bearer", routeFileLink, asBearer,
		func(t *testing.T, x *accessFix) {
			wantStatus(t, "file link", x.get(t, "/f/"+x.keys["stored"], x.aliceDevice), 200)
		},
		func(x *accessFix) []accessWant {
			return []accessWant{aliceDid(auditlog.ViaToken, auditlog.ActFileViewed, x.ids["stored"], "a.txt")}
		}},
	{"alice downloads by a file link by bearer", routeFileDown, asBearer,
		func(t *testing.T, x *accessFix) {
			wantStatus(t, "file link download", x.get(t, "/f/"+x.keys["stored"]+"/download", x.aliceDevice), 200)
		},
		func(x *accessFix) []accessWant {
			return []accessWant{aliceDid(auditlog.ViaToken, auditlog.ActFileDownloaded, x.ids["stored"], "a.txt")}
		}},
	{"alice's web session on a file in a server folder is refused", routeSource, asSession,
		func(t *testing.T, x *accessFix) {
			rec := x.req(t, "GET", "/api/sources/file?path=public-share/index.html", x.session, "")
			wantStatus(t, "source", rec, http.StatusUnauthorized)
			if !strings.Contains(rec.Body.String(), "web-session-refused") {
				t.Fatalf("the source route answered a web session %s, want web-session-refused", rec.Body)
			}
		},
		nil},
	{"the owner downloads by a file link by bearer", routeFileDown, asOwner,
		func(t *testing.T, x *accessFix) {
			wantStatus(t, "file link download", x.get(t, "/f/"+x.keys["stored"]+"/download", testToken), 200)
		},
		nil},
}

// wantAccess fails unless got is exactly want, in order. A visitor's entry
// carries its visitor hash and an account's none; no entry carries any
// file key of the fixture.
func (x *accessFix) wantAccess(t *testing.T, what string, got []auditlog.Entry, want []accessWant) {
	t.Helper()
	var have []accessWant
	for _, e := range got {
		have = append(have, accessWant{Kind: e.ActorKind, Actor: e.Actor, Via: e.Via, Action: e.Action,
			Share: e.ShareID, File: e.FilePath, Result: e.Result, Detail: e.Detail})
		if (e.ActorKind == auditlog.KindVisitor) != (e.Visitor != "") {
			t.Errorf("%s: a %s entry with visitor %q", what, e.ActorKind, e.Visitor)
		}
		raw, err := json.Marshal(e)
		if err != nil {
			t.Fatal(err)
		}
		for _, key := range x.keys {
			if strings.Contains(string(raw), key) {
				t.Errorf("%s: an entry holds a file link's key: %s", what, raw)
			}
		}
		if strings.Contains(string(raw), "MARK-") {
			t.Errorf("%s: an entry holds a password: %s", what, raw)
		}
	}
	if len(have) == 0 && len(want) == 0 {
		return
	}
	if !reflect.DeepEqual(have, want) {
		t.Errorf("%s wrote\n  %+v\nwant\n  %+v", what, have, want)
	}
}

// An AI app's work on files is recorded as its account's, through an AI app:
// the owner's reads write nothing, another person's do, and an edit is a
// replaced file for both. An edit that is refused writes no change, and no
// entry holds the words searched for or written.
func TestTheAuditLogRecordsAnAIAppsEdits(t *testing.T) {
	x := newAccessFix(t, true)
	id := x.ids["stored"]
	x.grant(t, id, metadb.GrantInput{Kind: metadb.GrantUser, Name: "alice", Rights: metadb.Rights{Add: true, Edit: true}})
	alice := x.agentConnection(t, "alice")
	owner := x.agentConnection(t, metadb.DefaultAdminName)
	ownerDid := func(action string) accessWant {
		w := aliceDid(auditlog.ViaAIApp, action, id, "a.txt")
		w.Actor = metadb.DefaultAdminName
		return w
	}
	edit := func(raw, path, old, new string) *httptest.ResponseRecorder {
		return x.do(t, accessReq{method: "POST", host: hopApp, target: "/mcp", token: raw, agent: "Claude-User",
			body: `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"edit_file","arguments":` +
				`{"id":"` + id + `","path":"` + path + `","old_text":"` + old + `","new_text":"` + new + `"}}}`,
			header: map[string]string{"Content-Type": "application/json", "MCP-Protocol-Version": "2025-06-18"}})
	}
	for _, c := range []struct {
		name string
		do   func()
		want []accessWant
	}{
		{"the owner's search", func() { x.toolByAIApp(t, owner, "search_files", `{"id":"`+id+`","query":"alpha"}`, "a.txt") }, nil},
		{"the owner's edit", func() { edit(owner, "a.txt", "alpha", "MARK-owner") }, []accessWant{ownerDid(auditlog.ActFileReplaced)}},
		{"another person's edit", func() { edit(alice, "a.txt", "bytes", "MARK-alice") }, []accessWant{
			aliceDid(auditlog.ViaAIApp, auditlog.ActFileViewed, id, "a.txt"),
			aliceDid(auditlog.ViaAIApp, auditlog.ActFileReplaced, id, "a.txt")}},
		{"an edit that finds nothing", func() { edit(alice, "b.txt", "MARK-absent", "x") }, []accessWant{
			aliceDid(auditlog.ViaAIApp, auditlog.ActFileViewed, id, "b.txt")}},
		{"a search that finds nothing", func() {
			x.toolByAIApp(t, alice, "search_files", `{"id":"`+id+`","query":"MARK-absent"}`, "files_searched")
		}, nil},
	} {
		x.next()
		c.do()
		x.wantAccess(t, c.name, x.entries(), c.want)
	}
}

func TestEveryPathThatServesBytes(t *testing.T) {
	t.Parallel()
	x := newAccessFix(t, true)
	for _, row := range accessRows {
		x.next()
		row.Do(t, x)
		var want []accessWant
		if row.Want != nil {
			want = row.Want(x)
		}
		x.wantAccess(t, row.Name, x.entries(), want)
	}
}

func TestARefusalWritesNoAccessEntry(t *testing.T) {
	t.Parallel()
	x := newAccessFix(t, true)
	const stranger = "Qx7mK2pR9v"
	unknownKey := shareid.NewFileKey()
	expired := uploadShare(t, x, "Gone")
	execRaw(t, x.dir, `UPDATE shares SET expires_at = ? WHERE id = ?`, time.Now().Add(-time.Hour).UnixNano(), expired)
	locked := createInbox(t, x.h, `{"name":"Locked drop","receive":true,"password":"`+accessPassword+`"}`)
	closed := createInbox(t, x.h, `{"name":"Closed drop","receive":true}`)
	if rec := doReq(t, x.h, "PATCH", "/api/shares/"+closed, testToken, `{"closed":true}`); rec.Code != 200 {
		t.Fatalf("closing the inbox = %d %s", rec.Code, rec.Body)
	}

	refusals := []struct {
		name string
		q    accessReq
		code int
	}{
		{"an unknown share", accessReq{host: hopFile, target: "/view/" + stranger + "/" + x.slugs["stored"]}, 404},
		{"an unknown file", accessReq{host: hopFile, target: "/view/" + x.ids["stored"] + "/" + otherSlug}, 404},
		{"an unknown share's page", accessReq{host: hopApp, target: "/share/" + stranger}, 404},
		{"an unknown file link", accessReq{host: hopFile, target: "/f/" + unknownKey}, 404},
		{"a links-off share's file", accessReq{host: hopFile, target: x.path("view", "linksOff")}, http.StatusServiceUnavailable},
		{"a links-off share's page", accessReq{host: hopApp, target: "/share/" + x.ids["linksOff"]}, http.StatusServiceUnavailable},
		{"a links-off share's zip", accessReq{host: hopFile, target: "/zip/" + x.ids["linksOff"]}, http.StatusServiceUnavailable},
		{"a wrong ticket", accessReq{host: hopFile, target: x.path("download", "linksOff") + "?t=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}, http.StatusServiceUnavailable},
		{"a password share without its password", accessReq{host: hopFile, target: x.path("view", "pw")}, 200},
		{"a password share's file link without its password", accessReq{host: hopFile, target: "/f/" + x.keys["pw"]}, 200},
		{"an expired share", accessReq{host: hopFile, target: "/view/" + expired + "/" + onlySlug(t, x.h, expired)}, 404},
		{"a locked inbox", accessReq{method: "PUT", host: hopApp, target: "/receive/" + locked + "/files/x.txt", body: "x"}, 401},
		{"a closed inbox", accessReq{method: "PUT", host: hopApp, target: "/receive/" + closed + "/files/x.txt", body: "x"}, 403},
		{"an inbox's content", accessReq{host: hopFile, target: "/zip/" + x.ids["full"]}, 404},
		{"a listing's folder it does not hold", accessReq{host: hopApp, target: "/share/" + x.ids["stored"] + "?dir=nowhere"}, 404},
		{"a listing's folder that is no path", accessReq{host: hopApp, target: "/share/" + x.ids["stored"] + "?dir=../up"}, 404},
	}
	for _, c := range refusals {
		x.next()
		wantStatus(t, c.name, x.do(t, c.q), c.code)
		x.wantAccess(t, c.name, x.entries(), nil)
	}

	// Ten wrong guesses from one address write ten entries; the block they
	// start writes one more, however often the address tries during it.
	x.next()
	wrong := url.Values{"password": {"MARK-wrong"}}.Encode()
	first := true
	for range pwFailLimit {
		x.do(t, accessReq{method: "POST", host: hopApp, target: "/unlock/" + x.ids["pw"], form: true, body: wrong, same: !first})
		first = false
	}
	for range 5 {
		rec := x.do(t, accessReq{method: "POST", host: hopApp, target: "/unlock/" + x.ids["pw"], form: true, body: wrong, same: true})
		wantStatus(t, "a guess while blocked", rec, http.StatusTooManyRequests)
	}
	var want []accessWant
	for range pwFailLimit {
		want = append(want, visitorDid(auditlog.ActPasswordWrong, auditlog.ViaLink, x.ids["pw"], "").refused("wrong-password"))
	}
	want = append(want, visitorDid(auditlog.ActPasswordWrong, auditlog.ViaLink, x.ids["pw"], "").refused("locked-out"))
	x.wantAccess(t, "a blocked address", x.entries(), want)

	// A full inbox refuses one address's uploads; one entry a minute says so.
	x.next()
	for i := range 4 {
		x.do(t, accessReq{method: "PUT", host: hopApp, target: "/receive/" + x.ids["full"] + "/files/more.txt", body: "more", same: i > 0})
	}
	x.wantAccess(t, "four refused uploads", x.entries(), []accessWant{
		visitorDid(auditlog.ActInboxUpload, auditlog.ViaInbox, x.ids["full"], "").refused("receive-full").
			with(auditlog.Uploaded{Name: "more.txt", Bytes: 4}),
	})

	// Alice signs out: her grant cookie opens nothing, and writes nothing.
	if out := x.req(t, "DELETE", "/api/web/session", x.session, ""); out.Code != http.StatusOK {
		t.Fatalf("sign-out = %d %s", out.Code, out.Body)
	}
	x.next()
	wantStatus(t, "a revoked grant cookie", x.get(t, x.path("view", "linksOff"), "", x.grantFile), http.StatusServiceUnavailable)
	wantStatus(t, "a revoked grant cookie's zip", x.get(t, "/zip/"+x.ids["linksOff"], "", x.grantFile), http.StatusServiceUnavailable)
	x.wantAccess(t, "a revoked grant cookie", x.entries(), nil)
}

// results counts the entries of es by their result.
func results(es []auditlog.Entry) map[string]int {
	n := map[string]int{}
	for _, e := range es {
		n[e.Result]++
	}
	return n
}

func TestRefusalWritesAreBoundedAcrossAddresses(t *testing.T) {
	t.Parallel()
	wrong := url.Values{"password": {"MARK-wrong"}}.Encode()

	// The share's lane refuses guesses from many addresses none of which is
	// blocked: one locked-out entry for the lane's block, not one per address.
	x := newAccessFix(t, true)
	guess := func(same bool) int {
		return x.do(t, accessReq{method: "POST", host: hopApp, target: "/unlock/" + x.ids["pw"],
			form: true, body: wrong, same: same}).Code
	}
	for range laneFree + 1 {
		guess(false)
	}
	refused := 0
	for range 20 {
		guess(false)
		if guess(true) == http.StatusTooManyRequests {
			refused++
		}
	}
	if refused != 20 {
		t.Fatalf("the lane refused %d of 20 addresses' second guesses, want every one", refused)
	}
	es := x.entries()
	if n := results(es); n["locked-out"] != 1 || n["wrong-password"] != len(es)-1 {
		t.Errorf("twenty addresses refused by the lane wrote %v, want one locked-out beside the wrong guesses", n)
	}

	// Guesses another website makes in its visitors' browsers (a ?pw= in an
	// image) are written as cross-site, never as the visitor's own guess or
	// lockout, and the cross-site lane's block writes one entry.
	y := newAccessFix(t, true)
	for range 30 {
		y.do(t, accessReq{host: hopFile, target: y.path("view", "pw") + "?pw=MARK-wrong",
			header: map[string]string{"Sec-Fetch-Site": "cross-site", "Sec-Fetch-Dest": "image"}})
	}
	es = y.entries()
	if n := results(es); n["cross-site"] != laneFree+2 || len(es) != n["cross-site"] {
		t.Errorf("thirty cross-site guesses wrote %v, want %d cross-site and nothing else", n, laneFree+2)
	}
	for _, e := range es {
		if e.Action != auditlog.ActPasswordWrong {
			t.Errorf("a cross-site guess wrote %s", e.Action)
		}
	}

	// A full inbox refuses uploads from thirty addresses: one entry a minute.
	x.next()
	for range 30 {
		x.do(t, accessReq{method: "PUT", host: hopApp, target: "/receive/" + x.ids["full"] + "/files/more.txt", body: "more"})
	}
	if n := len(x.entries()); n != 1 {
		t.Errorf("thirty addresses' refused uploads wrote %d entries, want 1", n)
	}
	x.clock.add(auditTransferWindow + time.Second)
	x.do(t, accessReq{method: "PUT", host: hopApp, target: "/receive/" + x.ids["full"] + "/files/more.txt", body: "more"})
	if n := len(x.entries()); n != 2 {
		t.Errorf("a refused upload a minute later wrote %d entries in all, want 2", n)
	}
}

// uploadShare makes a share named name holding one file and answers its id.
func uploadShare(t *testing.T, x *accessFix, name string) string {
	t.Helper()
	id := createInbox(t, x.h, `{"name":"`+name+`"}`)
	uploadGetSlug(t, x.h, id, "gone.txt", "gone bytes")
	return id
}

func TestNoEntryWithoutBytes(t *testing.T) {
	t.Parallel()
	x := newAccessFix(t, true)
	view := x.path("view", "stored")
	wantStatus(t, "HEAD", x.do(t, accessReq{method: "HEAD", host: hopFile, target: view}), 200)
	x.wantAccess(t, "HEAD", x.entries(), nil)

	etag := x.get(t, view, testToken).Header().Get("ETag")
	if etag == "" {
		t.Fatal("the file has no ETag")
	}
	x.next()
	wantStatus(t, "a revalidation", x.do(t, accessReq{host: hopFile, target: view, header: map[string]string{"If-None-Match": etag}}), 304)
	x.wantAccess(t, "a 304", x.entries(), nil)
	wantStatus(t, "a plain GET", x.do(t, accessReq{host: hopFile, target: view, same: true}), 200)
	x.wantAccess(t, "the GET after the 304", x.entries(), []accessWant{
		visitorDid(auditlog.ActFileViewed, auditlog.ViaLink, x.ids["stored"], "a.txt"),
	})

	// A HEAD of a text share sends no note and holds no place in the
	// transfer table: the GET right after it is the entry.
	x.next()
	text := "/api/shares/" + x.ids["text"] + "/text"
	wantStatus(t, "a text share's HEAD", x.do(t, accessReq{method: "HEAD", host: hopApp, target: text, token: x.aliceDevice}), 200)
	x.wantAccess(t, "a text share's HEAD", x.entries(), nil)
	wantStatus(t, "its GET", x.do(t, accessReq{host: hopApp, target: text, token: x.aliceDevice, same: true}), 200)
	x.wantAccess(t, "the GET after the HEAD", x.entries(), []accessWant{
		aliceDid(auditlog.ViaToken, auditlog.ActFileViewed, x.ids["text"], "note.txt"),
	})
}

func TestTheZipEntryIsWrittenAtItsFirstByte(t *testing.T) {
	t.Parallel()
	x := newAccessFix(t, true)
	waiting := createInbox(t, x.h, `{"name":"Waiting","files":[{"path":"p.txt","size":5}]}`)
	x.next()
	wantStatus(t, "the waiting page", x.do(t, accessReq{host: hopFile, target: "/zip/" + waiting,
		header: map[string]string{"Accept": "text/html"}}), 200)
	x.wantAccess(t, "the waiting page", x.entries(), nil)

	for _, c := range []struct {
		role  string
		files int
	}{{"stored", 2}, {"linked", 1}, {"live", 1}} {
		x.next()
		wantStatus(t, c.role+" zip", x.get(t, "/zip/"+x.ids[c.role], ""), 200)
		x.wantAccess(t, c.role+" zip", x.entries(), []accessWant{
			visitorDid(auditlog.ActZipDownloaded, auditlog.ViaLink, x.ids[c.role], "").with(auditlog.Zipped{Files: c.files}),
		})
	}

	x.next()
	rec := x.do(t, accessReq{host: hopFile, target: "/zip/" + x.ids["stored"], header: map[string]string{"Range": "bytes=10-"}})
	wantStatus(t, "a resumed zip", rec, http.StatusPartialContent)
	x.wantAccess(t, "a resumed zip", x.entries(), []accessWant{
		visitorDid(auditlog.ActZipDownloaded, auditlog.ViaLink, x.ids["stored"], "").with(auditlog.Zipped{Files: 2}),
	})
}

// A range from any byte sends the file's bytes, so it is a transfer: a
// reader who skips byte 0 is recorded like one who does not. A player's
// many ranges within auditTransferWindow are one entry, and a resume after
// it is another.
func TestARangedReadIsATransfer(t *testing.T) {
	t.Parallel()
	x := newAccessFix(t, true)
	for _, c := range []struct {
		what string
		q    accessReq
		want func() accessWant
	}{
		{"alice's bearer from byte 1", accessReq{host: hopFile, target: x.path("download", "stored"), token: x.aliceDevice,
			header: map[string]string{"Range": "bytes=1-"}},
			func() accessWant {
				return aliceDid(auditlog.ViaToken, auditlog.ActFileDownloaded, x.ids["stored"], "a.txt")
			}},
		{"a visitor's suffix range", accessReq{host: hopFile, target: x.path("view", "stored"),
			header: map[string]string{"Range": "bytes=-3"}},
			func() accessWant {
				return visitorDid(auditlog.ActFileViewed, auditlog.ViaLink, x.ids["stored"], "a.txt")
			}},
		{"a visitor's zip from byte 1", accessReq{host: hopFile, target: "/zip/" + x.ids["stored"],
			header: map[string]string{"Range": "bytes=1-"}},
			func() accessWant {
				return visitorDid(auditlog.ActZipDownloaded, auditlog.ViaLink, x.ids["stored"], "").with(auditlog.Zipped{Files: 2})
			}},
		{"a visitor's file link from byte 2", accessReq{host: hopFile, target: "/f/" + x.keys["stored"] + "/download",
			header: map[string]string{"Range": "bytes=2-4"}},
			func() accessWant {
				return visitorDid(auditlog.ActFileDownloaded, auditlog.ViaFileLink, x.ids["stored"], "a.txt")
			}},
	} {
		x.next()
		wantStatus(t, c.what, x.do(t, c.q), http.StatusPartialContent)
		x.wantAccess(t, c.what, x.entries(), []accessWant{c.want()})
	}

	x.next()
	view := x.path("view", "stored")
	for i, rng := range []string{"bytes=0-3", "bytes=4-7", "bytes=8-", "bytes=2-5"} {
		wantStatus(t, "a seek", x.do(t, accessReq{host: hopFile, target: view, header: map[string]string{"Range": rng}, same: i > 0}),
			http.StatusPartialContent)
	}
	x.wantAccess(t, "a player's four ranges", x.entries(), []accessWant{
		visitorDid(auditlog.ActFileViewed, auditlog.ViaLink, x.ids["stored"], "a.txt"),
	})
	x.clock.add(auditTransferWindow + time.Second)
	wantStatus(t, "a resume", x.do(t, accessReq{host: hopFile, target: view, header: map[string]string{"Range": "bytes=6-"}, same: true}),
		http.StatusPartialContent)
	if n := len(x.entries()); n != 2 {
		t.Errorf("a resume after the window wrote %d entries in all, want 2", n)
	}
}

func TestAGalleryWithoutTiles(t *testing.T) {
	t.Parallel()
	x := newAccessFix(t, true)
	id := createInbox(t, x.h, `{"name":"Pictures"}`)
	var slugs []string
	for i := range 20 {
		slugs = append(slugs, uploadGetSlug(t, x.h, id, fmt.Sprintf("p%02d.jpg", i), string(aJPEG(t, 8, 6))))
	}
	if rec := doReq(t, x.h, "PATCH", "/api/shares/"+id, testToken, `{"media":true}`); rec.Code != 200 {
		t.Fatalf("media = %d %s", rec.Code, rec.Body)
	}
	if rec := doReq(t, x.h, "PUT", "/api/shares/"+id+"/thumbs/"+slugs[0], testToken, string(aJPEG(t, 4, 3))); rec.Code != 204 {
		t.Fatalf("tile = %d %s", rec.Code, rec.Body)
	}
	if rec := doReq(t, x.h, "PUT", "/api/shares/"+id+"/poster", testToken, string(aJPEG(t, 8, 6))); rec.Code != 204 {
		t.Fatalf("poster = %d %s", rec.Code, rec.Body)
	}
	x.next()
	wantStatus(t, "the gallery", x.do(t, accessReq{host: hopApp, target: "/share/" + id}), 200)
	want := []accessWant{visitorDid(auditlog.ActShareOpened, auditlog.ViaLink, id, "")}
	for i, slug := range slugs {
		wantStatus(t, "a picture", x.do(t, accessReq{host: hopFile, target: "/view/" + id + "/" + slug, same: true}), 200)
		want = append(want, visitorDid(auditlog.ActFileViewed, auditlog.ViaLink, id, fmt.Sprintf("p%02d.jpg", i)))
	}
	wantStatus(t, "a tile", x.do(t, accessReq{host: hopFile, target: "/thumb/" + id + "/" + slugs[0], same: true}), 200)
	wantStatus(t, "the poster", x.do(t, accessReq{host: hopApp, target: "/card/" + id + "/poster.jpg", same: true}), 200)
	wantStatus(t, "the card", x.do(t, accessReq{host: hopApp, target: "/card.png", same: true}), 200)
	x.wantAccess(t, "one visitor's gallery", x.entries(), want)
}

func TestEveryPublicRouteIsClassifiedForTheAuditLog(t *testing.T) {
	t.Parallel()
	driven := map[string]bool{}
	drivenAs := map[[2]string]bool{}
	known := map[string]bool{asOwner: true, asBearer: true, asTicket: true, asGrant: true,
		asSiteGrant: true, asSession: true, asAIApp: true, asVisitor: true, asUnfurler: true}
	for _, row := range accessRows {
		driven[row.Route] = true
		drivenAs[[2]string{row.Route, row.Reader}] = true
		if !known[row.Reader] {
			t.Errorf("row %q reads as %q, which is no reader tag", row.Name, row.Reader)
		}
	}
	for key, class := range apiByteRoutes {
		if class == "bytes" && !slices.Contains(byteRouteReaders[key], asSession) {
			t.Errorf("%s answers file content, but byteRouteReaders does not name the web session for it", key)
		}
		if class == "bytes" && agentRoutes[key] && !slices.Contains(byteRouteReaders[key], asAIApp) {
			t.Errorf("%s answers file content to a tool of the MCP endpoint, but byteRouteReaders does not name the AI app for it", key)
		}
	}
	for route, readers := range byteRouteReaders {
		for _, as := range readers {
			if !drivenAs[[2]string{route, as}] {
				t.Errorf("%s admits the %s, but no row of accessRows drives it so", route, as)
			}
		}
	}
	seen := map[string]bool{}
	for _, r := range registeredRoutes(t) {
		key := r.Method + " " + r.Pattern
		seen[key] = true
		if strings.HasPrefix(r.Pattern, "/api/") {
			if cookieRoutes[key] == cookieBytes {
				if _, ok := apiByteRoutes[key]; !ok {
					t.Errorf("%s answers file content but is not in apiByteRoutes: decide whether it "+
						"sends someone a file the audit log records", key)
				}
			}
			continue
		}
		if _, ok := byteRoutes[key]; !ok {
			t.Errorf("route %q is registered but not in byteRoutes: decide whether it sends a "+
				"share's bytes (and add the row that drives it to accessRows) or none", key)
		}
	}
	for _, table := range []map[string]string{byteRoutes, apiByteRoutes} {
		for key, class := range table {
			if !seen[key] {
				t.Errorf("%q is classified for the audit log, but api.go does not register it", key)
			}
			switch class {
			case "bytes":
				if !driven[key] {
					t.Errorf("%s sends bytes, but no row of accessRows drives it", key)
				}
				if len(byteRouteReaders[key]) == 0 {
					t.Errorf("%s sends bytes, but byteRouteReaders names no reader it admits", key)
				}
			case "none":
			default:
				t.Errorf("%s is classified %q, want bytes or none", key, class)
			}
		}
	}
}

// A cookieless reader is keyed by its address as the lockouts key it: an
// IPv6 address by its /64, so one host rotating through its /64 is one
// reader, and an IPv4 address by itself.
func TestACookielessReaderIsKeyedByItsSlash64(t *testing.T) {
	t.Parallel()
	x := newAccessFix(t, true)
	get := func(addr string) {
		t.Helper()
		r := httptest.NewRequest("GET", x.path("view", "stored"), nil)
		r.Host = hopFile
		r.RemoteAddr = addr
		rec := httptest.NewRecorder()
		x.h.ServeHTTP(rec, r)
		wantStatus(t, "view from "+addr, rec, 200)
	}
	x.next()
	for i := 1; i <= 50; i++ {
		get(fmt.Sprintf("[2001:db8:1:2::%x]:4000", i))
	}
	if n := len(x.entries()); n != 1 {
		t.Errorf("50 addresses of one /64 wrote %d entries, want 1", n)
	}
	get("[2001:db8:1:3::1]:4000")
	if n := len(x.entries()); n != 2 {
		t.Errorf("another /64 wrote %d entries in all, want 2", n)
	}
	x.next()
	for range 50 {
		get("198.51.100.77:4000")
	}
	get("198.51.100.78:4000")
	if n := len(x.entries()); n != 2 {
		t.Errorf("two IPv4 addresses wrote %d entries, want 2", n)
	}
}
