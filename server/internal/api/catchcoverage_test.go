package api

import (
	"net/http"
	"strings"
	"testing"

	"hyperdrop/server/internal/dropid"
	"hyperdrop/server/internal/linked"
)

// What a CATCH owes each public route. A catch collects files
// strangers upload INTO it, so its content is never served publicly: that is
// the containment rule, and it is the one invariant here whose failure hands
// somebody else's private uploads to anyone holding the link.
//
// The rule lives in `visibleDrop`, which every public read is supposed to
// resolve through. Nothing but this file forces a NEW public route to resolve
// through it: a route that reaches for `visibleDropAny` (or reads the drop
// directly) still answers, it just answers with content that was never meant
// to be public. That is the same open-and-silent shape the origin split has,
// and it is answered the same way: by walking the mux rather than by keeping
// a hand-written list of paths in step with it.
type catchExposure int

const (
	// hidden: an anonymous request must answer 404 for a catch.
	hidden catchExposure = iota
	// catchOwn: the link's own public surface. The upload page, the
	// anonymous PUT that feeds it, and the unlock that a password-protected
	// upload page needs are exactly the three carve-outs, and
	// they are the reason `visibleDropAny` exists at all.
	catchOwn
	// notDropScoped: the route takes no drop id, so containment cannot
	// apply to it.
	notDropScoped
	// beforeLookup: the route answers without resolving the drop at all, so
	// it says the same thing for every well-formed id and can leak nothing by
	// saying it. Asserted rather than waived: the answer must MATCH what an id
	// that never existed gets, so a route that starts resolving the drop
	// stops qualifying.
	beforeLookup
)

func (e catchExposure) String() string {
	switch e {
	case hidden:
		return "hidden from the public"
	case catchOwn:
		return "the link's own surface"
	case beforeLookup:
		return "answered before any lookup"
	default:
		return "not drop-scoped"
	}
}

// routeExposure names every public route registered in api.go and what a
// catch owes it. Every entry is a decision: `catchOwn` is as
// deliberate as `hidden`, and adding a route means making one.
var routeExposure = map[string]catchExposure{
	"GET /.well-known/hyperdrop-names": notDropScoped,
	"GET /":                            notDropScoped,
	"GET /card-video.png":              notDropScoped,
	"GET /card.png":                    notDropScoped,
	"GET /favicon.ico":                 notDropScoped,
	"GET /icon.svg":                    notDropScoped,
	"GET /card/{id}/poster.jpg":        hidden,
	"GET /download/{id}/{path...}":     hidden,
	"GET /drop/{id}":                   hidden,
	"GET /drop/{id}/status":            hidden,
	// Redirects to /site/{id}/ on the id's SHAPE alone (relative references in
	// an index need the trailing slash), without resolving the drop.
	"GET /site/{id}":               beforeLookup,
	"GET /site/{id}/{path...}":     hidden,
	"GET /thumb/{id}/{slug}":       hidden,
	"GET /view/{id}/{path...}":     hidden,
	"GET /zip/{id}":                hidden,
	"GET /catch/{id}":              catchOwn,
	"PUT /catch/{id}/files/{name}": catchOwn,
	"POST /unlock/{id}":            catchOwn,
}

// Every registered public route is classified, and every classification is a
// route that exists. Without the second half a renamed route leaves a stale
// entry behind that keeps asserting about a path nothing serves.
func TestEveryPublicRouteIsClassifiedForContainment(t *testing.T) {
	seen := map[string]bool{}
	for _, r := range registeredRoutes(t) {
		if strings.HasPrefix(r.Pattern, "/api/") {
			continue // Bearer-authenticated: the owner's own surface.
		}
		key := r.Method + " " + r.Pattern
		seen[key] = true
		if _, ok := routeExposure[key]; !ok {
			t.Errorf("route %q is registered but not in routeExposure: decide whether a "+
				"catch is hidden from it or serves it", key)
		}
	}
	for key := range routeExposure {
		if !seen[key] {
			t.Errorf("routeExposure names %q, which api.go does not register", key)
		}
	}
}

// The rule itself, driven through every route the table calls hidden.
//
// TWO drops, identical in content, differing only in `catch`. Each hidden
// route must SERVE the ordinary one and refuse the catch one, and the first
// half is what keeps the second from passing for the wrong reason: a probe
// that 404s because the drop holds no such thing proves nothing about the
// gate, and a mutation putting the thumbnail route on the unrefusing gate went
// undetected until the ordinary drop was there to show the route can answer
// at all.
func TestACatchIsHiddenOnEveryPublicReadRoute(t *testing.T) {
	// The fixture volume is scanned in before the handler is built: the
	// server roots gate every serve, so a linked probe cannot be added to a
	// running handler.
	vol := seedLinkedVolume(t)
	roots, err := linked.NewRoots(nil, []string{vol})
	if err != nil {
		t.Fatal(err)
	}
	h := New(testBackendWithRoots(t, roots), "2.0.0", testDomain(t), nil)
	ordinary, ordinarySlug := publicProbeDrop(t, h, false)
	link, linkSlug := publicProbeDrop(t, h, true)
	linkedID, linkedSlug := publicProbeLinkedDrop(t, h)

	// A well-formed id that names nothing, for the routes that answer before
	// they look anything up.
	const stranger = "Qx7mK2pR9v"

	tested := 0
	for key, exposure := range routeExposure {
		method, pattern, _ := strings.Cut(key, " ")
		switch exposure {
		case hidden:
			// The ordinary drop proves the route can answer at all.
			served := doReq(t, h, method, catchPath(pattern, ordinary, ordinarySlug), "", "")
			if served.Code == 404 {
				t.Errorf("%s %s = 404 for an ORDINARY drop: this probe cannot tell a "+
					"refused catch from a route with nothing to serve", method, pattern)
				continue
			}
			path := catchPath(pattern, link, linkSlug)
			if rec := doReq(t, h, method, path, "", ""); rec.Code != 404 {
				t.Errorf("%s %s = %d, want 404: this route serves a catch's content "+
					"to anyone holding the link", method, path, rec.Code)
			}
			tested++
		case beforeLookup:
			mine := doReq(t, h, method, catchPath(pattern, link, linkSlug), "", "")
			none := doReq(t, h, method, catchPath(pattern, stranger, linkSlug), "", "")
			wantLocation := strings.Replace(none.Header().Get("Location"), stranger, link, 1)
			if mine.Code != none.Code || mine.Header().Get("Location") != wantLocation {
				t.Errorf("%s %s answers %d for a catch and %d for an id that never "+
					"existed: it is resolving the drop, so it owes the containment rule",
					method, pattern, mine.Code, none.Code)
			}
			tested++
		}
	}
	if tested == 0 {
		t.Fatal("no routes were exercised: the table has drifted from the mux")
	}

	// A linked drop is a third kind alongside the ordinary and the catch
	// probe above: its content lives under a server folder rather than
	// uploaded bytes, and every hidden route must serve it exactly like an
	// ordinary drop.
	for key, exposure := range routeExposure {
		if exposure != hidden {
			continue
		}
		method, pattern, _ := strings.Cut(key, " ")
		path := catchPath(pattern, linkedID, linkedSlug)
		if rec := doReq(t, h, method, path, "", ""); rec.Code == 404 {
			t.Errorf("%s %s = 404 for a LINKED drop: this route should serve its content "+
				"like an ordinary drop", method, path)
		}
	}

	// A REVOKED linked drop is the fourth kind: its owner's allowlist no
	// longer covers its source, so every hidden route must serve none of
	// its bytes, whether it answers 404, the unavailable page, or (the
	// status route alone) its own JSON unavailable body.
	// A drop revoked by an allowlist edit and one a restore landed revoked
	// are both walked: they reach the revoked state by different writes.
	editedID, editedSlug := publicProbeRevokedDrop(t, h)
	restoredID, restoredSlug := publicProbeRestoredRevokedDrop(t, h)
	for _, probe := range []struct{ id, slug string }{{editedID, editedSlug}, {restoredID, restoredSlug}} {
		for key, exposure := range routeExposure {
			if exposure != hidden {
				continue
			}
			method, pattern, _ := strings.Cut(key, " ")
			path := catchPath(pattern, probe.id, probe.slug)
			rec := doReq(t, h, method, path, "", "")
			if strings.Contains(rec.Body.String(), "<h1>hi</h1>") {
				t.Errorf("%s %s served a revoked source's bytes", method, path)
			}
			if rec.Code != 404 && !strings.Contains(rec.Body.String(), "not available on this server") &&
				!strings.Contains(rec.Body.String(), `"unavailable":true`) {
				t.Errorf("%s %s = %d for a REVOKED drop: neither 404, the unavailable page, nor a JSON unavailable body", method, path, rec.Code)
			}
		}
	}
}

// publicProbeRestoredRevokedDrop restores a linked drop of a folder the
// restoring account is not granted, which the server lands revoked. Answers
// the drop id and the slug the record handed its one entry.
func publicProbeRestoredRevokedDrop(t *testing.T, h http.Handler) (string, string) {
	t.Helper()
	token := grantedUser(t, h, "restoree")
	const id = "RRRRRRRRRR"
	slug := dropid.NewSlug()
	rec := doReq(t, h, "PUT", "/api/restore/drops/"+id, token,
		linkedRecord(t, id, "public-drop", probeFileName, slug, nil))
	if rec.Code != 201 {
		t.Fatalf("restored revoked probe = %d %s", rec.Code, rec.Body)
	}
	return id, slug
}

// probeFileName is a PAGE, because /site and /view answer for one; naming the
// probe's file anything else makes those routes 404 for a reason that has
// nothing to do with containment.
const probeFileName = "index.html"

// publicProbeDrop builds a drop that every hidden route has something to
// serve from: a page to render, a poster to unfurl and a tile to draw. It
// returns the drop id and its file's slug.
//
// The file is `index.html` because /site and /view answer for a PAGE; naming
// it anything else makes those two routes 404 for a reason that has nothing to
// do with containment.
func publicProbeDrop(t *testing.T, h http.Handler, catch bool) (string, string) {
	t.Helper()
	body := `{"name":"probe","files":[{"path":"` + probeFileName + `","size":15}]}`
	if catch {
		body = `{"name":"probe","catch":true}`
	}
	id := createCatch(t, h, body)
	if catch {
		// A catch takes its files through the anonymous PUT.
		if rec := doReq(t, h, "PUT", "/catch/"+id+"/files/"+probeFileName, "", "<html>hi</html>"); rec.Code != 201 {
			t.Fatalf("catch upload = %d %s", rec.Code, rec.Body)
		}
	} else if rec := doReq(t, h, "PUT", "/api/drops/"+id+"/files/"+probeFileName, testToken,
		"<html>hi</html>"); rec.Code != 201 {
		t.Fatalf("upload = %d %s", rec.Code, rec.Body)
	}
	var sh struct {
		Files []struct {
			Slug string `json:"slug"`
		} `json:"files"`
	}
	unmarshal(t, doReq(t, h, "GET", "/api/drops/"+id, testToken, ""), &sh)
	if len(sh.Files) != 1 {
		t.Fatalf("probe drop holds %d files, want one", len(sh.Files))
	}
	slug := sh.Files[0].Slug
	if rec := doReq(t, h, "PUT", "/api/drops/"+id+"/poster", testToken,
		string(aJPEG(t, 8, 6))); rec.Code != 204 {
		t.Fatalf("poster = %d %s", rec.Code, rec.Body)
	}
	if rec := doReq(t, h, "PUT", "/api/drops/"+id+"/thumbs/"+slug, testToken,
		string(aJPEG(t, 8, 6))); rec.Code != 204 {
		t.Fatalf("thumb = %d %s", rec.Code, rec.Body)
	}
	return id, slug
}

// publicProbeLinkedDrop is publicProbeDrop for a drop whose content lives
// under a server folder rather than uploaded bytes: it points the drop at
// public-drop/index.html on a fixture volume (the same fixture
// linkedserve_test.go seeds), which plays probeFileName's role for a linked
// drop the way the ordinary and catch probes' own upload does for theirs.
// It returns the drop id and its file's slug.
func publicProbeLinkedDrop(t *testing.T, h http.Handler) (string, string) {
	t.Helper()
	id := createCatch(t, h, `{"source":"public-drop"}`)
	var sh struct {
		Files []struct {
			Slug string `json:"slug"`
		} `json:"files"`
	}
	unmarshal(t, doReq(t, h, "GET", "/api/drops/"+id, testToken, ""), &sh)
	if len(sh.Files) != 1 {
		t.Fatalf("linked probe drop holds %d files, want one", len(sh.Files))
	}
	slug := sh.Files[0].Slug
	if rec := doReq(t, h, "PUT", "/api/drops/"+id+"/poster", testToken,
		string(aJPEG(t, 8, 6))); rec.Code != 204 {
		t.Fatalf("poster = %d %s", rec.Code, rec.Body)
	}
	// A linked entry's slug is minted beside the walk rather than stored as a
	// file row, and the thumbnail route reads both, so /thumb serves a linked
	// drop exactly like an ordinary one and the loop below proves it.
	if rec := doReq(t, h, "PUT", "/api/drops/"+id+"/thumbs/"+slug, testToken,
		string(aJPEG(t, 8, 6))); rec.Code != 204 {
		t.Fatalf("linked thumbnail write = %d %s", rec.Code, rec.Body)
	}
	return id, slug
}

// publicProbeRevokedDrop builds a linked drop owned by a granted user, then
// takes the grant away with the confirmed users PATCH. Answers the drop id
// and the slug its one entry had while it was live.
func publicProbeRevokedDrop(t *testing.T, h http.Handler) (string, string) {
	t.Helper()
	token := grantedUser(t, h, "revokee", "public-drop")
	rec := doReq(t, h, "POST", "/api/drops", token, `{"source":"public-drop"}`)
	if rec.Code != 201 {
		t.Fatalf("revoked probe create = %d %s", rec.Code, rec.Body)
	}
	var made revokedView
	unmarshal(t, rec, &made)
	slug := slugOf(t, made, "index.html")
	if rec := doReq(t, h, "PATCH", "/api/users/revokee", testToken, `{"sourceRoots":[],"confirmRevoke":true}`); rec.Code != 200 {
		t.Fatalf("revoke = %d %s", rec.Code, rec.Body)
	}
	return made.ID, slug
}

// catchPath fills a mux pattern with this drop's own id, slug and relpath.
//
// Distinct from samplePath, which uses fixed stand-ins: containment can only
// be tested against content that really exists, since a made-up id answers 404
// whatever the gate does.
//
// `{path...}` is not one thing. /view and /download take the public SLUG,
// while /site takes the file's RELPATH, because a site's pages reference each
// other by name. Feeding one to the other 404s for a reason that has nothing
// to do with the gate.
func catchPath(pattern, id, slug string) string {
	wildcard := slug
	if strings.HasPrefix(pattern, "/site/") {
		wildcard = probeFileName
	}
	return strings.NewReplacer(
		"{id}", id,
		"{slug}", slug,
		"{path...}", wildcard,
		"{name}", probeFileName,
	).Replace(pattern)
}
