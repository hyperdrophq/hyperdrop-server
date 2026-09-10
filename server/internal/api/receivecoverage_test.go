package api

import (
	"net/http"
	"strings"
	"testing"

	"hyperdrop/server/internal/linked"
	"hyperdrop/server/internal/store"
)

// What a RECEIVE link owes each public route. A receive link collects files
// strangers upload INTO it, so its content is never served publicly: that is
// the containment rule, and it is the one invariant here whose failure hands
// somebody else's private uploads to anyone holding the link.
//
// The rule lives in `visibleShare`, which every public read is supposed to
// resolve through. Nothing but this file forces a NEW public route to resolve
// through it: a route that reaches for `visibleShareAny` (or reads the store
// directly) still answers, it just answers with content that was never meant
// to be public. That is the same open-and-silent shape the origin split has,
// and it is answered the same way — by walking the mux rather than by keeping
// a hand-written list of paths in step with it.
type receiveExposure int

const (
	// hidden: an anonymous request must answer 404 for a receive link.
	hidden receiveExposure = iota
	// receiveOwn: the link's own public surface. The upload page, the
	// anonymous PUT that feeds it, and the unlock that a password-protected
	// upload page needs are exactly the three carve-outs, and
	// they are the reason `visibleShareAny` exists at all.
	receiveOwn
	// notShareScoped: the route takes no share id, so containment cannot
	// apply to it.
	notShareScoped
	// beforeLookup: the route answers without resolving the share at all, so
	// it says the same thing for every well-formed id and can leak nothing by
	// saying it. Asserted rather than waived: the answer must MATCH what an id
	// that never existed gets, so a route that starts resolving the share
	// stops qualifying.
	beforeLookup
)

func (e receiveExposure) String() string {
	switch e {
	case hidden:
		return "hidden from the public"
	case receiveOwn:
		return "the link's own surface"
	case beforeLookup:
		return "answered before any lookup"
	default:
		return "not share-scoped"
	}
}

// routeExposure names every public route registered in api.go and what a
// receive link owes it. Every entry is a decision: `receiveOwn` is as
// deliberate as `hidden`, and adding a route means making one.
var routeExposure = map[string]receiveExposure{
	"GET /":                        notShareScoped,
	"GET /card-video.png":          notShareScoped,
	"GET /card.png":                notShareScoped,
	"GET /favicon.ico":             notShareScoped,
	"GET /icon.svg":                notShareScoped,
	"GET /card/{id}/poster.jpg":    hidden,
	"GET /download/{id}/{path...}": hidden,
	"GET /share/{id}":              hidden,
	"GET /share/{id}/status":       hidden,
	// Redirects to /site/{id}/ on the id's SHAPE alone (relative references in
	// an index need the trailing slash), without resolving the share.
	"GET /site/{id}":             beforeLookup,
	"GET /site/{id}/{path...}":   hidden,
	"GET /thumb/{id}/{slug}":     hidden,
	"GET /view/{id}/{path...}":   hidden,
	"GET /zip/{id}":              hidden,
	"GET /req/{id}":              receiveOwn,
	"PUT /req/{id}/files/{name}": receiveOwn,
	"POST /unlock/{id}":          receiveOwn,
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
				"receive link is hidden from it or serves it", key)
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
// TWO shares, identical in content, differing only in `receive`. Each hidden
// route must SERVE the ordinary one and refuse the receive one, and the first
// half is what keeps the second from passing for the wrong reason: a probe
// that 404s because the share holds no such thing proves nothing about the
// gate, and a mutation putting the thumbnail route on the unrefusing gate went
// undetected until the ordinary share was there to show the route can answer
// at all.
func TestAReceiveLinkIsHiddenOnEveryPublicReadRoute(t *testing.T) {
	h, st := newTestAPIStore(t)
	ordinary, ordinarySlug := publicProbeShare(t, h, false)
	link, linkSlug := publicProbeShare(t, h, true)
	linkedID, linkedSlug := publicProbeLinkedShare(t, h, st)

	// A well-formed id that names nothing, for the routes that answer before
	// they look anything up.
	const stranger = "Qx7mK2pR9v"

	tested := 0
	for key, exposure := range routeExposure {
		method, pattern, _ := strings.Cut(key, " ")
		switch exposure {
		case hidden:
			// The ordinary share proves the route can answer at all.
			served := doReq(t, h, method, receivePath(pattern, ordinary, ordinarySlug), "", "")
			if served.Code == 404 {
				t.Errorf("%s %s = 404 for an ORDINARY share: this probe cannot tell a "+
					"refused receive link from a route with nothing to serve", method, pattern)
				continue
			}
			path := receivePath(pattern, link, linkSlug)
			if rec := doReq(t, h, method, path, "", ""); rec.Code != 404 {
				t.Errorf("%s %s = %d, want 404: this route serves a receive link's content "+
					"to anyone holding the link", method, path, rec.Code)
			}
			tested++
		case beforeLookup:
			mine := doReq(t, h, method, receivePath(pattern, link, linkSlug), "", "")
			none := doReq(t, h, method, receivePath(pattern, stranger, linkSlug), "", "")
			wantLocation := strings.Replace(none.Header().Get("Location"), stranger, link, 1)
			if mine.Code != none.Code || mine.Header().Get("Location") != wantLocation {
				t.Errorf("%s %s answers %d for a receive link and %d for an id that never "+
					"existed: it is resolving the share, so it owes the containment rule",
					method, pattern, mine.Code, none.Code)
			}
			tested++
		}
	}
	if tested == 0 {
		t.Fatal("no routes were exercised: the table has drifted from the mux")
	}

	// A linked share is a third kind alongside the ordinary and the receive
	// probe above: its content lives under a server folder rather than
	// uploaded bytes, and every hidden route must serve it exactly like an
	// ordinary share.
	for key, exposure := range routeExposure {
		if exposure != hidden {
			continue
		}
		method, pattern, _ := strings.Cut(key, " ")
		if pattern == "/thumb/{id}/{slug}" {
			// See publicProbeLinkedShare: a linked share's thumbnail write
			// is refused by a store gap unrelated to containment (its slug
			// set comes from a walk-free read), so this route is proven
			// only by the ordinary-vs-receive-link pair above.
			continue
		}
		path := receivePath(pattern, linkedID, linkedSlug)
		if rec := doReq(t, h, method, path, "", ""); rec.Code == 404 {
			t.Errorf("%s %s = 404 for a LINKED share: this route should serve its content "+
				"like an ordinary share", method, path)
		}
	}
}

// probeFileName is a PAGE, because /site and /view answer for one; naming the
// probe's file anything else makes those routes 404 for a reason that has
// nothing to do with containment.
const probeFileName = "index.html"

// publicProbeShare builds a share that every hidden route has something to
// serve from: a page to render, a poster to unfurl and a tile to draw. It
// returns the share id and its file's slug.
//
// The file is `index.html` because /site and /view answer for a PAGE; naming
// it anything else makes those two routes 404 for a reason that has nothing to
// do with containment.
func publicProbeShare(t *testing.T, h http.Handler, receive bool) (string, string) {
	t.Helper()
	body := `{"name":"probe","files":[{"path":"` + probeFileName + `","size":15}]}`
	if receive {
		body = `{"name":"probe","receive":true}`
	}
	id := createRequest(t, h, body)
	if receive {
		// A receive link takes its files through the anonymous PUT.
		if rec := doReq(t, h, "PUT", "/req/"+id+"/files/"+probeFileName, "", "<html>hi</html>"); rec.Code != 201 {
			t.Fatalf("receive upload = %d %s", rec.Code, rec.Body)
		}
	} else if rec := doReq(t, h, "PUT", "/api/shares/"+id+"/files/"+probeFileName, testToken,
		"<html>hi</html>"); rec.Code != 201 {
		t.Fatalf("upload = %d %s", rec.Code, rec.Body)
	}
	var sh struct {
		Files []struct {
			Slug string `json:"slug"`
		} `json:"files"`
	}
	unmarshal(t, doReq(t, h, "GET", "/api/shares/"+id, testToken, ""), &sh)
	if len(sh.Files) != 1 {
		t.Fatalf("probe share holds %d files, want one", len(sh.Files))
	}
	slug := sh.Files[0].Slug
	if rec := doReq(t, h, "PUT", "/api/shares/"+id+"/poster", testToken,
		string(aJPEG(t, 8, 6))); rec.Code != 204 {
		t.Fatalf("poster = %d %s", rec.Code, rec.Body)
	}
	if rec := doReq(t, h, "PUT", "/api/shares/"+id+"/thumbs/"+slug, testToken,
		string(aJPEG(t, 8, 6))); rec.Code != 204 {
		t.Fatalf("thumb = %d %s", rec.Code, rec.Body)
	}
	return id, slug
}

// publicProbeLinkedShare is publicProbeShare for a share whose content lives
// under a server folder rather than uploaded bytes: it points the share at
// public-share/index.html on a fixture volume (the same fixture
// linkedserve_test.go seeds), which plays probeFileName's role for a linked
// share the way the ordinary and receive probes' own upload does for theirs.
// It returns the share id and its file's slug.
func publicProbeLinkedShare(t *testing.T, h http.Handler, st *store.Store) (string, string) {
	t.Helper()
	vol := seedLinkedVolume(t)
	roots, _ := linked.NewRoots(nil, []string{vol})
	st.SetLinkedRoots(roots)
	id := createRequest(t, h, `{"source":"public-share"}`)
	var sh struct {
		Files []struct {
			Slug string `json:"slug"`
		} `json:"files"`
	}
	unmarshal(t, doReq(t, h, "GET", "/api/shares/"+id, testToken, ""), &sh)
	if len(sh.Files) != 1 {
		t.Fatalf("linked probe share holds %d files, want one", len(sh.Files))
	}
	slug := sh.Files[0].Slug
	if rec := doReq(t, h, "PUT", "/api/shares/"+id+"/poster", testToken,
		string(aJPEG(t, 8, 6))); rec.Code != 204 {
		t.Fatalf("poster = %d %s", rec.Code, rec.Body)
	}
	// A linked share's slug set for a thumbnail write comes from getRaw (a
	// walk-free read), which never sees a linked share's files: this PUT
	// 404s, a known gap the /thumb skip below works around rather than
	// forcing. Asserted rather than assumed, so the skip removes itself the
	// day the store gap closes instead of silently under-testing forever.
	if rec := doReq(t, h, "PUT", "/api/shares/"+id+"/thumbs/"+slug, testToken,
		string(aJPEG(t, 8, 6))); rec.Code != 404 {
		t.Fatalf("linked thumbnails now store: drop the /thumb skip (got %d %s)", rec.Code, rec.Body)
	}
	return id, slug
}

// receivePath fills a mux pattern with this share's own id, slug and relpath.
//
// Distinct from samplePath, which uses fixed stand-ins: containment can only
// be tested against content that really exists, since a made-up id answers 404
// whatever the gate does.
//
// `{path...}` is not one thing. /view and /download take the public SLUG,
// while /site takes the file's RELPATH, because a site's pages reference each
// other by name. Feeding one to the other 404s for a reason that has nothing
// to do with the gate.
func receivePath(pattern, id, slug string) string {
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
