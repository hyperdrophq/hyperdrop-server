package api

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"hyperdrop/server/internal/liveshare"
)

const modelScriptCSP = "default-src 'none'; script-src 'nonce-N'; style-src 'unsafe-inline'; img-src " + cspServed +
	"; media-src " + cspServed + "; connect-src 'self' https://" + cspFiles + "; frame-src 'self'; base-uri 'none'; form-action " + cspServed

func isModelPage(rec *httptest.ResponseRecorder) bool {
	return rec.Code == http.StatusOK && strings.Contains(rec.Body.String(), `id="stopped"`) &&
		strings.Contains(rec.Body.String(), "/model-viewer?v=")
}

func TestABrowserGetsTheModelPage(t *testing.T) {
	_, h := splitHandler(t)
	for _, name := range []string{"Part.STL", "a.3mf", "a.obj", "a.ply", "a.glb", "a.gltf", "a.usdz"} {
		id, slugs := shareWithFiles(t, h, "s", map[string]string{"in/" + name: "solid part"})
		rec := browse(t, h, "GET", hopApp, "/share/"+id, "")
		if !isModelPage(rec) {
			t.Errorf("%s: a browser got %d %q", name, rec.Code, rec.Header().Get("Location"))
			continue
		}
		body := strings.ReplaceAll(rec.Body.String(), `\/`, "/")
		file := id + "/" + slugs["in/"+name]
		for _, want := range []string{">" + name + "<", ">10 B<", `href="https://` + hopFile + "/download/" + file + `"`,
			`fetch("https://` + hopFile + "/view/" + file + `"`, `format: "` + strings.ToLower(name[strings.LastIndex(name, ".")+1:]) + `"`} {
			if !strings.Contains(body, want) {
				t.Errorf("%s: the page lacks %q", name, want)
			}
		}
		if strings.Contains(body, "All files") {
			t.Errorf("%s: the only file's page offers a list", name)
		}
		if cc := rec.Header().Get("Cache-Control"); cc != "no-store" {
			t.Errorf("Cache-Control = %q", cc)
		}
		wantToTheFileOn(t, name, browseAs(h, "GET", hopApp, "/share/"+id, nil), file)
	}
}

// wantToTheFileOn checks a redirect to the file on the file origin.
func wantToTheFileOn(t *testing.T, what string, rec *httptest.ResponseRecorder, file string) {
	t.Helper()
	if got := rec.Header().Get("Location"); rec.Code != http.StatusFound || got != "https://"+hopFile+"/view/"+file {
		t.Errorf("%s = %d %q, want 302 to the file", what, rec.Code, got)
	}
}

// browseAs is a request with the given headers and no Fetch Metadata of its own.
func browseAs(h http.Handler, method, host, path string, headers map[string]string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, nil)
	r.Host = host
	for k, v := range headers {
		r.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	return rec
}

func TestTheModelPagesPolicy(t *testing.T) {
	h := domainAPI(t, cspDomain)
	id, _ := shareWithFiles(t, h, "s", map[string]string{"a.stl": "solid"})
	rec := browseAs(h, "GET", cspDomain, "/share/"+id, map[string]string{"Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "document"})
	if !isModelPage(rec) {
		t.Fatalf("%d %.300s", rec.Code, rec.Body)
	}
	wantPagePolicy(t, "model page", rec, 200, modelScriptCSP, false)
}

// A model's row in a list opens its page, whatever the share's own link
// opens; every other row keeps the file's address.
func TestAListedModelOpensItsPage(t *testing.T) {
	h := newTestAPI(t)
	id, slugs := shareWithFiles(t, h, "Print", map[string]string{"parts/a.stl": "solid", "parts/b.pdf": "%PDF"})
	page := "/share/" + id + "?model=" + slugs["parts/a.stl"]
	list := doReq(t, h, "GET", "/share/"+id+"?dir=parts", "", "").Body.String()
	if strings.Count(list, `href="`+page+`"`) != 2 || !strings.Contains(list, `href="/view/`+id+"/"+slugs["parts/b.pdf"]+`"`) ||
		!strings.Contains(list, `href="/download/`+id+"/"+slugs["parts/a.stl"]+`"`) {
		t.Fatalf("the list: %s", list)
	}
	// Asked for with no Fetch Metadata, as a browser on plain http does.
	rec := doReq(t, h, "GET", page, "", "")
	if !isModelPage(rec) || !strings.Contains(rec.Body.String(), `href="/share/`+id+`?dir=parts">All files`) {
		t.Fatalf("%d %.400s", rec.Code, rec.Body)
	}
	if rec := doReq(t, h, "GET", "/share/"+id+"?model="+slugs["parts/b.pdf"], "", ""); rec.Code != 302 ||
		rec.Header().Get("Location") != "/view/"+id+"/"+slugs["parts/b.pdf"] {
		t.Errorf("a PDF = %d %q", rec.Code, rec.Header().Get("Location"))
	}
	for _, slug := range []string{"nope", "../x", slugs["parts/a.stl"] + "0"} {
		if rec := doReq(t, h, "GET", "/share/"+id+"?"+url.Values{"model": {slug}}.Encode(), "", ""); rec.Code != 404 {
			t.Errorf("slug %q = %d, want 404", slug, rec.Code)
		}
	}
}

// A model's page is a visit; the address of a model the share no longer
// holds is a refusal, which counts nobody.
func TestAMissingModelIsNoVisit(t *testing.T) {
	mux, h := newTestAPIParts(t)
	id, slugs := shareWithFiles(t, mux, "Print", map[string]string{"a.stl": "solid", "b.stl": "solid"})
	if rec := doReq(t, mux, "GET", "/share/"+id+"?model=nope", "", ""); rec.Code != 404 {
		t.Fatalf("a missing model = %d", rec.Code)
	}
	if n := visitorsOf(t, h, mux, id); n != 0 {
		t.Errorf("a missing model = %d visitors, want 0", n)
	}
	if rec := doReq(t, mux, "GET", "/share/"+id+"?model="+slugs["a.stl"], "", ""); !isModelPage(rec) {
		t.Fatalf("the model's page = %d", rec.Code)
	}
	if n := visitorsOf(t, h, mux, id); n != 1 {
		t.Errorf("a model's page = %d visitors, want 1", n)
	}
}

func TestAModelTooLargeIsOfferedAsADownload(t *testing.T) {
	hd := newTestHandlerLiveShare(t, liveshare.Config{OfflineAfter: 10 * time.Second, Now: time.Now})
	h := hd.routes()
	sh := createLiveShare(t, h, testToken, `{"name":"big","files":[{"path":"a.stl","size":50331649,"mime":"model/stl","mtime":"2026-08-06T10:00:00Z"}]}`)
	body := openInTab(h, "/share/"+sh.ID).Body.String()
	if !strings.Contains(body, "too large to show") || !strings.Contains(body, ">Download<") || strings.Contains(body, "<script") {
		t.Errorf("%.600s", body)
	}
}

func TestAnOfflineLiveShareSendsAModelToItsFile(t *testing.T) {
	now := time.Now()
	h := newTestHandlerLiveShare(t, liveshare.Config{OfflineAfter: 10 * time.Second, Now: func() time.Time { return now }}).routes()
	sh := createLiveShare(t, h, testToken, `{"name":"live","files":[{"path":"a.stl","size":11,"mime":"model/stl","mtime":"2026-08-06T10:00:00Z"}]}`)
	page := "/share/" + sh.ID + "?model=" + sh.Files[0].Slug
	if rec := openInTab(h, page); !isModelPage(rec) {
		t.Errorf("online = %d", rec.Code)
	}
	now = now.Add(time.Minute)
	wantToTheFile(t, "offline", openInTab(h, page), sh.ID, sh.Files[0].Slug)
	wantToTheFile(t, "offline", openInTab(h, "/share/"+sh.ID), sh.ID, sh.Files[0].Slug)
}

// Only the app origin reads a model's bytes, only a model's, and only where
// the bytes themselves are answered.
func TestOnlyTheAppOriginReadsAModel(t *testing.T) {
	_, h := splitHandler(t)
	id, slugs := shareWithFiles(t, h, "s", map[string]string{"a.stl": "solid", "a.html": "<p>hi", "a.pdf": "%PDF"})
	app := "https://" + hopApp
	allowed := func(host, path, origin string) string {
		rec := browseAs(h, "GET", host, path, map[string]string{"Origin": origin})
		got := rec.Header().Get("Access-Control-Allow-Origin")
		if (got != "") != (rec.Header().Get("Access-Control-Allow-Credentials") != "") {
			t.Errorf("%s from %s: the two headers disagree", path, origin)
		}
		return got
	}
	view := "/view/" + id + "/"
	if got := allowed(hopFile, view+slugs["a.stl"], app); got != app {
		t.Errorf("the page's read is allowed %q", got)
	}
	if vary := strings.Join(browseAs(h, "GET", hopFile, view+slugs["a.stl"], nil).Header().Values("Vary"), ","); !strings.Contains(vary, "Origin") {
		t.Errorf("Vary = %q", vary)
	}
	for _, origin := range []string{"null", "https://" + hopFile, "https://evil.example", "http://" + hopApp, app + ".evil.example"} {
		if got := allowed(hopFile, view+slugs["a.stl"], origin); got != "" {
			t.Errorf("%s is allowed %q", origin, got)
		}
	}
	for _, path := range []string{view + slugs["a.html"], view + slugs["a.pdf"], view + "nope", "/download/" + id + "/" + slugs["a.stl"], "/site/" + id + "/a.stl"} {
		if got := allowed(hopFile, path, app); got != "" {
			t.Errorf("%s allows %q", path, got)
		}
	}
	locked, slug := createProtectedFile(t, h, "s3cret-share", "b.stl", "solid")
	if got := allowed(hopFile, "/view/"+locked+"/"+slug, app); got != "" {
		t.Errorf("the password form allows %q", got)
	}
}

// The model page's read of a protected model counts the visitor's cookie; no
// other script's does, whichever page it runs in and whatever it asks for.
func TestTheModelPageReadsAProtectedModel(t *testing.T) {
	_, h := splitHandler(t)
	id, slug := createProtectedFile(t, h, "s3cret-share", "a.stl", "solid")
	file := "/view/" + id + "/" + slug
	unlock := browse(t, h, "POST", hopApp, "/unlock/"+id, "password=s3cret-share&next="+url.QueryEscape(file))
	hop := browse(t, h, "GET", hopApp, "/reaccess/"+id+"?next="+url.QueryEscape(file), "", accessCookieOf(unlock, id))
	to, err := url.Parse(hop.Header().Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	cookie := accessCookieOf(browse(t, h, "GET", hopFile, to.RequestURI(), ""), id)
	if cookie == nil {
		t.Fatalf("no cookie on the file origin: %q", hop.Header().Get("Location"))
	}
	read := func(path, origin, site string) *httptest.ResponseRecorder {
		return browseAs(h, "GET", hopFile, path, map[string]string{"Cookie": cookie.Name + "=" + cookie.Value,
			"Origin": origin, "Sec-Fetch-Site": site, "Sec-Fetch-Mode": "cors", "Sec-Fetch-Dest": "empty"})
	}
	app := "https://" + hopApp
	if rec := read(file, app, "same-site"); rec.Body.String() != "solid" || rec.Header().Get("Access-Control-Allow-Origin") != app {
		t.Errorf("the page reads %d %.80q", rec.Code, rec.Body)
	}
	for _, tc := range []struct{ path, origin, site string }{
		{file, "null", "cross-site"}, {file, "https://" + hopFile, "same-origin"}, {file, "https://other.example.com", "same-site"},
		{file, "", "same-origin"}, {"/download/" + id + "/" + slug, app, "same-site"},
	} {
		if rec := read(tc.path, tc.origin, tc.site); rec.Body.String() == "solid" || rec.Header().Get("Access-Control-Allow-Origin") != "" {
			t.Errorf("%s from %q read the file", tc.path, tc.origin)
		}
	}
}

// Try again on a protected model renews the file origin's access and comes
// back to the same model, not to the share's list.
func TestTryAgainReturnsToTheModel(t *testing.T) {
	_, h := splitHandler(t)
	id, slug := createProtectedFile(t, h, "s3cret-share", "a.stl", "solid")
	page := "/share/" + id + "?model=" + slug
	unlock := browse(t, h, "POST", hopApp, "/unlock/"+id, "password=s3cret-share&next="+url.QueryEscape(page))
	app := accessCookieOf(unlock, id)
	again := "/reaccess/" + id + "?" + url.Values{"next": {page}}.Encode()
	shown := browse(t, h, "GET", hopApp, page, "", app)
	if !isModelPage(shown) || !strings.Contains(shown.Body.String(), `href="`+again+`"`) {
		t.Fatalf("%d, or no %s in %.300s", shown.Code, again, shown.Body)
	}
	hop := browse(t, h, "GET", hopApp, again, "", app)
	to, err := url.Parse(hop.Header().Get("Location"))
	if err != nil || hop.Code != http.StatusSeeOther || to.Host != hopFile || to.Query().Get("next") != page {
		t.Fatalf("re-access = %d %q", hop.Code, hop.Header().Get("Location"))
	}
	back := browse(t, h, "GET", hopFile, to.RequestURI(), "")
	if got := back.Header().Get("Location"); got != "https://"+hopApp+page {
		t.Errorf("the hop leads to %q, want the model", got)
	}
	if accessCookieOf(back, id) == nil {
		t.Error("the file origin got no cookie")
	}
	for _, next := range []string{"/share/" + id + "?dir=x", "/share/other?model=" + slug, "https://evil.example/?model=x"} {
		if got := reaccessNext(next, id); got != "/share/"+id {
			t.Errorf("reaccessNext(%q) = %q", next, got)
		}
	}
}

// The viewer parses a stranger's file, so it has no origin wherever it opens.
func TestTheModelViewerIsSandboxed(t *testing.T) {
	_, h := splitHandler(t)
	for _, host := range []string{hopApp, hopFile} {
		rec := browseAs(h, "GET", host, "/model-viewer?v="+modelViewerStamp, nil)
		if rec.Code != 200 || rec.Header().Get("Content-Security-Policy") != "sandbox allow-scripts" ||
			!strings.Contains(rec.Body.String(), `content="default-src 'none'; script-src 'sha256-`) {
			t.Errorf("%s: %d %q", host, rec.Code, rec.Header().Get("Content-Security-Policy"))
		}
	}
}
