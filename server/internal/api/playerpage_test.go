package api

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"hyperdrop/server/internal/auditlog"
	"hyperdrop/server/internal/liveshare"
	"hyperdrop/server/internal/metadb"
)

// openWith is a request to path carrying the given Fetch Metadata; "" leaves
// a header out.
func openWith(h http.Handler, method, path, mode, dest, ua string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, nil)
	if mode != "" {
		r.Header.Set("Sec-Fetch-Mode", mode)
	}
	if dest != "" {
		r.Header.Set("Sec-Fetch-Dest", dest)
	}
	if ua != "" {
		r.Header.Set("User-Agent", ua)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	return rec
}

func openInTab(h http.Handler, path string) *httptest.ResponseRecorder {
	return openWith(h, "GET", path, "navigate", "document", "")
}

// wantToTheFile checks the redirect to a share's only file.
func wantToTheFile(t *testing.T, what string, rec *httptest.ResponseRecorder, id, slug string) {
	t.Helper()
	if got := rec.Header().Get("Location"); rec.Code != http.StatusFound || got != "/view/"+id+"/"+slug {
		t.Errorf("%s = %d %q, want 302 to the file", what, rec.Code, got)
	}
}

func isPlayerPage(rec *httptest.ResponseRecorder) bool {
	return rec.Code == http.StatusOK && strings.Contains(rec.Body.String(), `id="media"`)
}

func TestABrowserGetsThePlayerPage(t *testing.T) {
	_, h := splitHandler(t)
	id, slugs := shareWithFiles(t, h, "Summer", map[string]string{"trip/Lake.mp4": "video-bytes"})
	rec := browse(t, h, "GET", hopApp, "/share/"+id, "")
	if !isPlayerPage(rec) {
		t.Fatalf("a browser got %d %.300s", rec.Code, rec.Body)
	}
	file := id + "/" + slugs["trip/Lake.mp4"]
	body := rec.Body.String()
	for _, want := range []string{
		`<video id="media" src="https://` + hopFile + `/view/` + file + `" autoplay controls playsinline preload="auto"`,
		`href="https://` + hopFile + `/download/` + file + `"`,
		">Lake.mp4<", ">11 B<",
		"This browser can't play this video.", "Open the file itself",
		"The video stopped loading.", "Try again",
		`<meta property="og:title" content="Summer">`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("the page lacks %q", want)
		}
	}
	if cc := rec.Header().Get("Cache-Control"); cc != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store", cc)
	}
	wantPagePolicy(t, "player page", rec, 200, unframedScriptCSP, true)
}

// The page and the gallery name a file's version alike, so a share turned from
// one into the other goes on from the same place.
func TestThePlayerPageAndTheGalleryNameTheSameVersion(t *testing.T) {
	h, hd := newTestAPIParts(t)
	id, slugs := shareWithFiles(t, h, "s", map[string]string{"a.mp4": "video-bytes"})
	f, err := hd.db.File(id, "a.mp4")
	if err != nil || f.CommittedAt == nil {
		t.Fatal(err, f)
	}
	at := strconv.FormatInt(f.CommittedAt.UnixMilli(), 10)
	body := openInTab(h, "/share/"+id).Body.String()
	want := `{id: "` + id + `" + "/" + "` + slugs["a.mp4"] + `", size: 11 , committedMs: ` + at + ` }`
	if !strings.Contains(strings.ReplaceAll(body, " ", ""), strings.ReplaceAll(want, " ", "")) {
		t.Errorf("the player page does not follow %s", want)
	}
	if rec := doReq(t, h, "PATCH", "/api/shares/"+id, testToken, `{"media":true}`); rec.Code != 200 {
		t.Fatalf("to a gallery = %d %s", rec.Code, rec.Body)
	}
	items := galleryItemsOf(t, openInTab(h, "/share/"+id).Body.String())
	if len(items) != 1 || items[0]["s"] != slugs["a.mp4"] || items[0]["z"] != 11.0 || items[0]["cm"] != float64(f.CommittedAt.UnixMilli()) {
		t.Errorf("gallery item = %v, want size 11 and cm %s", items, at)
	}
}

func TestAudioGetsItsOwnPlayer(t *testing.T) {
	h := newTestAPI(t)
	id, _ := shareWithFiles(t, h, "s", map[string]string{"Interview.mp3": "ID3 sound"})
	body := openInTab(h, "/share/"+id).Body.String()
	if !strings.Contains(body, `<audio id="media"`) || strings.Contains(body, "<video") ||
		!strings.Contains(body, "The audio stopped loading.") {
		t.Errorf("audio page: %.400s", body)
	}
}

// Whatever is not a browser opening a tab is sent to the file: an embed in
// somebody's page, a player, curl, a browser too old to say.
func TestEveryoneElseGetsTheFile(t *testing.T) {
	h := newTestAPI(t)
	id, slugs := shareWithFiles(t, h, "s", map[string]string{"a.mp4": "video-bytes"})
	page := "/share/" + id
	for _, tc := range []struct{ what, method, mode, dest string }{
		{"no Fetch Metadata", "GET", "", ""},
		{"HEAD", "HEAD", "navigate", "document"},
		{"a video tag", "GET", "no-cors", "video"},
		{"an audio tag", "GET", "no-cors", "audio"},
		{"an iframe", "GET", "navigate", "iframe"},
		{"an embed", "GET", "navigate", "embed"},
		{"an object", "GET", "navigate", "object"},
		{"a fetch", "GET", "cors", "empty"},
	} {
		wantToTheFile(t, tc.what, openWith(h, tc.method, page, tc.mode, tc.dest, ""), id, slugs["a.mp4"])
	}
	for _, ua := range unfurlerUAs {
		rec := openWith(h, "GET", page, "navigate", "document", ua)
		if rec.Code != 200 || isPlayerPage(rec) || !strings.Contains(rec.Body.String(), `property="og:title"`) {
			t.Errorf("%s = %d, want its preview card", ua, rec.Code)
		}
	}
}

func TestBothAnswersVary(t *testing.T) {
	h := newTestAPI(t)
	id, _ := shareWithFiles(t, h, "s", map[string]string{"a.mp4": "video-bytes"})
	for what, rec := range map[string]*httptest.ResponseRecorder{
		"page":     openInTab(h, "/share/"+id),
		"redirect": openWith(h, "GET", "/share/"+id, "", "", ""),
	} {
		vary := strings.Join(rec.Header().Values("Vary"), ", ")
		if !strings.Contains(vary, "Sec-Fetch-Mode") || !strings.Contains(vary, "Sec-Fetch-Dest") {
			t.Errorf("%s: Vary = %q", what, vary)
		}
	}
}

// The page answers for a share of one playable file and nothing else.
func TestOtherSharesAreUntouched(t *testing.T) {
	h := newTestAPI(t)
	with := func(body string, files ...string) string {
		id := createShareBody(t, h, body)
		for _, f := range files {
			uploadGetSlug(t, h, id, f, "some-bytes")
		}
		return id
	}
	for what, id := range map[string]string{
		"gallery":         with(`{"name":"g","media":true}`, "a.mp4"),
		"listing":         with(`{"name":"l","listing":true}`, "a.mp4"),
		"site":            with(`{"name":"w","entry":"index.html"}`, "index.html"),
		"text share":      with(`{"name":"n","text":true}`, "n.txt"),
		"two files":       with(`{"name":"t"}`, "a.mp4", "b.mp4"),
		"PDF":             with(`{"name":"p"}`, "a.pdf"),
		"QuickTime":       with(`{"name":"q"}`, "a.mov"),
		"still uploading": with(`{"name":"u","files":[{"path":"a.mp4","size":11}]}`),
	} {
		tab, plain := openInTab(h, "/share/"+id), openWith(h, "GET", "/share/"+id, "", "", "")
		if isPlayerPage(tab) || tab.Code != plain.Code || tab.Header().Get("Location") != plain.Header().Get("Location") {
			t.Errorf("%s: a tab got %d %q, anything else %d %q", what,
				tab.Code, tab.Header().Get("Location"), plain.Code, plain.Header().Get("Location"))
		}
	}
}

// A live share plays in the page while its owner is connected, and goes on
// to the file's own offline message once they are not.
func TestALiveShareGetsThePlayerPageWhileItsOwnerIsConnected(t *testing.T) {
	now := time.Now()
	h := newTestHandlerLiveShare(t, liveshare.Config{OfflineAfter: 10 * time.Second, Now: func() time.Time { return now }}).routes()
	sh := createLiveShare(t, h, testToken, `{"name":"live","files":[{"path":"a.mp4","size":11,"mime":"video/mp4","mtime":"2026-08-06T10:00:00Z"}]}`)
	if rec := openInTab(h, "/share/"+sh.ID); !isPlayerPage(rec) {
		t.Errorf("online = %d %q, want the player page", rec.Code, rec.Header().Get("Location"))
	}
	now = now.Add(time.Minute)
	wantToTheFile(t, "offline", openInTab(h, "/share/"+sh.ID), sh.ID, sh.Files[0].Slug)
}

func TestThePlayerPageCountsOneVisitAndOneOpen(t *testing.T) {
	f := newAuditFixtureWith(t, func(_ string, db *metadb.DB) {
		if err := SetAuditLogSwitch(db, true, time.Now()); err != nil {
			t.Fatal(err)
		}
	})
	opens := func(mode, dest string) (visitors, entries int) {
		id, slugs := shareWithFiles(t, f.h, "s", map[string]string{"a.mp4": "video-bytes"})
		before := len(f.entries(t))
		first := openWith(f.h, "GET", "/share/"+id, mode, dest, "Mozilla/5.0")
		get(f.h, "/view/"+id+"/"+slugs["a.mp4"], "Mozilla/5.0", "192.0.2.1:1234", []*http.Cookie{visitorCookieOf(t, first)})
		for _, e := range f.entries(t)[before:] {
			if e.Action == auditlog.ActShareOpened && e.ShareID == id {
				entries++
			}
		}
		return visitorsOf(t, f.hd, f.h, id), entries
	}
	pv, pe := opens("navigate", "document")
	rv, re := opens("", "")
	if pv != 1 || pe != 1 || rv != pv || re != pe {
		t.Errorf("page: %d visitors, %d entries; redirect: %d, %d; want 1 and 1 of each", pv, pe, rv, re)
	}
}

func TestAFileNameCannotLeaveItsMarkup(t *testing.T) {
	h := newTestAPI(t)
	id := createShare(t, h, "s")
	uploadGetSlug(t, h, id, url.PathEscape(`"><script>alert(1)<`)+".mp4", "video-bytes")
	rec := openInTab(h, "/share/"+id)
	if !isPlayerPage(rec) || strings.Contains(rec.Body.String(), "<script>alert") {
		t.Fatalf("%d %.300s", rec.Code, rec.Body)
	}
	wantScriptsNonced(t, "player page", rec)
}

// Try again on a protected share gives the file origin a fresh access cookie
// from the app origin's, lands on the page again, and asks for the password
// when neither holds one. next reaches nothing but the share itself.
func TestTryAgainRenewsTheFilesAccess(t *testing.T) {
	_, h := splitHandler(t)
	id, slug := createProtectedFile(t, h, "s3cret-share", "a.mp4", "video-bytes")
	page := "/share/" + id
	unlock := browse(t, h, "POST", hopApp, "/unlock/"+id, "password=s3cret-share&next="+url.QueryEscape(page))
	app := accessCookieOf(unlock, id)
	shown := browse(t, h, "GET", hopApp, page, "", app)
	again := "/reaccess/" + id + "?next=" + page
	if !isPlayerPage(shown) || !strings.Contains(shown.Body.String(), `href="`+again+`"`) {
		t.Fatalf("the unlocked page = %d, want the player with Try again at %s", shown.Code, again)
	}
	hop, q := hopTarget(t, browse(t, h, "GET", hopApp, again, "", app), id)
	if q.Get("next") != page {
		t.Fatalf("hop next = %q, want %q", q.Get("next"), page)
	}
	landed := browse(t, h, "GET", hopFile, hop, "")
	if got := landed.Header().Get("Location"); landed.Code != http.StatusSeeOther || got != "https://"+hopApp+page {
		t.Fatalf("hop = %d %q, want 303 to the page", landed.Code, got)
	}
	file := accessCookieOf(landed, id)
	if file == nil {
		t.Fatal("the hop renewed no access cookie on the file origin")
	}
	if rec := browse(t, h, "GET", hopFile, "/view/"+id+"/"+slug, "", file); rec.Code != 200 || rec.Body.String() != "video-bytes" {
		t.Fatalf("the file with the renewed cookie = %d", rec.Code)
	}
	if rec := browse(t, h, "GET", hopApp, again, ""); !strings.Contains(rec.Body.String(), "Password required") {
		t.Errorf("without a cookie = %d, want the password form", rec.Code)
	}
	for _, next := range []string{"/share/aaaaaaaaaaaa", "https://evil.example/", "//evil.example/", page + "/status"} {
		_, q := hopTarget(t, browse(t, h, "GET", hopApp, "/reaccess/"+id+"?next="+url.QueryEscape(next), "", app), id)
		if q.Get("next") != page {
			t.Errorf("next %q went on to %q", next, q.Get("next"))
		}
	}
}
