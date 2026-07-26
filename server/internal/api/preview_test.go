package api

import (
	"bytes"
	"encoding/json"
	"image"
	_ "image/png"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"hyperdrop/server/internal/store"
)

// telegramUA is a real Telegram link-preview User-Agent.
const telegramUA = "TelegramBot (like TwitterBot)"

// chromeUA is an ordinary browser — the traffic that must NEVER see a card.
const chromeUA = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 " +
	"(KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36"

func doReqUA(t *testing.T, h http.Handler, path, ua string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest("GET", path, nil)
	req.Header.Set("User-Agent", ua)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

// metaContent pulls the content of an og/twitter meta tag out of rendered
// HTML. Empty when the tag is absent.
func metaContent(body, property string) string {
	for _, attr := range []string{`property="` + property + `"`, `name="` + property + `"`} {
		i := strings.Index(body, attr)
		if i < 0 {
			continue
		}
		rest := body[i+len(attr):]
		j := strings.Index(rest, `content="`)
		if j < 0 {
			continue
		}
		rest = rest[j+len(`content="`):]
		if k := strings.Index(rest, `"`); k >= 0 {
			return rest[:k]
		}
	}
	return ""
}

func TestIsUnfurler(t *testing.T) {
	bots := []string{
		"TelegramBot (like TwitterBot)",
		"Mozilla/5.0 (compatible; Discordbot/2.0; +https://discordapp.com)",
		"Slackbot-LinkExpanding 1.0 (+https://api.slack.com/robots)",
		"Slackbot 1.0 (+https://api.slack.com/robots)",
		"facebookexternalhit/1.1 (+http://www.facebook.com/externalhit_uatext.php)",
		"Twitterbot/1.0",
		"WhatsApp/2.19.81 A",
		"LinkedInBot/1.0 (compatible; Mozilla/5.0; Apache-HttpClient +http://www.linkedin.com)",
		"SkypeUriPreview Preview/0.5",
		"Iframely/1.3.1 (+http://iframely.com/docs/about)",
		"redditbot/1.0",
		"Mozilla/5.0 (compatible; Bluesky Cardyb/1.1)",
		"http.rb/5.1.1 (Mastodon/4.2.1; +https://mastodon.social/)",
		"vkShare; +http://vk.com/dev/Share",
	}
	for _, ua := range bots {
		if !isUnfurler(ua) {
			t.Errorf("isUnfurler(%q) = false, want true", ua)
		}
	}

	humans := []string{
		"",
		chromeUA,
		"Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 " +
			"(KHTML, like Gecko) Version/17.5 Mobile/15E148 Safari/604.1",
		"Mozilla/5.0 (X11; Linux x86_64; rv:127.0) Gecko/20100101 Firefox/127.0",
		"curl/8.6.0",
		"Wget/1.21.4",
		"Go-http-client/2.0",
		"hyperdrop/1.0.0",
	}
	for _, ua := range humans {
		if isUnfurler(ua) {
			t.Errorf("isUnfurler(%q) = true, want false", ua)
		}
	}
}

// A browser asking for a file gets the file. This is the regression that
// matters most: bot detection must never intercept human traffic.
func TestBrowserGetsBytesNotCard(t *testing.T) {
	h := newTestAPI(t)
	id, slugs := shareWithFiles(t, h, "pics", map[string]string{"a.png": "\x89PNG fake"})
	rec := doReqUA(t, h, "/v/"+id+"/"+slugs["a.png"], chromeUA)
	if rec.Code != 200 {
		t.Fatalf("status = %d", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); ct != "image/png" {
		t.Errorf("Content-Type = %q, want image/png", ct)
	}
	if rec.Body.String() != "\x89PNG fake" {
		t.Errorf("body = %q, want the file bytes", rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "og:title") {
		t.Error("browser response contains og tags")
	}
}

func TestSingleFileCard(t *testing.T) {
	h := newTestAPI(t)
	id, slugs := shareWithFiles(t, h, "report",
		map[string]string{"severance-agreement.pdf": strings.Repeat("x", 2048)})
	rec := doReqUA(t, h, "/v/"+id+"/"+slugs["severance-agreement.pdf"], telegramUA)
	if rec.Code != 200 {
		t.Fatalf("status = %d body %s", rec.Code, rec.Body)
	}
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/html") {
		t.Fatalf("Content-Type = %q, want text/html", ct)
	}
	body := rec.Body.String()
	if got := metaContent(body, "og:title"); got != "severance-agreement.pdf" {
		t.Errorf("og:title = %q, want the filename", got)
	}
	desc := metaContent(body, "og:description")
	for _, want := range []string{"PDF", "2.0 KB", "Shared via HyperDrop"} {
		if !strings.Contains(desc, want) {
			t.Errorf("og:description = %q, want it to contain %q", desc, want)
		}
	}
	if got := metaContent(body, "og:image"); got != "https://203.0.113.7/og.png" {
		t.Errorf("og:image = %q", got)
	}
	if got := metaContent(body, "og:url"); got != "https://203.0.113.7/v/"+id+"/"+slugs["severance-agreement.pdf"] {
		t.Errorf("og:url = %q", got)
	}
	if got := metaContent(body, "twitter:card"); got != "summary" {
		t.Errorf("twitter:card = %q, want summary", got)
	}
	// The card must not leak the file's bytes.
	if strings.Contains(body, strings.Repeat("x", 100)) {
		t.Error("card contains file content")
	}
}

func TestDownloadLinkCardServesNoBytes(t *testing.T) {
	h := newTestAPI(t)
	big := strings.Repeat("A", 5000)
	id, slugs := shareWithFiles(t, h, "dl", map[string]string{"movie.mp4": big})
	rec := doReqUA(t, h, "/d/"+id+"/"+slugs["movie.mp4"], telegramUA)
	if rec.Code != 200 {
		t.Fatalf("status = %d", rec.Code)
	}
	if strings.Contains(rec.Body.String(), big) {
		t.Error("/d card streamed the file to a bot")
	}
	if got := metaContent(rec.Body.String(), "og:title"); got != "movie.mp4" {
		t.Errorf("og:title = %q", got)
	}
	if cd := rec.Header().Get("Content-Disposition"); cd != "" {
		t.Errorf("Content-Disposition = %q, want none on a card", cd)
	}
}

func TestFolderCard(t *testing.T) {
	h := newTestAPI(t)
	id, _ := shareWithFiles(t, h, "vacation-photos", map[string]string{
		"a.jpg": strings.Repeat("x", 1024),
		"b.jpg": strings.Repeat("y", 1024),
		"c.jpg": strings.Repeat("z", 1024),
	})
	// The listing page carries the tags for everyone, bot or not.
	rec := doReqUA(t, h, "/s/"+id, telegramUA)
	if rec.Code != 200 {
		t.Fatalf("status = %d", rec.Code)
	}
	body := rec.Body.String()
	if got := metaContent(body, "og:title"); got != "vacation-photos" {
		t.Errorf("og:title = %q, want the share name", got)
	}
	desc := metaContent(body, "og:description")
	for _, want := range []string{"3 files", "3.0 KB", "Shared via HyperDrop"} {
		if !strings.Contains(desc, want) {
			t.Errorf("og:description = %q, want it to contain %q", desc, want)
		}
	}
	if got := metaContent(body, "og:url"); got != "https://203.0.113.7/s/"+id {
		t.Errorf("og:url = %q", got)
	}
}

// An unnamed multi-file share falls back to a file count, never to a blank
// title or the share ID.
func TestFolderCardUnnamedFallsBackToCount(t *testing.T) {
	h := newTestAPI(t)
	id, _ := shareWithFiles(t, h, "", map[string]string{"a.txt": "1", "b.txt": "2"})
	rec := doReqUA(t, h, "/s/"+id, telegramUA)
	if got := metaContent(rec.Body.String(), "og:title"); got != "2 files" {
		t.Errorf("og:title = %q, want %q", got, "2 files")
	}
}

// A zip link handed to a bot returns the card, not a generated archive.
func TestZipCardGeneratesNoArchive(t *testing.T) {
	h := newTestAPI(t)
	id, _ := shareWithFiles(t, h, "bundle", map[string]string{
		"a.txt": strings.Repeat("a", 4096), "b.txt": strings.Repeat("b", 4096)})
	rec := doReqUA(t, h, "/z/"+id, telegramUA)
	if rec.Code != 200 {
		t.Fatalf("status = %d", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/html") {
		t.Fatalf("Content-Type = %q, want text/html (a card, not a zip)", ct)
	}
	if bytes.HasPrefix(rec.Body.Bytes(), []byte("PK")) {
		t.Error("bot got a real zip stream")
	}
	if got := metaContent(rec.Body.String(), "og:title"); got != "bundle" {
		t.Errorf("og:title = %q", got)
	}
}

// A password-protected share reveals nothing beyond "it is protected" — the
// share name and filenames must appear nowhere in the response.
func TestProtectedShareCardHidesName(t *testing.T) {
	h := newTestAPI(t)
	rec := doReq(t, h, "POST", "/api/shares", testToken,
		`{"name":"secret-merger-docs","password":"hunter2"}`)
	if rec.Code != 201 {
		t.Fatalf("create status = %d body %s", rec.Code, rec.Body)
	}
	var created struct {
		ID string `json:"id"`
	}
	unmarshal(t, rec, &created)
	slug := uploadGetSlug(t, h, created.ID, "acquisition-terms.pdf", "confidential")

	for _, path := range []string{"/s/" + created.ID, "/v/" + created.ID + "/" + slug, "/z/" + created.ID} {
		w := doReqUA(t, h, path, telegramUA)
		body := w.Body.String()
		if got := metaContent(body, "og:title"); got != "Password-protected" {
			t.Errorf("%s: og:title = %q, want %q", path, got, "Password-protected")
		}
		for _, leak := range []string{"secret-merger-docs", "acquisition-terms.pdf", "confidential"} {
			if strings.Contains(body, leak) {
				t.Errorf("%s: response leaks %q", path, leak)
			}
		}
	}
}

// A note's contents are zero-knowledge but its NAME is plaintext on the
// server — the card must not carry it.
func TestNoteCardIsGeneric(t *testing.T) {
	h := newTestAPI(t)
	rec := doReq(t, h, "POST", "/api/shares", testToken, `{"name":"my-passwords","kind":"note"}`)
	var created struct {
		ID string `json:"id"`
	}
	unmarshal(t, rec, &created)
	envelope := `{"v":1,"alg":"AES-256-GCM","nonce":"AAA=","ct":"BBB="}`
	if w := doReq(t, h, "PUT", "/api/shares/"+created.ID+"/files/note.hdnote", testToken, envelope); w.Code != 201 {
		t.Fatalf("upload status = %d body %s", w.Code, w.Body)
	}
	w := doReqUA(t, h, "/s/"+created.ID, telegramUA)
	if w.Code != 200 {
		t.Fatalf("status = %d", w.Code)
	}
	body := w.Body.String()
	if got := metaContent(body, "og:title"); got != "Secure note" {
		t.Errorf("og:title = %q, want %q", got, "Secure note")
	}
	if strings.Contains(body, "my-passwords") {
		t.Error("note card leaks the note name")
	}
}

// Early links get pasted before the upload finishes. The card shows the
// final size and never a progress figure — preview caches freeze whatever
// they see first, so "uploading… 40%" would be permanent.
func TestPendingFileCardShowsFinalSizeNotProgress(t *testing.T) {
	h := newTestAPI(t)
	rec := doReq(t, h, "POST", "/api/shares", testToken,
		`{"name":"docs","files":[{"path":"report.pdf","size":2048}]}`)
	if rec.Code != 201 {
		t.Fatalf("create status = %d body %s", rec.Code, rec.Body)
	}
	var resp shareResp
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	w := doReqUA(t, h, "/v/"+resp.ID+"/"+resp.Files[0].Slug, telegramUA)
	if w.Code != 200 {
		t.Fatalf("status = %d", w.Code)
	}
	body := w.Body.String()
	if got := metaContent(body, "og:title"); got != "report.pdf" {
		t.Errorf("og:title = %q", got)
	}
	desc := metaContent(body, "og:description")
	if !strings.Contains(desc, "2.0 KB") {
		t.Errorf("og:description = %q, want the final size", desc)
	}
	// Nothing a cache would freeze wrongly: no progress, no "uploading".
	for _, transient := range []string{"uploading", "%", "waiting", "pending"} {
		if strings.Contains(strings.ToLower(desc), transient) {
			t.Errorf("og:description %q contains transient state %q", desc, transient)
		}
	}
	if strings.Contains(strings.ToLower(body), "uploading") {
		t.Error("card page contains upload progress")
	}
}

func TestExpiredShareHasNoCard(t *testing.T) {
	h, st := newTestAPIStore(t)
	past := time.Now().Add(-time.Hour).UTC()
	sh, err := st.CreateShare(store.CreateOptions{Name: "gone", ExpiresAt: &past})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.AddFile(sh.ID, "a.txt", strings.NewReader("bye"), 3); err != nil {
		t.Fatal(err)
	}
	got, _ := st.Get(sh.ID)
	slug := got.Files[0].Slug

	for _, path := range []string{"/s/" + sh.ID, "/v/" + sh.ID + "/" + slug, "/z/" + sh.ID} {
		w := doReqUA(t, h, path, telegramUA)
		if w.Code != 404 {
			t.Errorf("%s: status = %d, want 404", path, w.Code)
		}
		if strings.Contains(w.Body.String(), "og:title") {
			t.Errorf("%s: expired share still emits a card", path)
		}
	}
}

// og:url comes from the server's own identity, never from the request Host —
// Host is attacker-controlled.
func TestCardURLIgnoresSpoofedHost(t *testing.T) {
	h := newTestAPI(t)
	id, slugs := shareWithFiles(t, h, "x", map[string]string{"a.txt": "hi"})
	req := httptest.NewRequest("GET", "/v/"+id+"/"+slugs["a.txt"], nil)
	req.Header.Set("User-Agent", telegramUA)
	req.Host = "evil.example.com"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	body := rec.Body.String()
	if strings.Contains(body, "evil.example.com") {
		t.Error("card reflects the Host header")
	}
	if got := metaContent(body, "og:url"); !strings.HasPrefix(got, "https://203.0.113.7/") {
		t.Errorf("og:url = %q, want the configured IP", got)
	}
}

func TestOGImageIsAPNG(t *testing.T) {
	h := newTestAPI(t)
	rec := doReqUA(t, h, "/og.png", telegramUA)
	if rec.Code != 200 {
		t.Fatalf("status = %d", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); ct != "image/png" {
		t.Errorf("Content-Type = %q", ct)
	}
	cfg, format, err := image.DecodeConfig(bytes.NewReader(rec.Body.Bytes()))
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if format != "png" {
		t.Errorf("format = %q", format)
	}
	if cfg.Width != 1200 || cfg.Height != 630 {
		t.Errorf("size = %dx%d, want 1200x630", cfg.Width, cfg.Height)
	}
}

func TestPublicRoutesAreNoIndex(t *testing.T) {
	h := newTestAPI(t)
	id, slugs := shareWithFiles(t, h, "s", map[string]string{"a.txt": "hi", "b.txt": "yo"})
	for _, path := range []string{"/v/" + id + "/" + slugs["a.txt"], "/d/" + id + "/" + slugs["a.txt"], "/z/" + id} {
		rec := doReqUA(t, h, path, chromeUA)
		if got := rec.Header().Get("X-Robots-Tag"); got != "noindex" {
			t.Errorf("%s: X-Robots-Tag = %q, want noindex", path, got)
		}
	}
	// HTML pages carry the meta tag too.
	rec := doReqUA(t, h, "/s/"+id, chromeUA)
	if !strings.Contains(rec.Body.String(), `name="robots" content="noindex"`) {
		t.Error("listing page has no robots noindex meta")
	}
}

// A server reachable only over IPv6 mints links from its own address, and a
// bare IPv6 literal in a URL is malformed — it has to be bracketed.
func TestCanonicalBaseBracketsIPv6(t *testing.T) {
	for host, want := range map[string]string{
		"2001:db8:10:4fb::1": "[2001:db8:10:4fb::1]",
		"203.0.113.10":       "203.0.113.10",
		"share.example.com":   "share.example.com",
	} {
		if got := urlHostForLink(host); got != want {
			t.Errorf("urlHostForLink(%q) = %q, want %q", host, got, want)
		}
	}
}
