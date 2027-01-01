package api

import (
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"hyperdrop/core/webbundle"
	"hyperdrop/server/internal/webapp"
)

// countingManifestSite answers every request with an empty web manifest and
// counts them.
func countingManifestSite(t *testing.T) (string, *atomic.Int32) {
	t.Helper()
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Write([]byte(`{"releases":[]}`))
	}))
	t.Cleanup(srv.Close)
	return srv.URL + "/", &hits
}

func waitHits(hits *atomic.Int32, within time.Duration) bool {
	deadline := time.Now().Add(within)
	for hits.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	return hits.Load() > 0
}

func TestWebUpdatePolicyOnExistingNAS(t *testing.T) {
	base, hits := countingManifestSite(t)
	st, err := webapp.Open(t.TempDir(), webbundle.Keys{Ed25519: []string{webTestPub()}}, "2.0.0")
	webNoErr(t, err)
	b := testBackend(t)
	webNoErr(t, b.DB.SetSetting("webapp.fetchedFor", "1.14.1"))
	f := webapp.NewFetcher(st, base, nil)
	dep := Deployment{Web: st, WebFetcher: f, Channel: "synology"}
	hd := newHandler(b, "2.0.0", testDomain(t), nil, dep)
	h := hd.routes()
	f.Start(t.Context())
	patch := func(body string, want int) {
		t.Helper()
		rec := doReq(t, h, "PATCH", "/api/server/settings", testToken, body)
		if rec.Code != want {
			t.Fatalf("patch %s: %d %s", body, rec.Code, rec.Body)
		}
	}
	if hd.webAppSettings().UpdatePolicy != "" {
		t.Fatal("advertised a bundled version on a source-only build")
	}
	if v := hd.webPolicy(); v != "server" {
		t.Fatalf("policy %q", v)
	}
	patch(`{"webUpdatePolicy":"invalid"}`, 400)
	patch(`{"webApp":true}`, 200)
	hd.nudgeWebFetch()
	(&Server{h: hd}).RereadSelfUpdate()
	f.Nudge()
	time.Sleep(100 * time.Millisecond)
	if hits.Load() != 0 {
		t.Fatal("the default checked the web manifest")
	}
	member := seedUser(t, hd.db, "bob")
	if rec := doReq(t, h, "PATCH", "/api/server/settings", member, `{"webUpdatePolicy":"automatic"}`); rec.Code != 403 {
		t.Fatalf("member: %d", rec.Code)
	}
	patch(`{"webUpdatePolicy":"automatic"}`, 200)
	if !waitHits(hits, 2*time.Second) {
		t.Fatal("opt-in did not trigger an immediate check")
	}
	if hd.webPolicy() != "automatic" {
		t.Fatal("automatic not selected")
	}
	reloaded := newHandler(b, "2.0.0", testDomain(t), nil, dep)
	if reloaded.webPolicy() != "automatic" {
		t.Fatal("did not persist opt-in")
	}
	patch(`{"webUpdatePolicy":"server"}`, 200)
	if hd.webPolicy() != "server" || hd.webAppSettings().CheckedAt != nil {
		t.Fatal("switch to server failed")
	}
	if val, _, _ := b.DB.Setting(webPolicyKey); val != "server" {
		t.Fatal("did not persist opt-out")
	}
}

func TestNoManifestSourceCannotEnableAutomaticWebUpdates(t *testing.T) {
	st, err := webapp.Open(t.TempDir(), webbundle.Keys{}, "2.0.0")
	webNoErr(t, err)
	h, _ := settingsHandler(t, Deployment{Web: st, WebFetcher: webapp.NewFetcher(st, "", nil)}, false)
	if rec := doReq(t, h.routes(), "PATCH", "/api/server/settings", testToken, `{"webUpdatePolicy":"automatic"}`); rec.Code != 409 {
		t.Fatalf("opt-in: %d", rec.Code)
	}
	if st.Automatic() {
		t.Fatal("enabled without a source")
	}
}
