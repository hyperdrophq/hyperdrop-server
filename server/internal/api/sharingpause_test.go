package api

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"hyperdrop/server/internal/metadb"
)

// meSharingPaused reads GET /api/me's sharingPaused as token.
func meSharingPaused(t *testing.T, h http.Handler, token string) bool {
	t.Helper()
	rec := doReqBare(t, h, "GET", "/api/me", token, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("me = %d %s", rec.Code, rec.Body)
	}
	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	return out["sharingPaused"] == true
}

// The pause is an admin's, through its own route with the step-up: while it
// holds, alice's grant opens nothing at any door, every account's /api/me
// says so, and adding a person is refused; Resume gives her access back.
func TestPauseRouteStopsEveryDoor(t *testing.T) {
	g := newGrantFix(t, "", true)
	carol := seedUser(t, g.db, "carol")
	app, file := g.opened(t)
	ticket := ticketURL(t, g.h, g.aliceDevice, g.id, g.slug)
	wantOK(t, "alice's page before the pause", g.sharePage(t, app), "a.txt")

	wantStepUpRequired(t, "a pause without the step-up",
		doReqBare(t, g.h, "POST", "/api/server/sharing-pause", testToken, `{"paused":true}`))
	if rec := doReq(t, g.h, "POST", "/api/server/sharing-pause", carol, `{"paused":true}`); rec.Code != http.StatusForbidden {
		t.Fatalf("a user's pause = %d %s, want 403", rec.Code, rec.Body)
	}
	rec := doReqBare(t, g.h, "POST", "/api/server/sharing-pause", testToken, `{"currentPassword":"`+testAdminPassword+`"}`)
	wantRefusal(t, "a pause naming nothing", rec, http.StatusBadRequest, "invalid")
	if meSharingPaused(t, g.h, g.aliceDevice) {
		t.Fatal("/api/me carries sharingPaused before the pause")
	}
	rec = doReq(t, g.h, "POST", "/api/server/sharing-pause", testToken, `{"paused":true}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("pause = %d %s", rec.Code, rec.Body)
	}
	var settings map[string]any
	unmarshal(t, rec, &settings)
	if settings["sharingPaused"] != true {
		t.Fatalf("the pause's answer = %s, want the settings with sharingPaused", rec.Body)
	}

	stranger := func(path string) int { return onHost(t, g.h, "GET", hopFile, path, "").Code }
	for what, pair := range map[string][2]int{
		"the share page": {g.sharePage(t, app).Code, browse(t, g.h, "GET", hopApp, "/share/"+g.id, "").Code},
		"the view":       {browse(t, g.h, "GET", hopFile, "/view/"+g.id+"/"+g.slug, "", file).Code, browse(t, g.h, "GET", hopFile, "/view/"+g.id+"/"+g.slug, "").Code},
		"the download":   {g.download(t, file).Code, stranger("/download/" + g.id + "/" + g.slug)},
		"the ticket":     {onHost(t, g.h, "GET", hopFile, ticket, "").Code, stranger("/download/" + g.id + "/" + g.slug + "?t=AAAA")},
		"the app token":  {doReqBare(t, g.h, "GET", "/api/shares/"+g.id, g.aliceDevice, "").Code, doReqBare(t, g.h, "GET", "/api/shares/"+g.id, carol, "").Code},
	} {
		if pair[0] != pair[1] || pair[0] < 400 {
			t.Errorf("%s while paused = %d, want %d as a stranger is answered", what, pair[0], pair[1])
		}
	}
	for who, tok := range map[string]string{"alice": g.aliceDevice, "carol": carol, "the admin": testToken} {
		if !meSharingPaused(t, g.h, tok) {
			t.Errorf("%s's /api/me while paused carries no sharingPaused", who)
		}
	}
	rec = doReqBare(t, g.h, "POST", "/api/shares/"+g.id+"/people", testToken, `{"people":[{"kind":"user","name":"carol"}]}`)
	wantRefusal(t, "adding a person while paused", rec, http.StatusConflict, "sharing-paused")
	if !strings.Contains(rec.Body.String(), "Sharing with people is paused on this server.") {
		t.Errorf("the refusal's words = %s", rec.Body)
	}
	if rec := doReq(t, g.h, "POST", "/api/server/sharing-pause", testToken, `{"paused":true}`); rec.Code != http.StatusOK {
		t.Fatalf("pausing a paused server = %d %s", rec.Code, rec.Body)
	}

	if rec := doReq(t, g.h, "POST", "/api/server/sharing-pause", testToken, `{"paused":false}`); rec.Code != http.StatusOK {
		t.Fatalf("resume = %d %s", rec.Code, rec.Body)
	}
	if meSharingPaused(t, g.h, g.aliceDevice) {
		t.Fatal("/api/me carries sharingPaused after Resume")
	}
	if rec := doReqBare(t, g.h, "GET", "/api/shares/"+g.id, g.aliceDevice, ""); rec.Code != http.StatusOK {
		t.Fatalf("alice's app token after Resume = %d %s", rec.Code, rec.Body)
	}
	// The pause moved the share's grant generation, so the cookie alice held
	// before it stays ended; opening the share again gives her one that opens it.
	wantLinksOffPage(t, "the cookie from before the pause", g.sharePage(t, app))
	app, _ = g.opened(t)
	wantOK(t, "alice's page after Resume", g.sharePage(t, app), "a.txt")
}

// A pause that lands between an add's commit and its message stops the
// message: the person is answered not sent and the company login is sent
// nothing.
func TestNoSlackMessageWhilePaused(t *testing.T) {
	p := newPeopleFix(t)
	if err := p.f.db.BindIdentity(metadb.Identity{ProviderID: p.login, Subject: boss.ID, Username: "alice", DisplayName: "Anna"},
		false, false,
		time.Now()); err != nil {
		t.Fatal(err)
	}
	p.f.hd.beforeShareMessage = func() {
		if err := p.f.db.PauseSharing(time.Now()); err != nil {
			t.Error(err)
		}
	}
	got := statuses(p.add(t, "alice", `{"people":[{"kind":"user","name":"bob"}],"slack":true}`))
	if !slices.Equal(got, []string{"bob added not-sent"}) {
		t.Fatalf("results = %v, want bob added not-sent", got)
	}
	if msgs := p.fake.Messages(); len(msgs) != 0 {
		t.Fatalf("messages while paused = %+v, want none", msgs)
	}
}

// A pause that cannot be read reads as paused, so every door built on it
// stays shut, and the log says so once.
func TestAnUnreadablePauseReadsAsPaused(t *testing.T) {
	buf := captureLog(t)
	_, hd := newTestAPIParts(t)
	if hd.sharingPausedNow() {
		t.Fatal("a fresh server reads as paused")
	}
	if err := hd.db.Close(); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if !hd.sharingPausedNow() {
			t.Fatal("a pause that cannot be read reads as not paused")
		}
	}
	if n := strings.Count(buf.String(), "sharing with people reads as paused"); n != 1 {
		t.Fatalf("the log names the unreadable pause %d times, want once: %q", n, buf.String())
	}
}
