package api

import (
	"net/http"
	"net/url"
	"testing"
	"time"

	"hyperdrop/server/internal/login/slacktest"
)

// embeddedImage makes a request the one a browser sends for an image on
// another site's page.
func embeddedImage(r *http.Request) {
	r.Header.Del("Origin")
	r.Header.Del("X-HyperDrop-Client")
	r.Header.Set("Sec-Fetch-Site", "cross-site")
	r.Header.Set("Sec-Fetch-Mode", "no-cors")
	r.Header.Set("Sec-Fetch-Dest", "image")
}

// A foreign page embedding ten images of the callback must not lock the
// visitor's address (an office NAT) out of company sign-in.
func TestImagesOfTheCallbackOnAnotherSiteLockNoSignIn(t *testing.T) {
	s := newSlackFlow(t, true)
	addr := from("198.51.100.99:5000")
	back := &url.URL{Path: "/login/" + s.id + "/callback"}
	for i := 0; i < pwFailLimit; i++ {
		s.f.req(t, "GET", back.RequestURI(), "", "", addr, embeddedImage)
	}
	rec, cookie := s.start(t, false, addr)
	landsOn(t, s.callback(t, s.atSlack(t, rec, anna.ID), cookie, addr), "/app/sign-in?step=choose")
}

// A foreign page embedding images of the start must not use up the address's
// sign-ins in flight.
func TestImagesOfTheStartOnAnotherSiteHoldNoSignIn(t *testing.T) {
	s := newSlackFlow(t, true)
	addr := from("198.51.100.98:5000")
	for i := 0; i < loginStartsPerAddress; i++ {
		if rec := s.f.req(t, "GET", "/login/"+s.id+"/start", "", "", addr, embeddedImage); rec.Code != http.StatusBadRequest {
			t.Fatalf("an embedded image of the start = %d, want 400", rec.Code)
		}
	}
	rec, _ := s.start(t, false, addr)
	if rec.Code != http.StatusFound {
		t.Fatalf("a real start after ten embedded images = %d to %q, want 302 to Slack", rec.Code, rec.Header().Get("Location"))
	}
}

// A foreign page embedding images of the paste page's read must not lock the
// visitor's address out of the paste page.
func TestImagesOfThePastePageOnAnotherSiteLockNoPaste(t *testing.T) {
	s := newSlackFlow(t, true)
	addr := from("198.51.100.97:5000")
	for i := 0; i < pwFailLimit; i++ {
		s.f.req(t, "GET", "/api/web/login-setup/nope", "", "", addr, embeddedImage)
	}
	raw, err := s.f.db.MintSetupLink(s.id, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	rec := s.f.req(t, "GET", "/api/web/login-setup/"+raw, "", "", addr)
	if rec.Code != http.StatusOK {
		t.Fatalf("the paste page's read of a valid link after ten embedded images = %d %s", rec.Code, rec.Body)
	}
}

// A cross-site top-level navigation to the callback must not end a sign-in
// parked in this browser.
func TestACallbackSomeoneForcedDoesNotEndAWaitingSignIn(t *testing.T) {
	s := newSlackFlow(t, true)
	rec, cookie := s.signIn(t, anna.ID, false)
	landsOn(t, rec, "/app/sign-in?step=choose")
	forced := s.callback(t, &url.URL{Path: "/login/" + s.id + "/callback"}, cookie)
	if clearsCookie(forced, loginCookie) {
		t.Errorf("a forced callback cleared the sign-in cookie of a sign-in parked at choose (to %q)", forced.Header().Get("Location"))
	}
}

// Colleagues who pick the wrong Slack workspace at Slack's page (a properly
// signed token of a workspace the login does not admit) are refused for who
// they are; that must not lock their office out of company sign-in.
func TestChoosingAnotherWorkspaceIsNoGuess(t *testing.T) {
	s := newSlackFlow(t, true)
	addr := from("198.51.100.96:5000")
	s.fake.AddUser(slacktest.User{ID: "U77", TeamID: "T-OTHER", Name: "eve", RealName: "Eve Elsewhere", Email: "eve@other.example"})
	for i := 0; i < pwFailLimit; i++ {
		rec, _ := s.signIn(t, "U77", false, addr)
		landsOn(t, rec, "/app/sign-in?login=no-access&reason=not-a-member")
	}
	rec, _ := s.signIn(t, anna.ID, false, addr)
	landsOn(t, rec, "/app/sign-in?step=choose")
}
