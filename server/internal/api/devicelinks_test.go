package api

import (
	"encoding/base64"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"
)

// A signed-in desktop signs a phone in: it mints a link under its password
// and code, follows it while the phone claims it, and approves it with the
// number the phone shows. Every desktop route is scoped to the token that
// minted the link.

type mintedLink struct {
	ID           string    `json:"id"`
	Secret       string    `json:"secret"`
	ExpiresAt    time.Time `json:"expiresAt"`
	WindowEndsAt time.Time `json:"windowEndsAt"`
}

type linkStatus struct {
	State       string    `json:"state"`
	ExpiresAt   time.Time `json:"expiresAt"`
	Label       string    `json:"label"`
	Platform    string    `json:"platform"`
	SameNetwork bool      `json:"sameNetwork"`
}

func mintDeviceLink(t *testing.T, h http.Handler, token, password string) mintedLink {
	t.Helper()
	rec := doReq(t, h, "POST", "/api/me/device-links", token, `{"currentPassword":"`+password+`"}`)
	if rec.Code != 201 {
		t.Fatalf("mint: %d %s", rec.Code, rec.Body)
	}
	var link mintedLink
	unmarshal(t, rec, &link)
	return link
}

func readDeviceLink(t *testing.T, h http.Handler, token, id string) linkStatus {
	t.Helper()
	rec := doReq(t, h, "GET", "/api/me/device-links/"+id, token, "")
	if rec.Code != 200 {
		t.Fatalf("status: %d %s", rec.Code, rec.Body)
	}
	var st linkStatus
	unmarshal(t, rec, &st)
	return st
}

func TestAFreshDeviceCannotMintALink(t *testing.T) {
	withFreshDeviceRule(t)
	h, hd := newTestAPIParts(t)
	for _, body := range []string{
		`{"currentPassword":"` + testAdminPassword + `"}`,
		`{"currentPassword":"wrong"}`,
	} {
		rec := doReq(t, h, "POST", "/api/me/device-links", testToken, body)
		if rec.Code != 403 || errCode(t, rec.Body.String()) != "device-too-new" {
			t.Fatalf("%s: %d %s, want 403 device-too-new", body, rec.Code, rec.Body)
		}
	}
	hd.limits.login.mu.Lock()
	counted := len(hd.limits.login.byIP)
	hd.limits.login.mu.Unlock()
	if counted != 0 {
		t.Fatalf("the refused mints counted %d lockout entries, want none", counted)
	}
}

func TestTheDesktopMintsWithItsPasswordAndCode(t *testing.T) {
	h := newTestAPI(t)
	if rec := doReq(t, h, "POST", "/api/me/device-links", testToken, `{}`); rec.Code != 400 {
		t.Fatalf("no password: %d %s, want 400", rec.Code, rec.Body)
	}
	if rec := doReq(t, h, "POST", "/api/me/device-links", testToken, `{"currentPassword":"wrong"}`); rec.Code != 401 ||
		errCode(t, rec.Body.String()) != "wrong-password" {
		t.Fatalf("wrong password: %d %s, want 401 wrong-password", rec.Code, rec.Body)
	}
	if rec := doReq(t, h, "POST", "/api/me/device-links", testToken, `{"currentPassword":"x","extra":1}`); rec.Code != 400 {
		t.Fatalf("unknown field: %d %s, want 400", rec.Code, rec.Body)
	}

	link := mintDeviceLink(t, h, testToken, testAdminPassword)
	if len(link.Secret) != 43 {
		t.Fatalf("secret %q is %d characters, want 43", link.Secret, len(link.Secret))
	}
	if b, err := base64.RawURLEncoding.DecodeString(link.Secret); err != nil || len(b) != 32 {
		t.Fatalf("secret %q is not 32 bytes of unpadded base64url: %v", link.Secret, err)
	}
	if link.ID == "" {
		t.Fatal("the mint answered no id")
	}
	if want := link.WindowEndsAt.Add(-3 * time.Minute).Add(30 * time.Second); !link.ExpiresAt.Equal(want) {
		t.Fatalf("expiresAt %v, want %v (30 s after the mint)", link.ExpiresAt, want)
	}

	secret, _ := enableTOTP(t, h, testToken, testAdminPassword)
	rec := doReq(t, h, "POST", "/api/me/device-links", testToken, `{"currentPassword":"`+testAdminPassword+`"}`)
	if rec.Code != 401 || errCode(t, rec.Body.String()) != "totp-required" {
		t.Fatalf("2FA account without a code: %d %s, want 401 totp-required", rec.Code, rec.Body)
	}
	rec = doReq(t, h, "POST", "/api/me/device-links", testToken,
		`{"currentPassword":"`+testAdminPassword+`","totp":"`+nextCode(t, secret)+`"}`)
	if rec.Code != 201 {
		t.Fatalf("password and code: %d %s, want 201", rec.Code, rec.Body)
	}
}

func TestTheDesktopRenewsAnUnclaimedLink(t *testing.T) {
	h := newTestAPI(t)
	link := mintDeviceLink(t, h, testToken, testAdminPassword)
	rec := doReq(t, h, "POST", "/api/me/device-links/"+link.ID+"/renew", testToken, "")
	if rec.Code != 200 {
		t.Fatalf("renew: %d %s", rec.Code, rec.Body)
	}
	var renewed mintedLink
	unmarshal(t, rec, &renewed)
	if renewed.ID != link.ID || renewed.Secret == link.Secret || len(renewed.Secret) != 43 ||
		!renewed.WindowEndsAt.Equal(link.WindowEndsAt) || renewed.ExpiresAt.Before(link.ExpiresAt) {
		t.Fatalf("renewed %+v from %+v, want the same link with a new secret and a later expiry", renewed, link)
	}
}

func TestTheDesktopFollowsTheLinkToApproval(t *testing.T) {
	h, hd := newTestAPIParts(t)
	link := mintDeviceLink(t, h, testToken, testAdminPassword)
	if st := readDeviceLink(t, h, testToken, link.ID); st.State != "minted" || st.Label != "" {
		t.Fatalf("before the claim: %+v, want minted with no label", st)
	}
	claim, err := hd.db.ClaimDeviceLink(link.Secret, "Pixel 9", "android", "192.0.2.1", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	st := readDeviceLink(t, h, testToken, link.ID)
	if st.State != "claimed" || st.Label != "Pixel 9" || st.Platform != "android" || !st.SameNetwork {
		t.Fatalf("after the claim: %+v, want claimed by Pixel 9 (android) on the same network", st)
	}
	if rec := doReq(t, h, "POST", "/api/me/device-links/"+link.ID+"/approve", testToken,
		`{"number":`+strconv.Itoa(claim.Number)+`}`); rec.Code != 204 {
		t.Fatalf("approve: %d %s", rec.Code, rec.Body)
	}
	if st := readDeviceLink(t, h, testToken, link.ID); st.State != "approved" {
		t.Fatalf("after the approve: %+v, want approved", st)
	}
}

func TestAnotherNetworkReadsNoSameNetwork(t *testing.T) {
	h, hd := newTestAPIParts(t)
	link := mintDeviceLink(t, h, testToken, testAdminPassword)
	if _, err := hd.db.ClaimDeviceLink(link.Secret, "Pixel 9", "android", "198.51.100.2", time.Now()); err != nil {
		t.Fatal(err)
	}
	rec := doReq(t, h, "GET", "/api/me/device-links/"+link.ID, testToken, "")
	if rec.Code != 200 || strings.Contains(rec.Body.String(), "sameNetwork") {
		t.Fatalf("status: %d %s, want no sameNetwork", rec.Code, rec.Body)
	}
}

func TestAnotherTokenCannotReadOrApproveTheLink(t *testing.T) {
	h, hd := newTestAPIParts(t)
	other := loginWithLabel(t, h, "mac-b")
	link := mintDeviceLink(t, h, testToken, testAdminPassword)
	claim, err := hd.db.ClaimDeviceLink(link.Secret, "Pixel 9", "android", "192.0.2.1", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ method, path, body string }{
		{"GET", "/api/me/device-links/" + link.ID, ""},
		{"POST", "/api/me/device-links/" + link.ID + "/approve", `{"number":` + strconv.Itoa(claim.Number) + `}`},
		{"POST", "/api/me/device-links/" + link.ID + "/deny", ""},
		{"POST", "/api/me/device-links/" + link.ID + "/renew", ""},
	} {
		rec := doReq(t, h, c.method, c.path, other, c.body)
		if rec.Code != 404 || errCode(t, rec.Body.String()) != "device-link-invalid" {
			t.Fatalf("%s %s by another token: %d %s, want 404 device-link-invalid", c.method, c.path, rec.Code, rec.Body)
		}
	}
	if st := readDeviceLink(t, h, testToken, link.ID); st.State != "claimed" {
		t.Fatalf("after another token's tries: %+v, want claimed", st)
	}
}

func TestAWrongNumberAnswersWrongNumberAndBurns(t *testing.T) {
	h, hd := newTestAPIParts(t)
	link := mintDeviceLink(t, h, testToken, testAdminPassword)
	claim, err := hd.db.ClaimDeviceLink(link.Secret, "Pixel 9", "android", "192.0.2.1", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	wrong := 10 + (claim.Number-10+1)%90
	rec := doReq(t, h, "POST", "/api/me/device-links/"+link.ID+"/approve", testToken, `{"number":`+strconv.Itoa(wrong)+`}`)
	if rec.Code != 409 || errCode(t, rec.Body.String()) != "device-link-wrong-number" {
		t.Fatalf("wrong number: %d %s, want 409 device-link-wrong-number", rec.Code, rec.Body)
	}
	if st := readDeviceLink(t, h, testToken, link.ID); st.State != "burned" {
		t.Fatalf("after a wrong number: %+v, want burned", st)
	}
}

func TestTheDesktopDeniesALink(t *testing.T) {
	h := newTestAPI(t)
	link := mintDeviceLink(t, h, testToken, testAdminPassword)
	if rec := doReq(t, h, "POST", "/api/me/device-links/"+link.ID+"/deny", testToken, ""); rec.Code != 204 {
		t.Fatalf("deny: %d %s", rec.Code, rec.Body)
	}
	if st := readDeviceLink(t, h, testToken, link.ID); st.State != "burned" {
		t.Fatalf("after the deny: %+v, want burned", st)
	}
	rec := doReq(t, h, "POST", "/api/me/device-links/"+link.ID+"/deny", testToken, "")
	if rec.Code != 404 || errCode(t, rec.Body.String()) != "device-link-invalid" {
		t.Fatalf("a second deny: %d %s, want 404 device-link-invalid", rec.Code, rec.Body)
	}
}
