package api

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"
)

// wantLifetime fails unless c expires about want from now.
func wantLifetime(t *testing.T, what string, c *http.Cookie, want time.Duration) {
	t.Helper()
	if c == nil {
		t.Fatalf("%s: no cookie", what)
	}
	if left := time.Until(c.Expires); left < want-time.Minute || left > want+time.Minute {
		t.Errorf("%s: cookie lives %v, want %v", what, left.Round(time.Minute), want)
	}
}

// cookieAttrs is every attribute of the Set-Cookie line for name, Expires
// left out, in order.
func cookieAttrs(t *testing.T, rec *httptest.ResponseRecorder, name string) []string {
	t.Helper()
	for _, line := range rec.Header().Values("Set-Cookie") {
		if !strings.HasPrefix(line, name+"=") {
			continue
		}
		var attrs []string
		for _, a := range strings.Split(line, "; ")[1:] {
			if !strings.HasPrefix(a, "Expires=") {
				attrs = append(attrs, a)
			}
		}
		return attrs
	}
	t.Fatalf("no Set-Cookie for %s in %q", name, rec.Header().Values("Set-Cookie"))
	return nil
}

func passwordGen(t *testing.T, hh *handler, id string) int {
	t.Helper()
	v, err := hh.viewMeta(id)
	if err != nil {
		t.Fatal(err)
	}
	return v.PasswordGen
}

// unlockBothOrigins posts the share's password form on the app origin with
// the given form, takes the hop, and answers both origins' cookies and the
// attributes of each Set-Cookie line.
func unlockBothOrigins(t *testing.T, h http.Handler, id, form string) (app, file *http.Cookie, appAttrs, fileAttrs []string) {
	t.Helper()
	unlock := browse(t, h, "POST", hopApp, "/unlock/"+id, form)
	app = accessCookieOf(unlock, id)
	if app == nil {
		t.Fatalf("unlock set no app cookie: %d %q", unlock.Code, unlock.Header().Values("Set-Cookie"))
	}
	hop, _ := hopTarget(t, unlock, id)
	landed := browse(t, h, "GET", hopFile, hop, "")
	file = accessCookieOf(landed, id)
	if file == nil {
		t.Fatalf("the hop set no cookie: %d", landed.Code)
	}
	return app, file, cookieAttrs(t, unlock, "hd_"+id), cookieAttrs(t, landed, "hd_"+id)
}

// Ticking "This is my computer" keeps the share unlocked for 400 days on
// both origins; leaving it unticked, for 24 hours. The hop carries the kind.
func TestTheUnlockLifetimeFollowsTheCheckbox(t *testing.T) {
	_, h := splitHandler(t)
	id, slug := hopShare(t, h, "s3cret")
	next := "&next=" + url.QueryEscape("/view/"+id+"/"+slug)

	app, file, _, _ := unlockBothOrigins(t, h, id, "password=s3cret&keep=1"+next)
	wantLifetime(t, "ticked, app origin", app, accessKeepTTL)
	wantLifetime(t, "ticked, file origin", file, accessKeepTTL)

	app, file, _, _ = unlockBothOrigins(t, h, id, "password=s3cret"+next)
	wantLifetime(t, "unticked, app origin", app, accessTTL)
	wantLifetime(t, "unticked, file origin", file, accessTTL)

	if accessTTL != 24*time.Hour || accessKeepTTL != 400*24*time.Hour {
		t.Fatalf("lifetimes %v and %v, want 24 h and 400 days", accessTTL, accessKeepTTL)
	}
}

// A hop token is signed for its kind: a kept one sets a kept cookie on the
// file origin and an unticked one an unticked cookie, and neither verifies as
// the other.
func TestTheAccessHopCarriesTheKind(t *testing.T) {
	hh, h := splitHandler(t)
	id, _ := hopShare(t, h, "s3cret")
	gen := passwordGen(t, hh, id)
	soon := time.Now().Add(time.Minute)
	for _, keep := range []bool{false, true} {
		token := hh.signAccessHop(id, gen, soon, keep)
		got, ok := hh.accessHopValid(token, id, gen)
		if !ok || got != keep {
			t.Fatalf("hop token keep=%v reads as keep=%v ok=%v", keep, got, ok)
		}
		rec := browse(t, h, "GET", hopFile, "/access/"+id+"?token="+url.QueryEscape(token), "")
		want := accessTTL
		if keep {
			want = accessKeepTTL
		}
		wantLifetime(t, "hop keep="+strconv.FormatBool(keep), accessCookieOf(rec, id), want)
	}
}

// Every admitted visit refreshes the cookie on the origin that answered, at
// most once an hour, with a fresh expiry of its own kind and every other
// attribute as the unlock set it.
func TestAnAdmittedVisitRefreshesTheAccessCookie(t *testing.T) {
	hh, h := splitHandler(t)
	id, slug := hopShare(t, h, "s3cret")
	gen := passwordGen(t, hh, id)
	_, _, appAttrs, fileAttrs := unlockBothOrigins(t, h, id, "password=s3cret&next="+url.QueryEscape("/view/"+id+"/"+slug))
	now := time.Now()

	for _, origin := range []struct {
		host, path string
		attrs      []string
	}{
		{hopApp, "/share/" + id, appAttrs},
		{hopFile, "/view/" + id + "/" + slug, fileAttrs},
	} {
		for _, tc := range []struct {
			name    string
			value   string
			refresh bool
			want    time.Duration
		}{
			{"unticked, under an hour old", hh.signAccess(id, gen, now.Add(accessTTL-30*time.Minute), false), false, 0},
			{"unticked, older", hh.signAccess(id, gen, now.Add(accessTTL-2*time.Hour), false), true, accessTTL},
			{"kept, under an hour old", hh.signAccess(id, gen, now.Add(accessKeepTTL-30*time.Minute), true), false, 0},
			{"kept, older", hh.signAccess(id, gen, now.Add(accessKeepTTL-48*time.Hour), true), true, accessKeepTTL},
			{"the 12-hour format", hh.signScoped("", id, gen, now.Add(11*time.Hour)), true, accessTTL},
		} {
			what := origin.host + ", " + tc.name
			rec := browse(t, h, "GET", origin.host, origin.path, "", &http.Cookie{Name: "hd_" + id, Value: tc.value})
			if strings.Contains(rec.Body.String(), "Password required") {
				t.Fatalf("%s: not admitted (%d)", what, rec.Code)
			}
			c := accessCookieOf(rec, id)
			if !tc.refresh {
				if c != nil {
					t.Errorf("%s: re-issued the cookie", what)
				}
				continue
			}
			wantLifetime(t, what, c, tc.want)
			if got := cookieAttrs(t, rec, "hd_"+id); strings.Join(got, "; ") != strings.Join(origin.attrs, "; ") {
				t.Errorf("%s: refresh attributes %q, the unlock's %q", what, got, origin.attrs)
			}
			// The refreshed value is of the same kind, so it verifies under
			// that kind's lifetime and not the other's.
			keep, exp, ok := hh.accessValue(c.Value, id, gen)
			if !ok || keep != (tc.want == accessKeepTTL) || exp.Sub(now) < tc.want-time.Minute {
				t.Errorf("%s: refreshed value reads keep=%v exp=%v ok=%v", what, keep, exp, ok)
			}
		}
	}
}

// An unticked cookie cannot be made a kept one: its signature covers its
// expiry and its kind, so re-dating it refuses it, and a kept signature is
// never the unticked one's.
func TestAnUntickedCookieCannotBecomeKept(t *testing.T) {
	hh, h := splitHandler(t)
	id, _ := hopShare(t, h, "s3cret")
	gen := passwordGen(t, hh, id)
	exp := time.Now().Add(20 * time.Hour)
	unticked := hh.signAccess(id, gen, exp, false)
	kept := hh.signAccess(id, gen, exp, true)
	if unticked == kept {
		t.Fatal("the two kinds sign the same value")
	}
	_, mac, _ := strings.Cut(unticked, ".")
	redated := strconv.FormatInt(time.Now().Add(accessKeepTTL).Unix(), 10) + "." + mac
	if _, _, ok := hh.accessValue(redated, id, gen); ok {
		t.Fatal("a re-dated unticked value verifies")
	}
	rec := browse(t, h, "GET", hopApp, "/share/"+id, "", &http.Cookie{Name: "hd_" + id, Value: redated})
	if !strings.Contains(rec.Body.String(), "Password required") {
		t.Fatalf("a re-dated unticked cookie was admitted: %d", rec.Code)
	}
	if keep, _, ok := hh.accessValue(unticked, id, gen); !ok || keep {
		t.Fatalf("the unticked value reads keep=%v ok=%v", keep, ok)
	}
	if !hh.scopedValueValid(accessKeepScope, kept, id, gen) || hh.scopedValueValid(accessKeepScope, unticked, id, gen) {
		t.Fatal("the kept scope verifies the wrong value")
	}
}

// Changing the share's password signs out both kinds, on both origins.
func TestAPasswordChangeRefusesBothKinds(t *testing.T) {
	hh, h := splitHandler(t)
	id, slug := hopShare(t, h, "s3cret")
	gen := passwordGen(t, hh, id)
	exp := time.Now().Add(20 * time.Hour)
	cookies := map[string]*http.Cookie{
		"unticked": {Name: "hd_" + id, Value: hh.signAccess(id, gen, exp, false)},
		"kept":     {Name: "hd_" + id, Value: hh.signAccess(id, gen, exp.Add(300*24*time.Hour), true)},
	}
	if rec := patchShare(t, h, id, `{"password":"another"}`); rec.Code != 200 {
		t.Fatalf("change: %d %s", rec.Code, rec.Body)
	}
	for name, c := range cookies {
		for host, path := range map[string]string{hopApp: "/share/" + id, hopFile: "/view/" + id + "/" + slug} {
			rec := browse(t, h, "GET", host, path, "", c)
			if !strings.Contains(rec.Body.String(), "Password required") || accessCookieOf(rec, id) != nil {
				t.Errorf("%s cookie on %s after the change = %d, want the password form and no cookie", name, host, rec.Code)
			}
		}
	}
}

// A ?pw= unlock is always unticked, a keep in the query included, on the app
// origin and through the hop.
func TestAPasswordQueryUnlocksUnticked(t *testing.T) {
	_, h := splitHandler(t)
	id, _ := hopShare(t, h, "s3cret")
	rec := browse(t, h, "GET", hopApp, "/share/"+id+"?pw=s3cret&keep=1", "")
	wantLifetime(t, "?pw= app origin", accessCookieOf(rec, id), accessTTL)
	hop, _ := hopTarget(t, rec, id)
	landed := browse(t, h, "GET", hopFile, hop, "")
	wantLifetime(t, "?pw= file origin", accessCookieOf(landed, id), accessTTL)
}

// A file link's own cookie follows the same rules: the checkbox picks its
// lifetime, ?pw= is unticked, an admitted visit refreshes it at most once an
// hour within its kind, and a password change refuses both kinds.
func TestAFileLinkCookieFollowsTheSameRules(t *testing.T) {
	h, hh := newTestAPIParts(t)
	id, _, key := protectedFileLink(t, h)
	name := "hdf_" + key

	ticked := doReqForm(t, h, "POST", "/f/"+key+"/unlock", url.Values{"password": {"hunter2"}, "keep": {"1"}}.Encode())
	wantLifetime(t, "ticked", cookieNamed(ticked, name), accessKeepTTL)
	unticked := fileLinkUnlock(t, h, key, "hunter2", "")
	wantLifetime(t, "unticked", cookieNamed(unticked, name), accessTTL)
	attrs := cookieAttrs(t, unticked, name)
	if got := cookieAttrs(t, ticked, name); strings.Join(got, "; ") != strings.Join(attrs, "; ") {
		t.Errorf("ticked attributes %q, unticked %q", got, attrs)
	}
	nav := map[string]string{"Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "document"}
	pw := fileLinkReq(t, h, "GET", "/f/"+key+"?pw=hunter2&keep=1", nav)
	wantLifetime(t, "?pw=", cookieNamed(pw, name), accessTTL)

	gen := passwordGen(t, hh, id)
	now := time.Now()
	for _, tc := range []struct {
		name    string
		value   string
		refresh bool
		want    time.Duration
	}{
		{"unticked, under an hour old", hh.signFileAccess(key, gen, now.Add(accessTTL-30*time.Minute), false), false, 0},
		{"unticked, older", hh.signFileAccess(key, gen, now.Add(accessTTL-2*time.Hour), false), true, accessTTL},
		{"kept, under an hour old", hh.signFileAccess(key, gen, now.Add(accessKeepTTL-30*time.Minute), true), false, 0},
		{"kept, older", hh.signFileAccess(key, gen, now.Add(accessKeepTTL-48*time.Hour), true), true, accessKeepTTL},
		{"the 12-hour format", hh.signScoped(fileLinkScope, key, gen, now.Add(11*time.Hour)), true, accessTTL},
	} {
		rec := fileLinkReq(t, h, "GET", "/f/"+key, nil, &http.Cookie{Name: name, Value: tc.value})
		if rec.Body.String() != "data" {
			t.Fatalf("%s: not admitted (%d)", tc.name, rec.Code)
		}
		c := cookieNamed(rec, name)
		if !tc.refresh {
			if c != nil {
				t.Errorf("%s: re-issued the cookie", tc.name)
			}
			continue
		}
		wantLifetime(t, tc.name, c, tc.want)
		if got := cookieAttrs(t, rec, name); strings.Join(got, "; ") != strings.Join(attrs, "; ") {
			t.Errorf("%s: refresh attributes %q, the unlock's %q", tc.name, got, attrs)
		}
	}

	_, mac, _ := strings.Cut(hh.signFileAccess(key, gen, now.Add(20*time.Hour), false), ".")
	redated := &http.Cookie{Name: name, Value: strconv.FormatInt(now.Add(accessKeepTTL).Unix(), 10) + "." + mac}
	if rec := fileLinkReq(t, h, "GET", "/f/"+key, nil, redated); rec.Body.String() == "data" {
		t.Fatal("a re-dated unticked file-link cookie was admitted")
	}

	kept := &http.Cookie{Name: name, Value: hh.signFileAccess(key, gen, now.Add(300*24*time.Hour), true)}
	if rec := patchShare(t, h, id, `{"password":"another"}`); rec.Code != 200 {
		t.Fatalf("change: %d %s", rec.Code, rec.Body)
	}
	if rec := fileLinkReq(t, h, "GET", "/f/"+key, nil, kept); rec.Body.String() == "data" || cookieNamed(rec, name) != nil {
		t.Fatal("a kept file-link cookie outlived a password change")
	}
}

// A site grant lives 12 hours whichever kind of cookie the page was opened
// with: an address leaks more easily than a cookie.
func TestASiteGrantStillExpiresAfter12Hours(t *testing.T) {
	hh, h := splitHandler(t)
	id, _ := hopShare(t, h, "s3cret")
	v, err := hh.viewMeta(id)
	if err != nil {
		t.Fatal(err)
	}
	grant := hh.grantFor(v)
	expRaw, _, _ := strings.Cut(grant, ".")
	expUnix, err := strconv.ParseInt(expRaw, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	if left := time.Until(time.Unix(expUnix, 0)); left < 12*time.Hour-time.Minute || left > 12*time.Hour+time.Minute {
		t.Fatalf("grant lives %v, want 12 h", left.Round(time.Minute))
	}
	if grantTTL != 12*time.Hour {
		t.Fatalf("grantTTL = %v", grantTTL)
	}
}

// Every password page carries the "This is my computer" checkbox, unticked.
func TestEveryPasswordFormOffersThisIsMyComputer(t *testing.T) {
	_, h := splitHandler(t)
	id, slug := hopShare(t, h, "s3cret")
	inbox := createInbox(t, h, `{"name":"drop","receive":true,"password":"s3cret"}`)
	key := mintFileKey(t, h, testToken, id, slug)
	for what, req := range map[string][2]string{
		"share, app origin":  {hopApp, "/share/" + id},
		"share, file origin": {hopFile, "/view/" + id + "/" + slug},
		"file link":          {hopFile, "/f/" + key},
		"inbox":              {hopApp, "/receive/" + inbox},
	} {
		body := browse(t, h, "GET", req[0], req[1], "").Body.String()
		if !strings.Contains(body, "Password required") {
			t.Fatalf("%s: no password form: %.200s", what, body)
		}
		for _, want := range []string{
			`<input type="checkbox" name="keep" value="1">`,
			"This is my computer",
			"Stay unlocked on this browser. Leave this unticked on a shared computer.",
		} {
			if !strings.Contains(body, want) {
				t.Errorf("%s: the form lacks %q", what, want)
			}
		}
		if strings.Contains(body, "checked") {
			t.Errorf("%s: the checkbox is ticked by default", what)
		}
	}
}
