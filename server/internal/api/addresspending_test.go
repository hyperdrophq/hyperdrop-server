package api

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"hyperdrop/server/internal/ddns"
)

// namesAnswers is a names service whose claim and update answers a test
// changes as it goes.
type namesAnswers struct {
	claim, update string
}

func (n *namesAnswers) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	answer := n.claim
	if r.URL.Path == "/v1/update" {
		answer = n.update
	}
	switch answer {
	case "account-required":
		w.WriteHeader(http.StatusPreconditionRequired)
		_, _ = fmt.Fprintf(w, `{"code":"account-required","error":"Sign in to approve this free domain","approvalURL":"https://gethyperdrop.com/account/#code=approval","challenge":"nonce","expiresAt":%d}`, time.Now().Add(10*time.Minute).Unix())
	case "unreachable":
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte(`{"code":"unreachable","error":"approved, but HyperDrop could not reach this server"}`))
	case "certificates", "dns-busy", "reachability-busy":
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = fmt.Fprintf(w, `{"code":%q,"error":"approved, and the publication waits"}`, answer)
	case "taken":
		w.WriteHeader(http.StatusConflict)
		_, _ = w.Write([]byte(`{"code":"taken","error":"this name is taken"}`))
	case "granted":
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"name":"alice"}`))
	case "published":
		_, _ = w.Write([]byte(`{"name":"alice","ip":"203.0.113.7","state":"active"}`))
	default:
		w.WriteHeader(http.StatusInternalServerError)
	}
}

const (
	pendingDomain = "alice.hyperdrop.link"
	pendingServer = "1111111111111111"
)

// pendingNameRig is a server booted with the free name alice, whose names
// service answers as names says.
func pendingNameRig(t *testing.T, names *namesAnswers) *oldAddressRig {
	t.Helper()
	srv := httptest.NewServer(names)
	t.Cleanup(srv.Close)
	rig := newOldAddressRigWith(t, testBackend(t), srv.URL, Deployment{})
	rig.upd.Connected = rig.dom.Adopt
	_ = rig.upd.Take(context.Background(), "alice", pendingServer)
	if err := rig.dom.Adopt(pendingDomain); err != nil {
		t.Fatal(err)
	}
	return rig
}

// atBareAddress opens the server by its IP and returns the page, or the
// redirect's target with an empty page.
func atBareAddress(t *testing.T, h http.Handler, path string) (page, location string) {
	t.Helper()
	rec := req(t, h, http.MethodGet, "203.0.113.7", path)
	location = rec.Header().Get("Location")
	switch {
	case rec.Code == http.StatusTemporaryRedirect && location != "":
		return "", location
	case rec.Code == http.StatusServiceUnavailable && location == "":
		if got := rec.Header().Get("Cache-Control"); got != "no-store" {
			t.Errorf("%s: Cache-Control = %q", path, got)
		}
		return rec.Body.String(), ""
	}
	t.Fatalf("%s: status %d, Location %q; want the 503 page or a 307", path, rec.Code, location)
	return "", ""
}

// While the free name waits for approval nothing resolves under it, so a
// browser that opens the server by its address gets a page that says what to
// do and never a redirect to the name. The approval link is a capability, so
// the page does not carry it.
func TestAPendingFreeNameIsExplainedAtTheBareAddress(t *testing.T) {
	rig := pendingNameRig(t, &namesAnswers{claim: "account-required"})
	for _, path := range []string{"/", "/app", "/app/", "/share/abc", "/view/abc/def"} {
		body, location := atBareAddress(t, rig.h, path)
		if location != "" {
			t.Errorf("%s redirects to %q", path, location)
		}
		for _, want := range []string{pendingDomain, "hyperdrop ddns status", "Open Account"} {
			if !strings.Contains(body, want) {
				t.Errorf("%s: the page is missing %q", path, want)
			}
		}
		if strings.Contains(body, "code=approval") {
			t.Errorf("%s: the page shows the approval link to anyone", path)
		}
	}
	if rec := req(t, rig.h, http.MethodHead, "203.0.113.7", "/app/"); rec.Code != http.StatusServiceUnavailable || rec.Body.Len() != 0 {
		t.Errorf("HEAD: status %d with %d body bytes", rec.Code, rec.Body.Len())
	}
	if rec := req(t, rig.h, http.MethodPost, "203.0.113.7", "/app/"); rec.Code != http.StatusNotFound {
		t.Errorf("POST: status %d, want 404", rec.Code)
	}
	if rec := req(t, rig.h, http.MethodGet, "203.0.113.7", "/api/health"); rec.Code != http.StatusOK {
		t.Errorf("health by address: status %d", rec.Code)
	}
	// The name's own two hosts keep the split between pages and files.
	if rec := req(t, rig.h, http.MethodGet, pendingDomain, "/view/abc/def"); rec.Code != http.StatusPermanentRedirect {
		t.Errorf("a file path on the app origin: status %d, want 308", rec.Code)
	}
}

// The page says what is missing at each step of a claim, and gives way to the
// redirect once the name is published.
func TestTheAddressPageFollowsTheClaim(t *testing.T) {
	const approve, closed, waits, connecting, asking, notHeld = "the approval link is in its log", "make sure port 80", "waits to be published", "is being connected", "has no answer yet", "doesn’t hold"
	names := &namesAnswers{}
	rig := pendingNameRig(t, names)
	for _, step := range []struct{ claim, update, want string }{
		{"", "", asking},
		{"account-required", "", approve},
		{"", "", approve}, // no answer leaves the live link
		{"unreachable", "", closed},
		{"", "", closed}, // and what the last answer said
		{"account-required", "", approve},
		{"unreachable", "", closed},
		{"reachability-busy", "", waits},
		{"certificates", "", waits},
		{"", "", waits},
		{"dns-busy", "", waits},
		{"granted", "", connecting},
		{"granted", "published", ""},
	} {
		names.claim, names.update = step.claim, step.update
		if step.want == "" {
			// Past the wait that follows a failed publication.
			rig.upd.Now = func() time.Time { return time.Now().Add(2 * time.Hour) }
		}
		_ = rig.upd.Choose(context.Background(), "alice", pendingServer)
		body, location := atBareAddress(t, rig.h, "/app/")
		if step.want == "" {
			if location != "https://"+pendingDomain+"/app/" {
				t.Errorf("the connected name: Location %q", location)
			}
			continue
		}
		for _, text := range []string{approve, closed, waits, connecting, asking, notHeld} {
			if strings.Contains(body, text) != (text == step.want) {
				t.Errorf("claim %q, update %q: page wants only %q, %q is wrong", step.claim, step.update, step.want, text)
			}
		}
	}

	if err := rig.upd.Store().Disconnect(); err != nil {
		t.Fatal(err)
	}
	if body, _ := atBareAddress(t, rig.h, "/app/"); !strings.Contains(body, notHeld) {
		t.Error("a disconnected name still redirects")
	}
}

// A name that belongs to someone else resolves at their server.
func TestANameSomeoneElseHoldsIsNeverARedirectTarget(t *testing.T) {
	rig := pendingNameRig(t, &namesAnswers{claim: "taken"})
	body, location := atBareAddress(t, rig.h, "/share/abc")
	if location != "" || !strings.Contains(body, "doesn’t hold") {
		t.Errorf("Location %q, page %q", location, body)
	}
}

// A restart reads the claim back from disk, and an approval link that has
// expired is no longer promised.
func TestTheAddressPageAfterARestart(t *testing.T) {
	rig := pendingNameRig(t, &namesAnswers{claim: "account-required"})
	reloaded, err := ddns.Load(rig.ddnsPath)
	if err != nil {
		t.Fatal(err)
	}
	upd := ddns.NewUpdater(reloaded, &ddns.Client{BaseURL: "http://127.0.0.1:1"}, nil)
	if got := upd.NameStatus(pendingDomain); got != ddns.NameNeedsApproval {
		t.Errorf("after a restart: %q", got)
	}
	upd.Now = func() time.Time { return time.Now().Add(time.Hour) }
	if got := upd.NameStatus(pendingDomain); got != ddns.NameAsking {
		t.Errorf("with an expired link: %q", got)
	}
}

// Moving a server that has a working domain to a free name keeps the
// redirect to the working one until the new name is published, and then goes
// to the new one, in the moment before the claim is confirmed too.
func TestAMoveToAFreeNameKeepsEveryRedirect(t *testing.T) {
	names := &namesAnswers{claim: "account-required"}
	srv := httptest.NewServer(names)
	t.Cleanup(srv.Close)
	for _, from := range []string{guardApp, "earlier.hyperdrop.link"} {
		t.Run(from, func(t *testing.T) {
			names.claim, names.update = "granted", "published"
			rig := newOldAddressRigWith(t, testBackend(t), srv.URL, Deployment{})
			rig.upd.Connected = rig.dom.Adopt
			if label, free := strings.CutSuffix(from, "."+ddns.Zone); free {
				if err := rig.upd.Choose(context.Background(), label, pendingServer); err != nil {
					t.Fatal(err)
				}
			} else {
				rig.move(t, from)
			}
			names.claim, names.update = "account-required", ""
			_ = rig.upd.Replace(context.Background(), "alice", pendingServer)
			if _, location := atBareAddress(t, rig.h, "/app/"); location != "https://"+from+"/app/" {
				t.Fatalf("while the new name waits: Location %q", location)
			}
			names.claim, names.update = "granted", "published"
			rig.upd.Connected = func(d string) error {
				if err := rig.dom.Adopt(d); err != nil {
					return err
				}
				if _, location := atBareAddress(t, rig.h, "/app/"); location != "https://"+pendingDomain+"/app/" {
					t.Errorf("adopted and not yet confirmed: Location %q", location)
				}
				return nil
			}
			if err := rig.upd.Replace(context.Background(), "alice", pendingServer); err != nil {
				t.Fatal(err)
			}
			if got := rig.dom.Current(); got != pendingDomain {
				t.Fatalf("the domain is %q", got)
			}
		})
	}
}

// A domain of the operator's own never shows the page.
func TestABareAddressRedirectsToAnOwnDomain(t *testing.T) {
	h := withDomain(t, "share.example.com")
	if _, location := atBareAddress(t, h, "/app/"); location != "https://share.example.com/app/" {
		t.Fatalf("Location %q", location)
	}
}
