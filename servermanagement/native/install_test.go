package native

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"hyperdrop/core/apibase"
	"hyperdrop/core/compatwindow"
	"hyperdrop/core/dnssetup"
	"hyperdrop/core/provision"
	"hyperdrop/core/serversig"
	"hyperdrop/servermanagement/flow"
	"hyperdrop/servermanagement/servers"
)

// world is a website serving one signed release and a new server that
// answers the post-install sign-in, the sign-out and the free-name claim.
type world struct {
	site    *httptest.Server
	server  *httptest.Server
	mu      sync.Mutex
	logins  []map[string]string
	logouts []string // the Authorization header of each sign-out
	bases   []string // the address each API client was made for
	loginFn func(body map[string]string) (int, string)
	ddnsFn  func(name string) (int, string)
	// health is the version /api/health reports; empty is the contract.
	health string
	// twoFactor is what /api/me reports; ddnsBodies records each claim body.
	twoFactor bool
	// meFails makes GET /api/me answer 500.
	meFails    bool
	ddnsBodies []map[string]any
	// ddnsState is what GET /api/ddns answers; empty is a server holding no
	// free name.
	ddnsState string
	// settings is what GET /api/server/settings answers; empty answers 404.
	settings string
	// settingsTokens is the Authorization header of each settings read.
	settingsTokens []string
}

// lastBase is the address the most recent API client was made for.
func (w *world) lastBase() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	if len(w.bases) == 0 {
		return ""
	}
	return w.bases[len(w.bases)-1]
}

func (w *world) loginBodies() []map[string]string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return append([]map[string]string(nil), w.logins...)
}

func newWorld(t *testing.T, version string) (*world, ed25519.PrivateKey) {
	t.Helper()
	_, k, _ := ed25519.GenerateKey(rand.Reader)
	raw := []byte("server " + version)
	var b bytes.Buffer
	zw := gzip.NewWriter(&b)
	zw.Write(raw)
	zw.Close()
	z := b.Bytes()
	sum := sha256.Sum256(z)
	sig, err := serversig.Sign(k, version, "amd64", raw)
	if err != nil {
		t.Fatal(err)
	}
	name := "hyperdrop-server-" + version + "-linux-amd64.gz"
	files := map[string][]byte{
		"releases.json": []byte(fmt.Sprintf(`{"releases":[{"version":%q,"minServerManagementBuild":9,"linux":{"amd64":{"length":%d,"sha256":%q}}}]}`, version, len(z), hex.EncodeToString(sum[:]))),
		name:            z,
		name + ".sig":   sig,
	}
	w := &world{}
	w.site = httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if f, ok := files[strings.TrimPrefix(r.URL.Path, "/")]; ok {
			rw.Write(f)
			return
		}
		http.NotFound(rw, r)
	}))
	w.server = httptest.NewTLSServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == "POST" && r.URL.Path == "/api/auth/login":
			var body map[string]string
			json.NewDecoder(r.Body).Decode(&body)
			w.mu.Lock()
			w.logins = append(w.logins, body)
			fn := w.loginFn
			w.mu.Unlock()
			code, out := 200, `{"token":"tok","user":{"username":"admin","role":"admin"}}`
			if fn != nil {
				code, out = fn(body)
			}
			rw.WriteHeader(code)
			rw.Write([]byte(out))
		case r.Method == "GET" && r.URL.Path == "/api/health":
			w.mu.Lock()
			v := w.health
			w.mu.Unlock()
			if v == "" {
				v = compatwindow.Contract
			}
			rw.Write([]byte(`{"status":"ok","version":"` + v + `","serverID":"sid"}`))
		case r.Method == "GET" && r.URL.Path == "/api/me":
			w.mu.Lock()
			tf, fails := w.twoFactor, w.meFails
			w.mu.Unlock()
			if fails {
				rw.WriteHeader(500)
				rw.Write([]byte(`{"error":"down"}`))
				return
			}
			fmt.Fprintf(rw, `{"username":"admin","role":"admin","twoFactorEnabled":%v}`, tf)
		case r.Method == "GET" && r.URL.Path == "/api/server/settings":
			w.mu.Lock()
			st := w.settings
			w.settingsTokens = append(w.settingsTokens, r.Header.Get("Authorization"))
			w.mu.Unlock()
			if st == "" {
				http.NotFound(rw, r)
				return
			}
			rw.Write([]byte(st))
		case r.Method == "DELETE" && r.URL.Path == "/api/auth/token":
			w.mu.Lock()
			w.logouts = append(w.logouts, r.Header.Get("Authorization"))
			w.mu.Unlock()
			rw.WriteHeader(204)
		case r.Method == "GET" && r.URL.Path == "/api/ddns":
			w.mu.Lock()
			st := w.ddnsState
			w.mu.Unlock()
			if st == "" {
				st = `{"configured":false,"name":"","fqdn":""}`
			}
			rw.Write([]byte(st))
		case r.Method == "PUT" && r.URL.Path == "/api/ddns":
			var body struct {
				Name string `json:"name"`
			}
			raw, _ := io.ReadAll(r.Body)
			json.Unmarshal(raw, &body)
			var all map[string]any
			json.Unmarshal(raw, &all)
			w.mu.Lock()
			w.ddnsBodies = append(w.ddnsBodies, all)
			w.mu.Unlock()
			code, out := w.ddnsFn(body.Name)
			rw.WriteHeader(code)
			rw.Write([]byte(out))
		default:
			http.NotFound(rw, r)
		}
	}))
	t.Cleanup(func() { w.site.Close(); w.server.Close() })
	return w, k
}

// actions installs through d and the world, signing in at the world's server
// whatever address the install names.
func (w *world) actions(t *testing.T, d *dialer, k ed25519.PrivateKey) *Actions {
	a := withDialer(t, d)
	a.Downloads.Base = w.site.URL + "/"
	a.Downloads.Keys = []string{serversig.PublicKey(k)}
	a.Downloads.HTTP = w.site.Client()
	a.LoginPause, a.CertWait, a.DNSWait = time.Millisecond, 10*time.Millisecond, 10*time.Millisecond
	a.Waiter = &dnssetup.Waiter{Interval: time.Millisecond, LookupNetIP: func(context.Context, string, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("203.0.113.9")}, nil
	}}
	a.Health = func(context.Context, string) (apibase.HealthInfo, error) {
		return apibase.HealthInfo{}, fmt.Errorf("no server yet")
	}
	a.serverURL = func(base string) string {
		w.mu.Lock()
		w.bases = append(w.bases, base)
		w.mu.Unlock()
		return w.server.URL
	}
	a.httpClient = w.server.Client()
	return a
}

func installForm() flow.InstallForm {
	return flow.InstallForm{ConnectForm: flow.ConnectForm{Host: "203.0.113.9", Port: 22, User: "root", Auth: "agent"},
		Domain: "share.example.com", AdminUser: "admin"}
}

func noQuestions(t *testing.T) func(flow.Question) flow.Answer {
	return func(q flow.Question) flow.Answer { t.Errorf("unexpected question %+v", q); return "cancel" }
}

func TestProvisionInstallsTheDownloadedServerAndSignsIn(t *testing.T) {
	w, k := newWorld(t, compatwindow.Contract)
	d := &dialer{s: &session{lines: []string{"HYPERDROP-STEP:1:preflight", "HYPERDROP-DONE"}}}
	a := w.actions(t, d, k)
	var events []flow.Event
	got, err := a.Provision(context.Background(), installForm(), func(e flow.Event) { events = append(events, e) }, noQuestions(t))
	if err != nil {
		t.Fatalf("Provision: %v", err)
	}
	if got.BaseURL != "https://share.example.com" || got.Username != "admin" || got.Token != "tok" || len(got.Password) < 20 {
		t.Fatalf("installed %+v", got)
	}
	logins := w.loginBodies()
	if len(logins) != 1 || logins[0]["password"] != got.Password || logins[0]["username"] != "admin" {
		t.Fatalf("signed in with %v, want the seeded password for admin", logins)
	}
	if len(d.s.uploads) == 0 {
		t.Fatal("nothing was uploaded to the box")
	}
	records := 0
	for _, e := range events {
		if e.Kind == "record" {
			records++
		}
	}
	if records != 2 {
		t.Fatalf("records announced = %d, want 2", records)
	}
}

// The form's audit log choice reaches the provisioner's environment on the
// box as stated: HYPERDROP_AUDIT_LOG=1 when on and HYPERDROP_AUDIT_LOG=0 when
// off, since a server left without a choice keeps the log.
func TestProvisionCarriesTheAuditLogChoice(t *testing.T) {
	for _, on := range []bool{true, false} {
		w, k := newWorld(t, compatwindow.Contract)
		d := &dialer{s: &session{lines: []string{"HYPERDROP-DONE"}}}
		f := installForm()
		f.AuditLog = on
		if _, err := w.actions(t, d, k).Provision(context.Background(), f, func(flow.Event) {}, noQuestions(t)); err != nil {
			t.Fatalf("Provision: %v", err)
		}
		run := string(d.s.uploads[provision.RemoteRunPath+".new"])
		want, other := "HYPERDROP_AUDIT_LOG=1", "HYPERDROP_AUDIT_LOG=0"
		if !on {
			want, other = other, want
		}
		if !strings.Contains(run, want) || strings.Contains(run, other) {
			t.Fatalf("AuditLog %v: the run wrapper %q does not name %s alone", on, run, want)
		}
	}
}

// Provision reports the audit log's switch as the installed server has it,
// read with the run's sign-in, whatever the install chose: a box that already
// had an administrator keeps its own. A server whose settings do not answer
// reports nothing.
func TestProvisionReportsTheAuditLogTheServerHas(t *testing.T) {
	for _, c := range []struct {
		name     string
		chose    bool
		settings string
		want     string
	}{
		{"on as chosen", true, `{"autoUpdate":false,"auditLog":true}`, "on"},
		{"off as chosen", false, `{"autoUpdate":false}`, "off"},
		{"kept off over an on choice", true, `{"autoUpdate":false}`, "off"},
		{"kept on over an off choice", false, `{"autoUpdate":false,"auditLog":true}`, "on"},
		{"no answer", true, "", "unknown"},
	} {
		t.Run(c.name, func(t *testing.T) {
			w, k := newWorld(t, compatwindow.Contract)
			w.settings = c.settings
			d := &dialer{s: &session{lines: []string{"HYPERDROP-DONE"}}}
			f := installForm()
			f.AuditLog = c.chose
			got, err := w.actions(t, d, k).Provision(context.Background(), f, func(flow.Event) {}, noQuestions(t))
			if err != nil {
				t.Fatalf("Provision: %v", err)
			}
			state := "unknown"
			if got.AuditLog != nil {
				state = map[bool]string{true: "on", false: "off"}[*got.AuditLog]
			}
			if state != c.want {
				t.Fatalf("AuditLog reads %s, want %s", state, c.want)
			}
			w.mu.Lock()
			defer w.mu.Unlock()
			if len(w.settingsTokens) != 1 || w.settingsTokens[0] != "Bearer tok" {
				t.Fatalf("the settings were read with %q, want the run's sign-in once", w.settingsTokens)
			}
		})
	}
}

// Provision notes the admin password it seeds before it dials, and the
// session token once it signs in, on the context's secret note, so a job
// hides both from its public state from then on.
func TestProvisionNotesTheAdminPasswordAndTheToken(t *testing.T) {
	w, k := newWorld(t, compatwindow.Contract)
	d := &dialer{s: &session{lines: []string{"HYPERDROP-DONE"}}}
	a := w.actions(t, d, k)
	var notes []string
	dialsAtFirstNote := -1
	ctx := flow.WithSecretNote(context.Background(), func(s string) {
		if dialsAtFirstNote < 0 {
			dialsAtFirstNote = len(d.dials)
		}
		notes = append(notes, s)
	})
	got, err := a.Provision(ctx, installForm(), func(flow.Event) {}, noQuestions(t))
	if err != nil {
		t.Fatalf("Provision: %v", err)
	}
	if !slices.Contains(notes, got.Password) || !slices.Contains(notes, got.Token) || got.Password != runPassword(t, d.s) {
		t.Fatalf("noted %v; installed %+v", notes, got)
	}
	if dialsAtFirstNote != 0 {
		t.Fatalf("the first note came after %d dials", dialsAtFirstNote)
	}
}

func TestProvisionReportsTheInstalledServersIdentity(t *testing.T) {
	w, k := newWorld(t, compatwindow.Contract)
	d := &dialer{s: &session{lines: []string{"HYPERDROP-DONE"}}}
	a := w.actions(t, d, k)
	a.Health = func(_ context.Context, u string) (apibase.HealthInfo, error) {
		if u == "https://203.0.113.9" {
			return apibase.HealthInfo{Version: compatwindow.Contract, ServerID: "abc123"}, nil
		}
		return apibase.HealthInfo{}, fmt.Errorf("no server yet")
	}
	got, err := a.Provision(context.Background(), installForm(), func(flow.Event) {}, noQuestions(t))
	if err != nil || got.ServerID != "abc123" || got.Version != compatwindow.Contract {
		t.Fatalf("installed %+v, %v", got, err)
	}
}

func TestProvisionFailsBeforeDialingWhenTheManifestIsUnreachable(t *testing.T) {
	w, k := newWorld(t, compatwindow.Contract)
	d := &dialer{s: &session{}}
	a := w.actions(t, d, k)
	a.Downloads.Base = "http://127.0.0.1:1/"
	_, err := a.Provision(context.Background(), installForm(), func(flow.Event) {}, noQuestions(t))
	if err == nil || !strings.Contains(err.Error(), "server releases") || len(d.dials) != 0 {
		t.Fatalf("err %v, dials %v", err, d.dials)
	}
}

func TestProvisionRefusesWithoutADomainBeforeDialing(t *testing.T) {
	w, k := newWorld(t, compatwindow.Contract)
	d := &dialer{s: &session{}}
	f := installForm()
	f.Domain = ""
	_, err := w.actions(t, d, k).Provision(context.Background(), f, func(flow.Event) {}, noQuestions(t))
	var ce *flow.CodedError
	if !errorsAs(err, &ce) || ce.Code != "no-domain" || len(d.dials) != 0 {
		t.Fatalf("err %#v dials %v", err, d.dials)
	}
}

func TestProvisionRefusesAHostNameBeforeDialing(t *testing.T) {
	w, k := newWorld(t, compatwindow.Contract)
	d := &dialer{s: &session{}}
	f := installForm()
	f.Host = "box.example.com"
	var events []flow.Event
	_, err := w.actions(t, d, k).Provision(context.Background(), f, func(e flow.Event) { events = append(events, e) }, noQuestions(t))
	var ce *flow.CodedError
	if !errorsAs(err, &ce) || ce.Code != "no-public-address" || len(d.dials) != 0 || len(events) != 0 {
		t.Fatalf("err %#v dials %v events %v", err, d.dials, events)
	}
}

func TestProvisionRefusesToDowngradeARunningServer(t *testing.T) {
	w, k := newWorld(t, compatwindow.Contract)
	d := &dialer{s: &session{}}
	a := w.actions(t, d, k)
	a.Health = func(context.Context, string) (apibase.HealthInfo, error) {
		return apibase.HealthInfo{Version: newerRelease()}, nil
	}
	_, err := a.Provision(context.Background(), installForm(), func(flow.Event) {}, noQuestions(t))
	var ce *flow.CodedError
	if !errorsAs(err, &ce) || ce.Code != "server-newer" || len(d.dials) != 0 {
		t.Fatalf("err %#v dials %v", err, d.dials)
	}
}

// The downgrade guard reads the installed server's version over SSH, so a box
// whose HTTPS does not answer (a stopped service, an expired certificate, a
// blocked port) is still never moved backwards; nothing is staged on it.
func TestProvisionRefusesToReplaceANewerServerItFindsOverSSH(t *testing.T) {
	w, k := newWorld(t, compatwindow.Contract)
	s := &session{probe: []string{"x86_64", provision.VersionMarker + newerRelease()}, lines: []string{"HYPERDROP-DONE"}}
	a := w.actions(t, &dialer{s: s}, k)
	_, err := a.Provision(context.Background(), installForm(), func(flow.Event) {}, noQuestions(t))
	var ce *flow.CodedError
	if !errorsAs(err, &ce) || ce.Code != "server-newer" || !strings.Contains(ce.Message, newerRelease()) {
		t.Fatalf("err %#v", err)
	}
	if len(s.uploads) != 0 || slices.ContainsFunc(s.cmds, func(c string) bool { return strings.Contains(c, "UNSAFE") }) {
		t.Fatalf("the box was touched after the refusal: cmds %v uploads %d", s.cmds, len(s.uploads))
	}
}

// An installed server whose version cannot be read is refused rather than
// replaced blind, with a sentence that says how to go on.
func TestProvisionRefusesAnInstalledServerWhoseVersionCannotBeRead(t *testing.T) {
	for _, printed := range []string{"", "listening on :443", "4.3"} {
		t.Run(printed, func(t *testing.T) {
			w, k := newWorld(t, compatwindow.Contract)
			s := &session{probe: []string{"x86_64", provision.VersionMarker + printed}, lines: []string{"HYPERDROP-DONE"}}
			a := w.actions(t, &dialer{s: s}, k)
			_, err := a.Provision(context.Background(), installForm(), func(flow.Event) {}, noQuestions(t))
			var ce *flow.CodedError
			if !errorsAs(err, &ce) || ce.Code != "version-unknown" || !strings.Contains(ce.Message, "remove HyperDrop from this server") {
				t.Fatalf("err %#v", err)
			}
			if len(s.uploads) != 0 {
				t.Fatalf("%d files were uploaded after the refusal", len(s.uploads))
			}
		})
	}
}

// The version-unknown recovery finishes in one pass: once HyperDrop is
// removed with its shares kept, the box holds the data and no server
// binary, and the next install asks the admin-exists question instead of
// seeding a password the kept admin does not use; a reset then names the
// account the install signs in as, and that sign-in uses the new password.
func TestInstallingOntoKeptDataAsksAboutTheAdminOnce(t *testing.T) {
	for _, adminUser := range []string{"carol", ""} {
		t.Run("admin "+adminUser, func(t *testing.T) {
			w, k := newWorld(t, compatwindow.Contract)
			s := &session{probe: []string{"x86_64", provision.VersionMarker + ""}, lines: []string{"HYPERDROP-DONE"}}
			a := w.actions(t, &dialer{s: s}, k)
			f := installForm()
			f.AdminUser = adminUser
			_, err := a.Provision(context.Background(), f, func(flow.Event) {}, noQuestions(t))
			var ce *flow.CodedError
			if !errorsAs(err, &ce) || ce.Code != "version-unknown" || !strings.Contains(ce.Message, "set a new admin password") {
				t.Fatalf("err %#v", err)
			}
			if err := a.Uninstall(context.Background(), f.ConnectForm, false, func(flow.Event) {}); err != nil {
				t.Fatal(err)
			}
			s.probe = []string{"x86_64", provision.DataMarker}
			asked := 0
			got, err := a.Provision(context.Background(), f, func(flow.Event) {}, func(q flow.Question) flow.Answer {
				asked++
				if q.Kind != "admin-exists" || len(q.Admins) != 0 {
					t.Errorf("question %+v", q)
				}
				return "reset"
			})
			if err != nil || asked != 1 {
				t.Fatalf("installed %+v, %v after %d questions", got, err, asked)
			}
			want := adminUser
			if want == "" {
				want = provision.DefaultAdminUser
			}
			run := string(s.uploads[provision.RemoteRunPath+".new"])
			if !strings.Contains(run, "HYPERDROP_RESET_ADMIN=1") || !strings.Contains(run, "HYPERDROP_ADMIN_USER='"+want+"'") {
				t.Fatalf("run %q", run)
			}
			logins := w.loginBodies()
			if len(logins) != 1 || logins[0]["username"] != want || logins[0]["password"] != got.Password {
				t.Fatalf("installed %+v, signed in with %v", got, logins)
			}
		})
	}
}

// An installed server at the release's version or older is replaced; a fresh
// box, with no server binary, is installed onto.
func TestProvisionReplacesAnOlderOrEqualServer(t *testing.T) {
	for _, installed := range []string{"0.9.0", compatwindow.Contract} {
		t.Run(installed, func(t *testing.T) {
			w, k := newWorld(t, compatwindow.Contract)
			s := &session{probe: []string{"x86_64", provision.VersionMarker + installed}, lines: []string{"HYPERDROP-DONE"}}
			a := w.actions(t, &dialer{s: s}, k)
			if _, err := a.Provision(context.Background(), installForm(), func(flow.Event) {}, noQuestions(t)); err != nil {
				t.Fatalf("Provision: %v", err)
			}
			if len(s.uploads) == 0 {
				t.Fatal("nothing was uploaded")
			}
		})
	}
}

func TestProvisionAsksForACodeWhenTheAdminHasTwoFactor(t *testing.T) {
	w, k := newWorld(t, compatwindow.Contract)
	w.loginFn = func(body map[string]string) (int, string) {
		if body["totp"] == "" {
			return 401, `{"error":"code required","code":"totp-required"}`
		}
		return 200, `{"token":"tok","user":{"username":"admin","role":"admin"}}`
	}
	d := &dialer{s: &session{lines: []string{"HYPERDROP-DONE"}}}
	var asked []flow.Question
	f := installForm()
	f.AdminUser = "carol"
	got, err := w.actions(t, d, k).Provision(context.Background(), f, func(flow.Event) {},
		func(q flow.Question) flow.Answer { asked = append(asked, q); return "code:123456" })
	if err != nil || got.Token != "tok" {
		t.Fatalf("got %+v, %v", got, err)
	}
	logins := w.loginBodies()
	if len(asked) != 1 || asked[0].Kind != "totp" || asked[0].Account != "carol" || len(logins) != 2 || logins[1]["totp"] != "123456" {
		t.Fatalf("asked %+v logins %v", asked, logins)
	}
}

func TestAFreeNameInstallSignsInAtTheAddress(t *testing.T) {
	w, k := newWorld(t, compatwindow.Contract)
	d := &dialer{s: &session{lines: []string{"HYPERDROP-DONE"}}}
	f := installForm()
	f.Domain, f.FreeName = "myname.hyperdrop.link", true
	got, err := w.actions(t, d, k).Provision(context.Background(), f, func(flow.Event) {}, noQuestions(t))
	if err != nil || got.BaseURL != "https://203.0.113.9" {
		t.Fatalf("got %+v, %v", got, err)
	}
}

func TestSignOutRevokesTheSession(t *testing.T) {
	w, k := newWorld(t, compatwindow.Contract)
	a := w.actions(t, &dialer{}, k)
	in, err := a.SignIn(context.Background(), "https://nas.example.com", "admin", "pw")
	if err != nil || in.Token != "tok" || in.Password != "pw" || in.BaseURL != "https://nas.example.com" || in.APIBase != "https://nas.example.com" {
		t.Fatalf("SignIn = %+v, %v", in, err)
	}
	if err := a.SignOut(context.Background(), in); err != nil {
		t.Fatal(err)
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if len(w.logouts) != 1 || w.logouts[0] != "Bearer tok" {
		t.Fatalf("logouts %v, want one carrying the run's token", w.logouts)
	}
}

func TestClaimNameReportsATakenNameAndAPendingApproval(t *testing.T) {
	w, k := newWorld(t, compatwindow.Contract)
	a := w.actions(t, &dialer{}, k)
	in := flow.Installed{BaseURL: "https://203.0.113.9", Token: "tok"}
	w.ddnsFn = func(string) (int, string) { return 409, `{"error":"ddns: that name is taken: held"}` }
	if c, err := a.ClaimName(context.Background(), "myname", in, ""); err != nil || !c.Taken {
		t.Fatalf("taken claim = %+v, %v", c, err)
	}
	if got := w.lastBase(); got != "https://203.0.113.9" {
		t.Fatalf("claimed at %q, want BaseURL when no APIBase is set", got)
	}
	w.ddnsFn = func(name string) (int, string) {
		return 202, `{"configured":false,"fqdn":"` + name + `.hyperdrop.link","enrollment":{"approvalURL":"https://approve/x","expiresAt":1900000000}}`
	}
	c, err := a.ClaimName(context.Background(), "myname", in, "")
	if err != nil || c.Taken || c.FQDN != "myname.hyperdrop.link" || c.ApprovalURL != "https://approve/x" || c.ApprovalExpires.Unix() != 1900000000 {
		t.Fatalf("pending claim = %+v, %v", c, err)
	}
}

func TestAPendingInstallSignsOutAtTheAddressItSignedInAt(t *testing.T) {
	w, k := newWorld(t, compatwindow.Contract)
	d := &dialer{s: &session{lines: []string{"HYPERDROP-DONE"}}}
	a := w.actions(t, d, k)
	got, err := a.Provision(context.Background(), installForm(), func(flow.Event) {}, noQuestions(t))
	if err != nil || !got.DNSPending || got.BaseURL != "https://share.example.com" || got.APIBase != "https://203.0.113.9" {
		t.Fatalf("installed %+v, %v", got, err)
	}
	if err := a.SignOut(context.Background(), got); err != nil {
		t.Fatal(err)
	}
	if b := w.lastBase(); b != "https://203.0.113.9" {
		t.Fatalf("signed out at %q, want the address the install signed in at", b)
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if len(w.logouts) != 1 {
		t.Fatalf("logouts %v", w.logouts)
	}
}

func TestClaimNameTalksToTheSignInAddress(t *testing.T) {
	w, k := newWorld(t, compatwindow.Contract)
	a := w.actions(t, &dialer{}, k)
	w.ddnsFn = func(name string) (int, string) {
		return 200, `{"configured":true,"fqdn":"` + name + `.hyperdrop.link"}`
	}
	in := flow.Installed{BaseURL: "https://myname.hyperdrop.link", APIBase: "https://203.0.113.9", Token: "tok"}
	c, err := a.ClaimName(context.Background(), "myname", in, "")
	if err != nil || !c.Configured {
		t.Fatalf("claim = %+v, %v", c, err)
	}
	if b := w.lastBase(); b != "https://203.0.113.9" {
		t.Fatalf("claimed at %q, want APIBase", b)
	}
}

func errorsAs(err error, target **flow.CodedError) bool { return errors.As(err, target) }

// runPassword is the admin password the run wrapper uploaded to the box.
func runPassword(t *testing.T, s *session) string {
	t.Helper()
	run := string(s.uploads[provision.RemoteRunPath+".new"])
	_, after, ok := strings.Cut(run, "HYPERDROP_ADMIN_PASSWORD='")
	if !ok {
		t.Fatalf("no admin password in the run wrapper %q", run)
	}
	pw, _, _ := strings.Cut(after, "'")
	return pw
}

// Keeping the domain the box serves hands back that domain, and the wait for
// DNS and the certificate is for it, not for the one typed.
func TestKeepingTheCurrentDomainHandsBackTheDomainTheServerServes(t *testing.T) {
	w, k := newWorld(t, compatwindow.Contract)
	d := &dialer{s: &session{probe: []string{"x86_64", provision.AdminMarker + "admin", provision.DomainMarker + "old.example.com"},
		lines: []string{"HYPERDROP-DONE"}}}
	a := w.actions(t, d, k)
	var mu sync.Mutex
	var looked, probed []string
	a.Waiter.LookupNetIP = func(_ context.Context, _, host string) ([]netip.Addr, error) {
		mu.Lock()
		looked = append(looked, host)
		mu.Unlock()
		return []netip.Addr{netip.MustParseAddr("203.0.113.9")}, nil
	}
	a.Health = func(_ context.Context, u string) (apibase.HealthInfo, error) {
		mu.Lock()
		probed = append(probed, u)
		mu.Unlock()
		return apibase.HealthInfo{}, fmt.Errorf("not yet")
	}
	f := installForm()
	f.Domain = "new.example.com"
	var records []string
	got, err := a.Provision(context.Background(), f, func(e flow.Event) {
		if e.Kind == "record" {
			records = append(records, e.Record.Host)
		}
	}, func(q flow.Question) flow.Answer {
		if q.Kind != "admin-exists" || !q.DomainChanging || q.CurrentDomain != "old.example.com" {
			t.Errorf("question %+v", q)
		}
		return "reset-keep-domain"
	})
	if err != nil || got.BaseURL != "https://old.example.com" {
		t.Fatalf("installed %+v, %v", got, err)
	}
	mu.Lock()
	defer mu.Unlock()
	for _, h := range append(looked, probed...) {
		if strings.Contains(h, "new.example.com") {
			t.Fatalf("waited on the typed domain: lookups %v, probes %v", looked, probed)
		}
	}
	if !slices.Contains(looked, "old.example.com") || !slices.Contains(probed, "https://old.example.com") {
		t.Fatalf("lookups %v, probes %v, want the kept domain", looked, probed)
	}
	if len(records) != 2 {
		t.Fatalf("records announced %v, want the two announced before the install and no more", records)
	}
}

// Keeping the domain on a free-name install marks the install KeptDomain, so
// the flow claims nothing: the box already serves an address, and the free
// name typed on the domain screen was never installed.
func TestKeepingTheDomainOnAFreeNameInstallSkipsTheClaim(t *testing.T) {
	w, k := newWorld(t, compatwindow.Contract)
	d := &dialer{s: &session{probe: []string{"x86_64", provision.AdminMarker + "admin", provision.DomainMarker + "old.example.com"},
		lines: []string{"HYPERDROP-DONE"}}}
	a := w.actions(t, d, k)
	f := installForm()
	f.Domain, f.FreeName = "myname.hyperdrop.link", true
	got, err := a.Provision(context.Background(), f, func(flow.Event) {}, func(q flow.Question) flow.Answer {
		return "reset-keep-domain"
	})
	if err != nil || !got.KeptDomain || got.BaseURL != "https://old.example.com" {
		t.Fatalf("installed %+v, %v", got, err)
	}
}

func TestSignInRefusesAnIncompatibleServerBeforeSendingThePassword(t *testing.T) {
	w, k := newWorld(t, compatwindow.Contract)
	a := w.actions(t, &dialer{}, k)
	w.health = "5.0.0"
	_, err := a.SignIn(context.Background(), "https://nas.example.com", "admin", "pw")
	var ce *flow.CodedError
	wantMessage := "this server runs a newer HyperDrop than this Server Management knows: update HyperDrop Server Management (https://gethyperdrop.com/downloads/server-management/) and try again"
	if !errorsAs(err, &ce) || ce.Code != "client-outdated" || ce.Message != wantMessage || len(w.loginBodies()) != 0 {
		t.Fatalf("err %#v, logins %v", err, w.loginBodies())
	}
	w.health = samePatchRelease()
	if _, err := a.SignIn(context.Background(), "https://nas.example.com", "admin", "pw"); err != nil || len(w.loginBodies()) != 1 {
		t.Fatalf("a compatible server: err %v, logins %v", err, w.loginBodies())
	}
}

func TestTheDowngradeGuardProbesTheBoxByItsAddress(t *testing.T) {
	w, k := newWorld(t, compatwindow.Contract)
	d := &dialer{s: &session{}}
	a := w.actions(t, d, k)
	var asked []string
	a.Health = func(_ context.Context, u string) (apibase.HealthInfo, error) {
		asked = append(asked, u)
		return apibase.HealthInfo{Version: newerRelease()}, nil
	}
	_, err := a.Provision(context.Background(), installForm(), func(flow.Event) {}, noQuestions(t))
	var ce *flow.CodedError
	if !errorsAs(err, &ce) || ce.Code != "server-newer" || len(d.dials) != 0 {
		t.Fatalf("err %#v dials %v", err, d.dials)
	}
	if len(asked) != 1 || asked[0] != "https://203.0.113.9" {
		t.Fatalf("probed %v, want the box's address", asked)
	}
}

func TestADowngradeProbeThatHangsIsAbandoned(t *testing.T) {
	w, k := newWorld(t, compatwindow.Contract)
	d := &dialer{s: &session{lines: []string{"HYPERDROP-DONE"}}}
	a := w.actions(t, d, k)
	a.ProbeWait = 20 * time.Millisecond
	hang := make(chan struct{})
	defer close(hang)
	a.Health = func(_ context.Context, u string) (apibase.HealthInfo, error) {
		if u == "https://203.0.113.9" {
			<-hang // ignores its context, like a stalled connection
		}
		return apibase.HealthInfo{}, fmt.Errorf("no server yet")
	}
	done := make(chan error, 1)
	go func() {
		_, err := a.Provision(context.Background(), installForm(), func(flow.Event) {}, noQuestions(t))
		done <- err
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Provision: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the install waited on a probe that hangs")
	}
}

// A retry after a run that failed on the box reuses the password it seeded,
// since the box may still be running with it; a signed-in install ends that.
func TestARetriedInstallReusesThePasswordOfTheRunOnTheBox(t *testing.T) {
	w, k := newWorld(t, compatwindow.Contract)
	s := &session{lines: []string{"HYPERDROP-FAIL:health"}, exit: 1}
	d := &dialer{s: s}
	a := w.actions(t, d, k)
	if _, err := a.Provision(context.Background(), installForm(), func(flow.Event) {}, noQuestions(t)); err == nil {
		t.Fatal("the failing run succeeded")
	}
	first := runPassword(t, s)
	s.lines, s.exit = []string{"HYPERDROP-DONE"}, 0
	got, err := a.Provision(context.Background(), installForm(), func(flow.Event) {}, noQuestions(t))
	if err != nil || runPassword(t, s) != first || got.Password != first {
		t.Fatalf("the retry seeded %q (installed %+v, %v), want %q", runPassword(t, s), got, err, first)
	}
	if _, err := a.Provision(context.Background(), installForm(), func(flow.Event) {}, noQuestions(t)); err != nil {
		t.Fatal(err)
	}
	if runPassword(t, s) == first {
		t.Fatal("an install after a signed-in one reused its password")
	}
	other := installForm()
	other.Host = "203.0.113.10"
	s.lines, s.exit = []string{"HYPERDROP-FAIL:health"}, 1
	a.Provision(context.Background(), installForm(), func(flow.Event) {}, noQuestions(t))
	kept := runPassword(t, s)
	s.lines, s.exit = []string{"HYPERDROP-DONE"}, 0
	a.Provision(context.Background(), other, func(flow.Event) {}, noQuestions(t))
	if runPassword(t, s) == kept {
		t.Fatal("another box was seeded with this box's pending password")
	}
}

// The install succeeded and only the sign-in keeps failing: the sign-in is
// retried for the certificate's whole wait, then the password comes back
// with a coded error rather than being lost.
func TestAnInstallWhoseSignInKeepsFailingHandsBackThePassword(t *testing.T) {
	w, k := newWorld(t, compatwindow.Contract)
	w.loginFn = func(map[string]string) (int, string) { return 502, "bad gateway" }
	s := &session{lines: []string{"HYPERDROP-DONE"}}
	a := w.actions(t, &dialer{s: s}, k)
	a.CertWait = 300 * time.Millisecond
	got, err := a.Provision(context.Background(), installForm(), func(flow.Event) {}, noQuestions(t))
	var ce *flow.CodedError
	if !errorsAs(err, &ce) || ce.Code != "signin-failed" || !strings.Contains(ce.Message, "installed") {
		t.Fatalf("err %#v", err)
	}
	if got.Password == "" || got.Password != runPassword(t, s) || got.Token != "" || got.BaseURL != "https://share.example.com" || got.Username != "admin" {
		t.Fatalf("installed %+v", got)
	}
	if n := len(w.loginBodies()); n <= 6 {
		t.Fatalf("signed in %d times, want retries across the certificate's wait", n)
	}
}

// A free-name install whose sign-in fails leaves the name unclaimed, since
// the claim needs the sign-in that never happened: the error says so.
func TestAFreeNameInstallWhoseSignInFailsSaysTheNameIsUnclaimed(t *testing.T) {
	w, k := newWorld(t, compatwindow.Contract)
	w.loginFn = func(map[string]string) (int, string) { return 502, "bad gateway" }
	s := &session{lines: []string{"HYPERDROP-DONE"}}
	a := w.actions(t, &dialer{s: s}, k)
	a.CertWait = 300 * time.Millisecond
	f := installForm()
	f.Domain, f.FreeName = "myname.hyperdrop.link", true
	_, err := a.Provision(context.Background(), f, func(flow.Event) {}, noQuestions(t))
	var ce *flow.CodedError
	if !errorsAs(err, &ce) || ce.Code != "signin-failed" ||
		!strings.Contains(ce.Message, "The free name myname.hyperdrop.link is not claimed yet") {
		t.Fatalf("err %#v", err)
	}
}

func TestADevelopmentBinaryMustCarryAValidSignature(t *testing.T) {
	w, k := newWorld(t, compatwindow.Contract)
	path := filepath.Join(t.TempDir(), "server.gz")
	raw := []byte("server dev")
	var b bytes.Buffer
	zw := gzip.NewWriter(&b)
	zw.Write(raw)
	zw.Close()
	os.WriteFile(path, b.Bytes(), 0o600)
	run := func() (*session, []string, error) {
		s := &session{lines: []string{"HYPERDROP-DONE"}}
		a := w.actions(t, &dialer{s: s}, k)
		a.Getenv = func(key string) string {
			if key == "HYPERDROP_SERVER_BIN_AMD64" {
				return path
			}
			return ""
		}
		var out []string
		_, err := a.Provision(context.Background(), installForm(), func(e flow.Event) {
			if e.Kind == "output" {
				out = append(out, e.Line)
			}
		}, noQuestions(t))
		return s, out, err
	}
	// No signature beside it.
	s, _, err := run()
	if err == nil || !strings.Contains(err.Error(), "HYPERDROP_SERVER_BIN_AMD64") {
		t.Fatalf("an unsigned override: %v", err)
	}
	if _, ok := s.uploads[provision.RemoteBinaryPath+".new"]; ok {
		t.Fatal("an unsigned override was uploaded")
	}
	// Signed by a key this Server Management does not trust.
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	sig, err := serversig.Sign(other, compatwindow.Contract, "amd64", raw)
	if err != nil {
		t.Fatal(err)
	}
	os.WriteFile(path+".sig", sig, 0o600)
	if _, _, err := run(); err == nil || !strings.Contains(err.Error(), "HYPERDROP_SERVER_BIN_AMD64") || !strings.Contains(err.Error(), "release key") {
		t.Fatalf("an override signed by another key: %v", err)
	}
	// Signed with the release key, as a version other than the release's.
	for _, v := range []string{"0.9.0", newerRelease()} {
		if sig, err = serversig.Sign(k, v, "amd64", raw); err != nil {
			t.Fatal(err)
		}
		os.WriteFile(path+".sig", sig, 0o600)
		s, _, err := run()
		if err == nil || !strings.Contains(err.Error(), "HYPERDROP_SERVER_BIN_AMD64") || !strings.Contains(err.Error(), v) {
			t.Fatalf("an override signed as %s: %v", v, err)
		}
		if _, ok := s.uploads[provision.RemoteBinaryPath+".new"]; ok {
			t.Fatalf("an override signed as %s was uploaded", v)
		}
	}
	// Signed with the release key, as the release's version.
	if sig, err = serversig.Sign(k, compatwindow.Contract, "amd64", raw); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(path+".sig", sig, 0o600)
	s, out, err := run()
	if err != nil {
		t.Fatalf("a signed override: %v", err)
	}
	if !bytes.Equal(s.uploads[provision.RemoteBinaryPath+".new"], b.Bytes()) {
		t.Fatal("the signed override was not what was uploaded")
	}
	if !slices.ContainsFunc(out, func(l string) bool { return strings.Contains(l, path) }) {
		t.Fatalf("output %v does not name %s", out, path)
	}
}

// A claim is taken only when the server relays the names service's refusal
// of the name, never because some other refusal's words say "taken".
func TestAClaimIsTakenOnlyByItsCode(t *testing.T) {
	w, k := newWorld(t, compatwindow.Contract)
	a := w.actions(t, &dialer{}, k)
	in := flow.Installed{BaseURL: "https://203.0.113.9", Token: "tok"}
	for _, c := range []struct {
		status int
		body   string
		taken  bool
	}{
		{409, `{"error":"ddns: that name is taken: held"}`, true},
		{409, `{"error":"taken","code":"taken"}`, true},
		{409, `{"error":"this server's name cannot be taken back","code":"name-permanent"}`, false},
		{502, `{"error":"the names service has taken too long"}`, false},
	} {
		w.ddnsFn = func(string) (int, string) { return c.status, c.body }
		got, err := a.ClaimName(context.Background(), "myname", in, "")
		if got.Taken != c.taken || (!c.taken && err == nil) {
			t.Errorf("%d %s: claim %+v, %v", c.status, c.body, got, err)
		}
	}
}

// Server Management has no --public-address flag, so a private address is
// refused with what to do in the wizard.
func TestAPrivateAddressIsRefusedInTheWizardsWords(t *testing.T) {
	w, k := newWorld(t, compatwindow.Contract)
	d := &dialer{s: &session{}}
	f := installForm()
	f.Host = "192.168.1.50"
	_, err := w.actions(t, d, k).Provision(context.Background(), f, func(flow.Event) {}, noQuestions(t))
	var ce *flow.CodedError
	if !errorsAs(err, &ce) || ce.Code != "no-public-address" || strings.Contains(ce.Message, "--") ||
		!strings.Contains(ce.Message, "public IPv4 address") || len(d.dials) != 0 {
		t.Fatalf("err %#v dials %v", err, d.dials)
	}
}

// A successful install leaves one installed row naming the server's
// identity, and the server list on disk carries no secret.
func TestProvisionRecordsAnInstalledRowWithNoSecret(t *testing.T) {
	w, k := newWorld(t, compatwindow.Contract)
	d := &dialer{s: &session{lines: []string{"HYPERDROP-DONE"}}}
	a := w.actions(t, d, k)
	a.Health = func(_ context.Context, u string) (apibase.HealthInfo, error) {
		if u == "https://203.0.113.9" {
			return apibase.HealthInfo{Version: compatwindow.Contract, ServerID: "abc123"}, nil
		}
		return apibase.HealthInfo{}, fmt.Errorf("no server yet")
	}
	got, err := a.Provision(context.Background(), installForm(), func(flow.Event) {}, noQuestions(t))
	if err != nil {
		t.Fatal(err)
	}
	rows, err := a.Servers.Load()
	if err != nil || len(rows) != 1 {
		t.Fatalf("rows %+v, %v", rows, err)
	}
	row := rows[0]
	if row.State != "installed" || row.ServerID != "abc123" || row.Version != compatwindow.Contract ||
		row.Host != "203.0.113.9" || row.Port != 22 || row.User != "root" || row.Auth != "agent" ||
		row.Domain != "share.example.com" || row.AdminUser != "admin" || row.Since.IsZero() {
		t.Fatalf("row %+v", row)
	}
	data, err := os.ReadFile(a.Servers.Path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), got.Password) {
		t.Fatal("the server list holds the admin password")
	}
}

// An install that fails on the box after the provisioner starts leaves the
// row Provision recorded before dialing, in state "unknown" rather than
// nothing at all.
func TestAnInstallThatFailsAfterTheProvisionerStartsLeavesAnUnknownRow(t *testing.T) {
	w, k := newWorld(t, compatwindow.Contract)
	s := &session{lines: []string{"HYPERDROP-FAIL:health"}, exit: 1}
	d := &dialer{s: s}
	a := w.actions(t, d, k)
	if _, err := a.Provision(context.Background(), installForm(), func(flow.Event) {}, noQuestions(t)); err == nil {
		t.Fatal("the failing run succeeded")
	}
	rows, err := a.Servers.Load()
	if err != nil || len(rows) != 1 {
		t.Fatalf("rows %+v, %v", rows, err)
	}
	row := rows[0]
	if row.State != "unknown" || row.Host != "203.0.113.9" || row.Domain != "share.example.com" ||
		row.AdminUser != "admin" || row.ServerID != "" || row.Version != "" {
		t.Fatalf("row %+v", row)
	}
}

// A retry that then succeeds updates the same row rather than adding a
// second one for the same box.
func TestARetriedInstallUpdatesTheSameRowToInstalled(t *testing.T) {
	w, k := newWorld(t, compatwindow.Contract)
	s := &session{lines: []string{"HYPERDROP-FAIL:health"}, exit: 1}
	d := &dialer{s: s}
	a := w.actions(t, d, k)
	a.Provision(context.Background(), installForm(), func(flow.Event) {}, noQuestions(t))
	s.lines, s.exit = []string{"HYPERDROP-DONE"}, 0
	if _, err := a.Provision(context.Background(), installForm(), func(flow.Event) {}, noQuestions(t)); err != nil {
		t.Fatal(err)
	}
	rows, err := a.Servers.Load()
	if err != nil || len(rows) != 1 || rows[0].State != "installed" {
		t.Fatalf("rows %+v, %v", rows, err)
	}
}

// A host key the form pinned is recorded on the installed row when nothing
// else was learned during the run.
func TestProvisionRecordsThePinnedHostKey(t *testing.T) {
	w, k := newWorld(t, compatwindow.Contract)
	d := &dialer{s: &session{lines: []string{"HYPERDROP-DONE"}}}
	a := w.actions(t, d, k)
	f := installForm()
	f.HostKey = "SHA256:pinned"
	if _, err := a.Provision(context.Background(), f, func(flow.Event) {}, noQuestions(t)); err != nil {
		t.Fatal(err)
	}
	rows, err := a.Servers.Load()
	if err != nil || len(rows) != 1 || rows[0].HostKey != "SHA256:pinned" {
		t.Fatalf("rows %+v, %v", rows, err)
	}
}

func TestUninstallRemovesTheRow(t *testing.T) {
	d := &dialer{s: &session{lines: []string{"HYPERDROP-DONE"}}}
	a := withDialer(t, d)
	f := flow.ConnectForm{Host: "203.0.113.9", Port: 22, User: "root", Auth: "agent"}
	if err := a.Servers.Update(func(rows []servers.Row) ([]servers.Row, error) {
		return servers.Upsert(rows, servers.Row{Host: f.Host, Port: f.Port, State: "installed"}), nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := a.Uninstall(context.Background(), f, false, func(flow.Event) {}); err != nil {
		t.Fatal(err)
	}
	rows, err := a.Servers.Load()
	if err != nil || len(rows) != 0 {
		t.Fatalf("rows %+v, %v", rows, err)
	}
}

// A list write that fails (the list's folder cannot be made: a file is in
// its way, which stops root too) never fails the SSH job; it is reported on
// the event stream instead.
func TestAListWriteFailureDoesNotFailUninstall(t *testing.T) {
	d := &dialer{s: &session{lines: []string{"HYPERDROP-DONE"}}}
	a := withDialer(t, d)
	blocked := filepath.Join(t.TempDir(), "sub")
	if err := os.WriteFile(blocked, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	a.Servers.Path = filepath.Join(blocked, "servers.json")
	var events []flow.Event
	f := flow.ConnectForm{Host: "203.0.113.9", Port: 22, User: "root", Auth: "agent"}
	if err := a.Uninstall(context.Background(), f, false, func(e flow.Event) { events = append(events, e) }); err != nil {
		t.Fatalf("Uninstall failed: %v", err)
	}
	found := false
	for _, e := range events {
		if e.Kind == "output" && strings.Contains(e.Line, "could not update the server list") {
			found = true
		}
	}
	if !found {
		t.Fatalf("events %+v, want an output line about the server list", events)
	}
}

// listedRow seeds a's server list with an installed row for installForm's
// box, answering it with its ID.
func listedRow(t *testing.T, a *Actions) servers.Row {
	t.Helper()
	old := servers.Row{Host: "203.0.113.9", Port: 22, User: "root", Auth: "agent", HostKey: "SHA256:old",
		Domain: "old.example.com", AdminUser: "alice", ServerID: "sid-old", Version: "4.1.0", State: "installed"}
	if err := a.Servers.Update(func(rows []servers.Row) ([]servers.Row, error) {
		return servers.Upsert(rows, old), nil
	}); err != nil {
		t.Fatal(err)
	}
	rows, err := a.Servers.Load()
	if err != nil || len(rows) != 1 {
		t.Fatalf("rows %+v, %v", rows, err)
	}
	return rows[0]
}

// A reinstall that does not finish on a listed box keeps the identity the
// row recorded, taking only what the new run provides, and marks the row
// unknown.
func TestAnUnfinishedReinstallKeepsTheRecordedIdentity(t *testing.T) {
	w, k := newWorld(t, compatwindow.Contract)
	s := &session{lines: []string{"HYPERDROP-FAIL:health"}, exit: 1}
	a := w.actions(t, &dialer{s: s}, k)
	old := listedRow(t, a)
	f := installForm()
	f.AdminUser = ""
	if _, err := a.Provision(context.Background(), f, func(flow.Event) {}, noQuestions(t)); err == nil {
		t.Fatal("the failing run succeeded")
	}
	rows, err := a.Servers.Load()
	if err != nil || len(rows) != 1 {
		t.Fatalf("rows %+v, %v", rows, err)
	}
	row := rows[0]
	if row.ID != old.ID || row.ServerID != "sid-old" || row.Version != "4.1.0" || row.HostKey != "SHA256:old" ||
		row.AdminUser != "alice" || row.Domain != "share.example.com" || row.State != "unknown" {
		t.Fatalf("row %+v", row)
	}
}

// An install whose sign-in fails did install the server, so its row says
// installed, keeping the identity and the host key the row recorded, which
// the dial pinned.
func TestAnInstallWhoseSignInFailsRecordsAnInstalledRow(t *testing.T) {
	w, k := newWorld(t, compatwindow.Contract)
	w.loginFn = func(map[string]string) (int, string) { return 502, "bad gateway" }
	d := &dialer{s: &session{lines: []string{"HYPERDROP-DONE"}}}
	a := w.actions(t, d, k)
	a.CertWait = 50 * time.Millisecond
	old := listedRow(t, a)
	f := installForm()
	_, err := a.Provision(context.Background(), f, func(flow.Event) {}, noQuestions(t))
	var ce *flow.CodedError
	if !errorsAs(err, &ce) || ce.Code != "signin-failed" {
		t.Fatalf("err %#v", err)
	}
	rows, err := a.Servers.Load()
	if err != nil || len(rows) != 1 {
		t.Fatalf("rows %+v, %v", rows, err)
	}
	row := rows[0]
	if row.ID != old.ID || row.State != "installed" || row.ServerID != "sid-old" || row.Version != "4.1.0" ||
		row.HostKey != old.HostKey || row.AdminUser != "admin" || row.Domain != "share.example.com" {
		t.Fatalf("row %+v", row)
	}
	if d.learnt.Pin != old.HostKey {
		t.Fatalf("the install pinned %q, want the row's %q", d.learnt.Pin, old.HostKey)
	}
}

// A reinstall that finishes on a listed box but learns no host key and whose
// identity probe does not answer keeps the host key and identity the row
// recorded, and marks the row installed.
func TestAFinishedReinstallThatLearnsNothingKeepsTheRecordedIdentity(t *testing.T) {
	w, k := newWorld(t, compatwindow.Contract)
	a := w.actions(t, &dialer{s: &session{lines: []string{"HYPERDROP-DONE"}}}, k)
	old := listedRow(t, a)
	if _, err := a.Provision(context.Background(), installForm(), func(flow.Event) {}, noQuestions(t)); err != nil {
		t.Fatal(err)
	}
	rows, err := a.Servers.Load()
	if err != nil || len(rows) != 1 {
		t.Fatalf("rows %+v, %v", rows, err)
	}
	row := rows[0]
	if row.ID != old.ID || row.State != "installed" || row.HostKey != "SHA256:old" || row.ServerID != "sid-old" ||
		row.Version != "4.1.0" || row.AdminUser != "admin" || row.Domain != "share.example.com" {
		t.Fatalf("row %+v", row)
	}
}

// newerRelease is a server version one minor above the contract this Server
// Management speaks: a running server a fresh install must not replace.
func newerRelease() string {
	var major, minor int
	fmt.Sscanf(compatwindow.Contract, "%d.%d", &major, &minor)
	return fmt.Sprintf("%d.%d.0", major, minor+1)
}

// samePatchRelease is a server version on the contract's major.minor with
// another patch: compatible, so a sign-in proceeds.
func samePatchRelease() string {
	var major, minor int
	fmt.Sscanf(compatwindow.Contract, "%d.%d", &major, &minor)
	return fmt.Sprintf("%d.%d.7", major, minor)
}

func claimBodies(t *testing.T, w *world, k ed25519.PrivateKey, version string, twoFactor bool) map[string]any {
	t.Helper()
	w.mu.Lock()
	w.health, w.twoFactor = version, twoFactor
	w.mu.Unlock()
	w.ddnsFn = func(name string) (int, string) {
		return 200, `{"configured":true,"fqdn":"` + name + `.hyperdrop.link"}`
	}
	a := w.actions(t, &dialer{}, k)
	in := flow.Installed{BaseURL: "https://203.0.113.9", Token: "tok", Password: "minted-pw"}
	if _, err := a.ClaimName(context.Background(), "myname", in, ""); err != nil {
		t.Fatal(err)
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if len(w.ddnsBodies) != 1 {
		t.Fatalf("claims = %v", w.ddnsBodies)
	}
	return w.ddnsBodies[0]
}

func TestClaimNameSendsTheMintedPassword(t *testing.T) {
	w, k := newWorld(t, compatwindow.Contract)
	if b := claimBodies(t, w, k, "1.5.0", false); b["currentPassword"] != "minted-pw" {
		t.Fatalf("body = %v", b)
	}
}

// secondFactorClaim is a world whose server speaks the contract and whose
// account has a second factor, and the run's install signed in to it.
func secondFactorClaim(t *testing.T) (*world, *Actions, flow.Installed) {
	t.Helper()
	w, k := newWorld(t, compatwindow.Contract)
	w.twoFactor = true
	w.ddnsFn = func(name string) (int, string) {
		return 200, `{"configured":true,"name":"` + name + `","fqdn":"` + name + `.hyperdrop.link"}`
	}
	return w, w.actions(t, &dialer{}, k), flow.Installed{BaseURL: "https://203.0.113.9", Token: "tok", Password: "minted-pw"}
}

// A server of contract 1.5 requires the step-up on a free-name claim, so an
// account with a second factor claims only with a fresh code the person
// typed: without one nothing is sent and the caller is told to ask.
func TestASecondFactorClaimAsksForAFreshCode(t *testing.T) {
	w, a, in := secondFactorClaim(t)
	_, err := a.ClaimName(context.Background(), "myname", in, "")
	var ce *flow.CodedError
	if !errorsAs(err, &ce) || ce.Code != "totp-required" {
		t.Fatalf("claim without a code = %v, want totp-required", err)
	}
	if len(w.ddnsBodies) != 0 {
		t.Fatalf("claims sent without a code: %v", w.ddnsBodies)
	}
	c, err := a.ClaimName(context.Background(), "myname", in, "123456")
	if err != nil || !c.Configured {
		t.Fatalf("claim with a code = %+v, %v", c, err)
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if len(w.ddnsBodies) != 1 || w.ddnsBodies[0]["currentPassword"] != "minted-pw" || w.ddnsBodies[0]["totp"] != "123456" {
		t.Fatalf("claim bodies = %v, want the password and the code", w.ddnsBodies)
	}
}

// A claim the server already holds or waits on for this name answers from
// the server's own state, so a poll asks for no code.
func TestASecondFactorClaimReadsAHeldOrPendingName(t *testing.T) {
	w, a, in := secondFactorClaim(t)
	w.ddnsState = `{"configured":false,"name":"myname","fqdn":"","enrollment":{"approvalURL":"https://approve/x","expiresAt":1900000000}}`
	c, err := a.ClaimName(context.Background(), "myname", in, "")
	if err != nil || c.Configured || c.ApprovalURL != "https://approve/x" || c.ApprovalExpires.Unix() != 1900000000 {
		t.Fatalf("pending claim = %+v, %v", c, err)
	}
	w.ddnsState = `{"configured":true,"name":"myname","fqdn":"myname.hyperdrop.link"}`
	if c, err := a.ClaimName(context.Background(), "myname", in, ""); err != nil || !c.Configured || c.FQDN != "myname.hyperdrop.link" {
		t.Fatalf("held claim = %+v, %v", c, err)
	}
	w.ddnsState = `{"configured":true,"name":"othername","fqdn":"othername.hyperdrop.link"}`
	_, err = a.ClaimName(context.Background(), "myname", in, "")
	var ce *flow.CodedError
	if !errorsAs(err, &ce) || ce.Code != "totp-required" {
		t.Fatalf("claim while another name is held = %v, want totp-required", err)
	}
	if len(w.ddnsBodies) != 0 {
		t.Fatalf("claims sent: %v", w.ddnsBodies)
	}
}

// A refused or missing code comes back coded, so the caller asks again.
func TestASecondFactorClaimRelaysARefusedCode(t *testing.T) {
	w, a, in := secondFactorClaim(t)
	for code, want := range map[string]string{"totp-invalid": "totp-invalid", "totp-required": "totp-required"} {
		w.ddnsFn = func(string) (int, string) { return 401, `{"error":"no","code":"` + code + `"}` }
		_, err := a.ClaimName(context.Background(), "myname", in, "123456")
		var ce *flow.CodedError
		if !errorsAs(err, &ce) || ce.Code != want {
			t.Errorf("server %s: claim = %v, want %s", code, err, want)
		}
	}
}

// When the account's second-factor state cannot be read, a typed code is
// sent with the password rather than dropped: the server checks it for an
// account with a second factor and ignores it for one without, so the
// person is never asked again for a code that was never sent.
func TestASecondFactorClaimSendsTheTypedCodeWhenTheAccountCannotBeRead(t *testing.T) {
	w, a, in := secondFactorClaim(t)
	w.meFails = true
	c, err := a.ClaimName(context.Background(), "myname", in, "123456")
	if err != nil || !c.Configured {
		t.Fatalf("claim with a code = %+v, %v", c, err)
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if len(w.ddnsBodies) != 1 || w.ddnsBodies[0]["currentPassword"] != "minted-pw" || w.ddnsBodies[0]["totp"] != "123456" {
		t.Fatalf("claim bodies = %v, want the password and the typed code", w.ddnsBodies)
	}
}

// A claim the owner approved whose first publication is backing off is
// pending with no approval link; a poll reads it as in progress and asks
// for no code.
func TestASecondFactorClaimReadsAnApprovedPendingName(t *testing.T) {
	w, a, in := secondFactorClaim(t)
	w.ddnsState = `{"configured":false,"name":"myname","fqdn":"","lastClaimError":"publication is held back"}`
	c, err := a.ClaimName(context.Background(), "myname", in, "")
	if err != nil || c.Configured || c.Taken || c.ApprovalURL != "" {
		t.Fatalf("approved pending claim = %+v, %v, want in progress", c, err)
	}
	if len(w.ddnsBodies) != 0 {
		t.Fatalf("claims sent: %v", w.ddnsBodies)
	}
}
