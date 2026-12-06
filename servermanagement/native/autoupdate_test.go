package native

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"hyperdrop/core/compatwindow"
	"hyperdrop/core/provision"
	"hyperdrop/servermanagement/flow"
	"hyperdrop/servermanagement/servers"
)

// settingsServer answers sign-in as role, the server's settings as
// selfUpdate with the switch auto, a PATCH of the switch (409
// self-update-unavailable when refuse is set) and sign-outs, recording each.
type settingsServer struct {
	mu          sync.Mutex
	role        string
	selfUp      string
	auto        bool
	refuse      bool
	logins      []map[string]string
	patches     []bool
	logouts     int
	totpNeed    bool
	version     string
	twoFactor   bool
	patchBodies []map[string]any
	restricted  bool
}

func (s *settingsServer) healthVersion() string {
	if s.version != "" {
		return s.version
	}
	return compatwindow.Contract
}

func (s *settingsServer) start(t *testing.T, a *Actions) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		defer s.mu.Unlock()
		switch {
		case r.Method == "GET" && r.URL.Path == "/api/health":
			rw.Write([]byte(`{"status":"ok","version":"` + s.healthVersion() + `","serverID":"sid"}`))
		case r.Method == "POST" && r.URL.Path == "/api/auth/login":
			var body map[string]string
			json.NewDecoder(r.Body).Decode(&body)
			s.logins = append(s.logins, body)
			if s.totpNeed && body["totp"] == "" {
				rw.WriteHeader(401)
				rw.Write([]byte(`{"error":"code needed","code":"totp-required"}`))
				return
			}
			rw.Write([]byte(`{"token":"tok","user":{"username":"` + body["username"] + `","role":"` + s.role + `"}}`))
		case r.Method == "GET" && r.URL.Path == "/api/me":
			rw.Write([]byte(`{"username":"admin","role":"admin","twoFactorEnabled":` + strconv.FormatBool(s.twoFactor) + `}`))
		case r.Method == "DELETE" && r.URL.Path == "/api/auth/token":
			s.logouts++
			rw.WriteHeader(204)
		case r.URL.Path == "/api/server/settings" && r.Method == "GET":
			json.NewEncoder(rw).Encode(map[string]any{"autoUpdate": s.auto, "selfUpdate": s.selfUp})
		case r.URL.Path == "/api/server/settings" && r.Method == "PATCH":
			if s.restricted {
				rw.WriteHeader(403)
				rw.Write([]byte(`{"error":"Set up two-factor for this account first.","code":"two-factor-setup-required"}`))
				return
			}
			if s.refuse {
				rw.WriteHeader(409)
				rw.Write([]byte(`{"error":"this server is not an official HyperDrop build, so it does not install updates on its own","code":"self-update-unavailable"}`))
				return
			}
			var body struct {
				AutoUpdate bool `json:"autoUpdate"`
			}
			raw, _ := io.ReadAll(r.Body)
			json.Unmarshal(raw, &body)
			var all map[string]any
			json.Unmarshal(raw, &all)
			s.patchBodies = append(s.patchBodies, all)
			s.patches = append(s.patches, body.AutoUpdate)
			s.auto = body.AutoUpdate
			json.NewEncoder(rw).Encode(map[string]any{"autoUpdate": s.auto, "selfUpdate": "on"})
		default:
			http.NotFound(rw, r)
		}
	}))
	t.Cleanup(srv.Close)
	a.serverURL = func(string) string { return srv.URL }
	a.httpClient = srv.Client()
}

func TestAdminSignInKeepsOnlyAnAdministrator(t *testing.T) {
	a := New(t.TempDir(), t.TempDir(), 9)
	s := &settingsServer{role: "user"}
	s.start(t, a)
	_, err := a.AdminSignIn(context.Background(), "https://share.example.com", "sid", "bob", "pw", "")
	var ce *flow.CodedError
	if !errors.As(err, &ce) || ce.Code != "not-admin" || !strings.Contains(ce.Message, "bob is not an administrator") {
		t.Fatalf("err = %v", err)
	}
	if s.logouts != 1 {
		t.Fatalf("a non-administrator's sign-in was not signed out (%d sign-outs)", s.logouts)
	}

	s.role, s.totpNeed = "admin", true
	_, err = a.AdminSignIn(context.Background(), "https://share.example.com", "sid", "admin", "pw", "")
	if !errors.As(err, &ce) || ce.Code != "totp-required" {
		t.Fatalf("err = %v", err)
	}
	in, err := a.AdminSignIn(context.Background(), "https://share.example.com", "sid", "admin", "pw", "123456")
	if err != nil || in.Token != "tok" || in.Password != "pw" || in.Username != "admin" {
		t.Fatalf("in %+v, %v", in, err)
	}
	if got := s.logins[len(s.logins)-1]; got["totp"] != "123456" || got["password"] != "pw" {
		t.Fatalf("login body %v", got)
	}
}

// A listed server that answers as another install gets no password.
func TestAdminSignInRefusesAChangedServerBeforeThePassword(t *testing.T) {
	a := New(t.TempDir(), t.TempDir(), 9)
	s := &settingsServer{role: "admin"}
	s.start(t, a)
	_, err := a.AdminSignIn(context.Background(), "https://share.example.com", "another-sid", "admin", "pw", "")
	var ce *flow.CodedError
	if !errors.As(err, &ce) || ce.Code != "server-changed" {
		t.Fatalf("err = %v", err)
	}
	if len(s.logins) != 0 {
		t.Fatalf("the password reached a changed server: %v", s.logins)
	}
}

func TestAutoUpdateAsAdminReadsAndTurnsTheSwitch(t *testing.T) {
	a := New(t.TempDir(), t.TempDir(), 9)
	s := &settingsServer{role: "admin", selfUp: "off"}
	s.start(t, a)
	in := flow.Installed{BaseURL: "https://share.example.com", Token: "tok"}
	st, err := a.AutoUpdateAsAdmin(context.Background(), in, nil, "")
	if err != nil || st.On || st.Unavailable != "" || len(s.patches) != 0 {
		t.Fatalf("read %+v, %v, patches %v", st, err, s.patches)
	}
	on := true
	st, err = a.AutoUpdateAsAdmin(context.Background(), in, &on, "")
	if err != nil || !st.On || len(s.patches) != 1 || !s.patches[0] {
		t.Fatalf("set %+v, %v, patches %v", st, err, s.patches)
	}

	s.selfUp = "nas"
	if st, err := a.AutoUpdateAsAdmin(context.Background(), in, nil, ""); err != nil || st.Unavailable != "This server is updated in Package Center." {
		t.Fatalf("nas %+v, %v", st, err)
	}
	s.refuse = true
	st, err = a.AutoUpdateAsAdmin(context.Background(), in, &on, "")
	if err != nil || !strings.HasPrefix(st.Unavailable, "This server is not an official HyperDrop build") {
		t.Fatalf("refused %+v, %v", st, err)
	}
}

// autoSession answers provision.AutoUpdate's first check as a box running
// version with volume secret secret, and the subcommand with state.
type autoSession struct {
	version, secret, state string
	// unavailable is the subcommand's second line; refuse makes a switch
	// exit 3 with it, as a build that is not official does.
	unavailable string
	refuse      bool
	cmds        []string
}

func (s *autoSession) Upload([]byte, string) error { return nil }
func (s *autoSession) Close()                      {}
func (s *autoSession) Execute(cmd string, onLine func(string)) (int, error) {
	s.cmds = append(s.cmds, cmd)
	switch {
	case strings.Contains(cmd, "AUTO-NO-SYSTEMD"):
		onLine("AUTO-VERSION:" + s.version)
		onLine("AUTO-SECRET:" + base64.StdEncoding.EncodeToString([]byte(s.secret)))
	case strings.Contains(cmd, " auto-update"):
		if s.refuse && (strings.Contains(cmd, "auto-update on") || strings.Contains(cmd, "auto-update off")) {
			onLine("auto-update: " + s.unavailable)
			return 3, nil
		}
		onLine(s.state)
		if s.unavailable != "" {
			onLine("unavailable: " + s.unavailable)
		}
	}
	return 0, nil
}

type autoDialer struct{ s *autoSession }

func (d autoDialer) Connect(string, int, string, provision.Auth) (provision.Session, error) {
	return d.s, nil
}

// Over SSH a listed box is held to the identity its row recorded, and its
// steps arrive numbered.
func TestAutoUpdateOverSSHHoldsAListedBoxToItsIdentity(t *testing.T) {
	a := New(t.TempDir(), t.TempDir(), 9)
	sess := &autoSession{version: provision.AutoUpdateSince, secret: "k", state: "on"}
	a.Dial = func(*provision.HostKeys) provision.Dialer { return autoDialer{sess} }
	if err := a.Servers.Update(func([]servers.Row) ([]servers.Row, error) {
		return []servers.Row{{ID: "aaa111", Host: "203.0.113.7", Port: 22, User: "root", Auth: "agent",
			ServerID: provision.DeriveServerID([]byte("k")), State: "installed", Since: time.Now()}}, nil
	}); err != nil {
		t.Fatal(err)
	}
	form := flow.ConnectForm{Host: "203.0.113.7", Port: 22, User: "root", Auth: "agent"}
	var steps []string
	on := true
	st, err := a.AutoUpdateOverSSH(context.Background(), form, &on, func(e flow.Event) { steps = append(steps, e.Label) })
	if err != nil || !st.On || st.Version != provision.AutoUpdateSince {
		t.Fatalf("st %+v, %v", st, err)
	}
	if strings.Join(steps, ",") != "connect,check,switch,notify" {
		t.Fatalf("steps %v", steps)
	}

	sess.secret = "another"
	if _, err := a.AutoUpdateOverSSH(context.Background(), form, &on, func(flow.Event) {}); err == nil || !strings.Contains(err.Error(), "different HyperDrop install") {
		t.Fatalf("a box answering as another server: %v", err)
	}
	sess.secret, sess.version = "k", "1.1.0"
	if _, err := a.AutoUpdateOverSSH(context.Background(), form, nil, func(flow.Event) {}); err == nil || !strings.Contains(err.Error(), "too old") {
		t.Fatalf("an old server: %v", err)
	}
}

// A box whose server never installs updates on its own reads as unavailable
// over SSH, with the server's reason, and a switch is refused the same way.
func TestAutoUpdateOverSSHSaysWhyAServerCannotUpdateItself(t *testing.T) {
	a := New(t.TempDir(), t.TempDir(), 9)
	why := "this server is not an official HyperDrop build, so it does not install updates on its own"
	sess := &autoSession{version: provision.AutoUpdateSince, secret: "k", state: "on", unavailable: why}
	a.Dial = func(*provision.HostKeys) provision.Dialer { return autoDialer{sess} }
	form := flow.ConnectForm{Host: "203.0.113.9", Port: 22, User: "root", Auth: "agent"}
	st, err := a.AutoUpdateOverSSH(context.Background(), form, nil, func(flow.Event) {})
	if err != nil || st.Unavailable != "This server is not an official HyperDrop build, so it does not install updates on its own." {
		t.Fatalf("read: %+v, %v", st, err)
	}
	sess.refuse = true
	off := false
	st, err = a.AutoUpdateOverSSH(context.Background(), form, &off, func(flow.Event) {})
	if err != nil || !strings.Contains(st.Unavailable, "not an official") {
		t.Fatalf("set: %+v, %v", st, err)
	}
}

// The password reaches only an https address, or plain http on this machine.
func TestAdminSignInSendsThePasswordOnlyOverTLS(t *testing.T) {
	a := New(t.TempDir(), t.TempDir(), 9)
	s := &settingsServer{role: "admin"}
	s.start(t, a)
	_, err := a.AdminSignIn(context.Background(), "http://share.example.com", "", "admin", "pw", "")
	var ce *flow.CodedError
	if !errors.As(err, &ce) || ce.Code != "needs-https" || len(s.logins) != 0 {
		t.Fatalf("plain http: %v, logins %v", err, s.logins)
	}
	for server, want := range map[string]bool{
		"https://share.example.com": true, "http://localhost:8081": true, "http://127.0.0.1:8081": true,
		"http://[::1]:8081": true, "http://share.example.com": false, "http://192.0.2.4": false, "ftp://x": false,
	} {
		if got := overTLS(server); got != want {
			t.Errorf("overTLS(%q) = %v, want %v", server, got, want)
		}
	}
}

func TestAdminSignInHoldsThePasswordForTheStepUp(t *testing.T) {
	for _, c := range []struct {
		code string
		want bool
	}{{"", false}, {"123456", true}} {
		a := New(t.TempDir(), t.TempDir(), 9)
		s := &settingsServer{role: "admin"}
		s.start(t, a)
		in, err := a.AdminSignIn(context.Background(), "https://share.example.com", "sid", "admin", "pw", c.code)
		if err != nil || in.Password != "pw" || in.TwoFactor != c.want {
			t.Fatalf("code %q: %+v, %v", c.code, in, err)
		}
	}
}

func TestTheSwitchSendsThePasswordAndAFreshCode(t *testing.T) {
	for _, c := range []struct {
		name, code string
		wantTOTP   bool
	}{{"no second factor", "", false}, {"second factor", "654321", true}} {
		a := New(t.TempDir(), t.TempDir(), 9)
		s := &settingsServer{role: "admin", selfUp: "on", twoFactor: c.wantTOTP}
		s.start(t, a)
		in := flow.Installed{BaseURL: "https://x", Token: "tok", Password: "pw", TwoFactor: c.wantTOTP}
		on := true
		if _, err := a.AutoUpdateAsAdmin(context.Background(), in, &on, c.code); err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if len(s.patchBodies) != 1 {
			t.Fatalf("%s: patches %v", c.name, s.patchBodies)
		}
		b := s.patchBodies[0]
		totp, has := b["totp"]
		if b["currentPassword"] != "pw" || has != c.wantTOTP || (has && totp != "654321") {
			t.Fatalf("%s: body %v", c.name, b)
		}
	}
}

func TestARestrictedAdminSeesTheServersSentence(t *testing.T) {
	a := New(t.TempDir(), t.TempDir(), 9)
	s := &settingsServer{role: "admin", selfUp: "on", restricted: true}
	s.start(t, a)
	in := flow.Installed{BaseURL: "https://x", Token: "tok", Password: "pw"}
	on := true
	_, err := a.AutoUpdateAsAdmin(context.Background(), in, &on, "")
	if err == nil || err.Error() != "Set up two-factor for this account first." {
		t.Fatalf("error %v", err)
	}
}
