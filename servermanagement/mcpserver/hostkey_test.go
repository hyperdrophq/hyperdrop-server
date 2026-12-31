package mcpserver

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"net"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"golang.org/x/crypto/ssh"

	"hyperdrop/core/apibase"
	"hyperdrop/core/provision"
	"hyperdrop/servermanagement/flow"
	"hyperdrop/servermanagement/jobs"
	"hyperdrop/servermanagement/native"
	"hyperdrop/servermanagement/servers"
)

// box is a server answering SSH with its current host key, through the
// real known_hosts check of every dial, and health with its current
// identity.
type box struct {
	mu       sync.Mutex
	key      ssh.PublicKey
	serverID string
	dials    int
}

func (b *box) set(key ssh.PublicKey, serverID string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.key, b.serverID = key, serverID
}

// dialer is a Dialer checking host keys with hk.
type boxDialer struct {
	b  *box
	hk *provision.HostKeys
}

func (d boxDialer) Connect(host string, port int, _ string, _ provision.Auth) (provision.Session, error) {
	d.b.mu.Lock()
	key := d.b.key
	d.b.dials++
	d.b.mu.Unlock()
	addr := net.JoinHostPort(host, fmt.Sprint(port))
	if err := d.hk.Callback(host, port)(addr, &net.TCPAddr{IP: net.ParseIP(host), Port: port}, key); err != nil {
		return nil, fmt.Errorf("ssh: handshake failed: %w", err)
	}
	return boxSession{}, nil
}

// boxSession answers Check's uname.
type boxSession struct{}

func (boxSession) Upload([]byte, string) error { return nil }
func (boxSession) Close()                      {}
func (boxSession) Execute(cmd string, onLine func(string)) (int, error) {
	if strings.HasPrefix(cmd, "uname") {
		onLine("Linux 6.1.0")
	}
	return 0, nil
}

func newKey(t *testing.T) ssh.PublicKey {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	k, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// newNativeWorld is an MCP server whose tools and jobs run over the real
// native actions, dialing b.
func newNativeWorld(t *testing.T, b *box) (*world, *native.Actions) {
	t.Helper()
	dir := t.TempDir()
	a := native.New(dir, t.TempDir(), 9)
	a.Dial = func(hk *provision.HostKeys) provision.Dialer { return boxDialer{b: b, hk: hk} }
	a.Health = func(context.Context, string) (apibase.HealthInfo, error) {
		b.mu.Lock()
		defer b.mu.Unlock()
		return apibase.HealthInfo{Version: "4.2.0", ServerID: b.serverID}, nil
	}
	w := &world{}
	w.serve(t, nil, func() bool { return true }, dir, a, a, a.Servers)
	return w, a
}

// noFingerprint fails the test when out names either fingerprint.
func noFingerprint(t *testing.T, out string, keys ...ssh.PublicKey) {
	t.Helper()
	for _, k := range keys {
		if strings.Contains(out, ssh.FingerprintSHA256(k)) {
			t.Fatalf("%s names %s", out, ssh.FingerprintSHA256(k))
		}
	}
}

// The review's scenario end to end: a listed box whose host key and
// identity changed. check_server refuses host-key-changed naming no
// fingerprint; confirm_server_identity with the new fingerprint as
// host_key is refused and records nothing; a reset is refused; without
// host_key it starts a job whose window shows the key the box presented,
// which no answer trusts and get_job never names. Only the person's Trust
// in the window replaces known_hosts and the row, and records the new
// identity.
func TestAnAgentCannotAdoptAChangedHostKey(t *testing.T) {
	old, rebuilt := newKey(t), newKey(t)
	b := &box{key: old, serverID: "sid-old"}
	w, a := newNativeWorld(t, b)
	target := map[string]any{"host": "203.0.113.9", "auth": "agent"}
	var first checkOut
	w.ok(t, "check_server", target, &first)
	if err := a.Servers.Update(func(rows []servers.Row) ([]servers.Row, error) {
		return servers.Upsert(rows, servers.Row{Host: "203.0.113.9", Port: 22, User: "root", Auth: "agent",
			HostKey: ssh.FingerprintSHA256(old), ServerID: "sid-old", State: "installed"}), nil
	}); err != nil {
		t.Fatal(err)
	}

	b.set(rebuilt, "sid-new")
	e := w.refused(t, "check_server", target, "host-key-changed")
	noFingerprint(t, e.Message, old, rebuilt)
	if !strings.Contains(e.Message, "203.0.113.9") || !strings.Contains(e.Message, "Server Management") {
		t.Fatalf("refusal %q", e.Message)
	}

	withKey := map[string]any{"host": "203.0.113.9", "auth": "agent", "host_key": ssh.FingerprintSHA256(rebuilt)}
	e = w.refused(t, "confirm_server_identity", withKey, "host-key-changed")
	noFingerprint(t, e.Message, old, rebuilt)
	e = w.refused(t, "check_server", withKey, "host-key-changed")
	noFingerprint(t, e.Message, old, rebuilt)
	w.refused(t, "reset_two_factor", map[string]any{"host": "203.0.113.9", "auth": "agent", "host_key": ssh.FingerprintSHA256(rebuilt), "account": "admin"}, "host-key-changed")

	unchanged := func() {
		t.Helper()
		hk := provision.HostKeys{Path: filepath.Join(a.ConfigDir, "known_hosts")}
		known, _ := hk.Recorded("203.0.113.9", 22)
		rows, _ := a.Servers.Load()
		if known != ssh.FingerprintSHA256(old) || rows[0].HostKey != ssh.FingerprintSHA256(old) || rows[0].ServerID != "sid-old" {
			t.Fatalf("known_hosts %s, row %+v", known, rows[0])
		}
	}
	unchanged()

	var reset started
	w.ok(t, "reset_two_factor", map[string]any{"host": "203.0.113.9", "auth": "agent", "account": "admin"}, &reset)
	s := w.until(t, reset.JobID, "the reset's end", func(s jobState) bool { return s.Status == jobs.StatusFailed })
	if s.Error == nil || s.Error.Code != "server-changed" {
		t.Fatalf("reset %+v", s)
	}

	var confirm confirmOut
	w.ok(t, "confirm_server_identity", target, &confirm)
	if confirm.JobID == "" || confirm.ServerID != "" {
		t.Fatalf("confirm %+v", confirm)
	}
	s = w.until(t, confirm.JobID, "the host key wait", waitingOn(jobs.WaitHostKey))
	raw, _ := json.Marshal(s)
	noFingerprint(t, string(raw), old, rebuilt)
	for _, ans := range []string{"approved", "trust", "yes", ssh.FingerprintSHA256(rebuilt)} {
		w.refused(t, "answer_job", map[string]any{"job_id": confirm.JobID, "answer": ans}, "answer-refused")
	}
	unchanged()
	j := w.get(t, confirm.JobID)
	if page, _ := json.Marshal(j.Screen()); !strings.Contains(string(page), ssh.FingerprintSHA256(rebuilt)) {
		t.Fatalf("the window does not show the presented key: %s", page)
	}

	j.Act(flow.Input{Action: jobs.ActTrustHostKey})
	s = w.until(t, confirm.JobID, "the end", func(s jobState) bool { return s.Status == jobs.StatusDone })
	if s.Result["serverID"] != "sid-new" || s.Result["hostKeyReplaced"] != true {
		t.Fatalf("final %+v", s)
	}
	hk := provision.HostKeys{Path: filepath.Join(a.ConfigDir, "known_hosts")}
	known, _ := hk.Recorded("203.0.113.9", 22)
	rows, _ := a.Servers.Load()
	if known != ssh.FingerprintSHA256(rebuilt) || rows[0].HostKey != ssh.FingerprintSHA256(rebuilt) || rows[0].ServerID != "sid-new" {
		t.Fatalf("known_hosts %s, row %+v", known, rows[0])
	}
	var after checkOut
	w.ok(t, "check_server", target, &after)
	if after.Changed {
		t.Fatalf("after %+v", after)
	}
}

// With the host key unchanged, confirm_server_identity re-pins the
// identity at once, with no job and no window.
func TestConfirmServerIdentityWithAnUnchangedKeyNeedsNoWindow(t *testing.T) {
	key := newKey(t)
	b := &box{key: key, serverID: "sid-old"}
	w, a := newNativeWorld(t, b)
	target := map[string]any{"host": "203.0.113.9", "auth": "agent"}
	w.ok(t, "check_server", target, nil)
	if err := a.Servers.Update(func(rows []servers.Row) ([]servers.Row, error) {
		return servers.Upsert(rows, servers.Row{Host: "203.0.113.9", Port: 22, User: "root", Auth: "agent",
			HostKey: ssh.FingerprintSHA256(key), ServerID: "sid-old", State: "installed"}), nil
	}); err != nil {
		t.Fatal(err)
	}
	b.set(key, "sid-new")
	var out confirmOut
	w.ok(t, "confirm_server_identity", target, &out)
	if out.JobID != "" || out.ServerID != "sid-new" {
		t.Fatalf("confirm %+v", out)
	}
	w.noLaunch(t)
}

// A start whose host_key disagrees with the recorded key is refused before
// any job starts.
func TestAStartWithADisagreeingHostKeyIsRefused(t *testing.T) {
	w := newWorld(t, nil)
	w.actions.hostKeyErr = &flow.HostKeyChanged{Host: "203.0.113.9:22", Recorded: "SHA256:old"}
	for _, tool := range []string{"install_server", "reset_two_factor", "remove_server"} {
		args := map[string]any{"host": "203.0.113.9", "auth": "agent", "host_key": "SHA256:agents", "domain": "hd.example.com", "account": "admin"}
		if tool == "remove_server" {
			delete(args, "domain")
			delete(args, "account")
		} else if tool == "reset_two_factor" {
			delete(args, "domain")
		} else {
			delete(args, "account")
		}
		e := w.refused(t, tool, args, "host-key-changed")
		if strings.Contains(e.Message, "SHA256:") {
			t.Fatalf("%s: %q", tool, e.Message)
		}
	}
	if n := w.runner.calls.Load(); n != 0 {
		t.Fatalf("the runner was called %d times", n)
	}
	w.noLaunch(t)
}
