package native

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"hyperdrop/core/apibase"
	"hyperdrop/core/compatwindow"
	"hyperdrop/core/provision"
	"hyperdrop/servermanagement/flow"
	"hyperdrop/servermanagement/servers"
)

// hostKey is a fresh SSH host key.
func hostKey(t *testing.T) ssh.PublicKey {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

// keyDialer is a box presenting key: every dial runs the real host key
// check of the HostKeys it was handed, and reaches the session only when
// that check passes.
type keyDialer struct {
	key   ssh.PublicKey
	s     *session
	hk    *provision.HostKeys
	dials int
}

func (d *keyDialer) Connect(host string, port int, _ string, _ provision.Auth) (provision.Session, error) {
	d.dials++
	addr := net.JoinHostPort(host, fmt.Sprint(port))
	if err := d.hk.Callback(host, port)(addr, &net.TCPAddr{IP: net.ParseIP(host), Port: port}, d.key); err != nil {
		return nil, fmt.Errorf("ssh: handshake failed: %w", err)
	}
	return d.s, nil
}

// withKeyDialer is Actions whose every dial goes to d.
func withKeyDialer(t *testing.T, d *keyDialer) *Actions {
	t.Helper()
	a := New(t.TempDir(), t.TempDir(), 9)
	a.Dial = func(hk *provision.HostKeys) provision.Dialer { d.hk = hk; return d }
	if d.s == nil {
		d.s = &session{}
	}
	return a
}

// listRow lists host:22 with hostKey pinned on the row.
func listRow(t *testing.T, a *Actions, host, hostKey string) {
	t.Helper()
	if err := a.Servers.Update(func(rows []servers.Row) ([]servers.Row, error) {
		return servers.Upsert(rows, servers.Row{Host: host, Port: 22, User: "root", Auth: "agent", HostKey: hostKey, State: "installed"}), nil
	}); err != nil {
		t.Fatal(err)
	}
}

func agentForm(host string) flow.ConnectForm {
	return flow.ConnectForm{Host: host, Port: 22, User: "root", Auth: "agent"}
}

// changedOf fails the test unless err is flow.HostKeyChanged coded
// host-key-changed whose message names no fingerprint.
func changedOf(t *testing.T, err error, fingerprints ...string) *flow.HostKeyChanged {
	t.Helper()
	var hk *flow.HostKeyChanged
	var ce *flow.CodedError
	if !errors.As(err, &hk) || !errors.As(err, &ce) || ce.Code != "host-key-changed" {
		t.Fatalf("err = %v, want host-key-changed", err)
	}
	for _, fp := range fingerprints {
		if strings.Contains(ce.Message, fp) || strings.Contains(err.Error(), fp) {
			t.Fatalf("the refusal names %s: %q", fp, ce.Message)
		}
	}
	return hk
}

// A box presenting another key than known_hosts records is refused
// host-key-changed: the error carries the presented key for a window, and
// its message names neither fingerprint.
func TestAChangedHostKeyIsHostKeyChangedWithNoFingerprintInItsMessage(t *testing.T) {
	old, rebuilt := hostKey(t), hostKey(t)
	d := &keyDialer{key: old}
	a := withKeyDialer(t, d)
	if _, err := a.Check(context.Background(), agentForm("203.0.113.9")); err != nil {
		t.Fatal(err)
	}
	d.key = rebuilt
	_, err := a.Check(context.Background(), agentForm("203.0.113.9"))
	hk := changedOf(t, err, ssh.FingerprintSHA256(old), ssh.FingerprintSHA256(rebuilt))
	if hk.Presented != ssh.FingerprintSHA256(rebuilt) || hk.Recorded != ssh.FingerprintSHA256(old) || hk.Host != "203.0.113.9:22" {
		t.Fatalf("changed %+v", hk)
	}
	if !strings.Contains(err.Error(), "203.0.113.9:22") {
		t.Fatalf("the refusal does not name the host: %q", err)
	}
}

// Every dial for a listed row pins the fingerprint the row stores, so it
// is compared even after known_hosts lost the host's line: Check, the
// reset, the removal and an install.
func TestEveryDialOfAListedRowPinsTheRowsHostKey(t *testing.T) {
	saved, other := hostKey(t), hostKey(t)
	dials := map[string]func(a *Actions) error{
		"check": func(a *Actions) error { _, err := a.Check(context.Background(), agentForm("203.0.113.9")); return err },
		"reset": func(a *Actions) error {
			_, err := a.ResetSecondFactor(context.Background(), agentForm("203.0.113.9"), "carol", func(flow.Event) {})
			return err
		},
		"remove": func(a *Actions) error {
			return a.Uninstall(context.Background(), agentForm("203.0.113.9"), false, func(flow.Event) {})
		},
	}
	for name, dial := range dials {
		t.Run(name, func(t *testing.T) {
			d := &keyDialer{key: other}
			a := withKeyDialer(t, d)
			listRow(t, a, "203.0.113.9", ssh.FingerprintSHA256(saved))
			hk := changedOf(t, dial(a), ssh.FingerprintSHA256(saved), ssh.FingerprintSHA256(other))
			if d.hk.Pin != ssh.FingerprintSHA256(saved) || hk.Presented != ssh.FingerprintSHA256(other) || hk.Recorded != ssh.FingerprintSHA256(saved) {
				t.Fatalf("pin %q, changed %+v", d.hk.Pin, hk)
			}
			if known, _ := d.hk.Recorded("203.0.113.9", 22); known != "" {
				t.Fatalf("a refused key was recorded: %s", known)
			}
		})
	}

	w, k := newWorld(t, compatwindow.Contract)
	d := &keyDialer{key: other, s: &session{lines: []string{"HYPERDROP-DONE"}}}
	a := w.actions(t, &dialer{}, k)
	a.Dial = func(hk *provision.HostKeys) provision.Dialer { d.hk = hk; return d }
	listRow(t, a, "203.0.113.9", ssh.FingerprintSHA256(saved))
	_, err := a.Provision(context.Background(), installForm(), func(flow.Event) {}, noQuestions(t))
	changedOf(t, err, ssh.FingerprintSHA256(saved), ssh.FingerprintSHA256(other))
	if d.hk.Pin != ssh.FingerprintSHA256(saved) {
		t.Fatalf("install pinned %q", d.hk.Pin)
	}
}

// A fingerprint on the form that disagrees with the one known_hosts or the
// listed row records is refused host-key-changed before anything dials,
// and names neither fingerprint; one that agrees dials.
func TestAFormHostKeyThatDisagreesWithTheRecordIsRefusedBeforeDialing(t *testing.T) {
	recorded, offered := hostKey(t), hostKey(t)
	for _, where := range []string{"known_hosts", "row"} {
		t.Run(where, func(t *testing.T) {
			d := &keyDialer{key: recorded}
			a := withKeyDialer(t, d)
			if where == "known_hosts" {
				if _, err := a.Check(context.Background(), agentForm("203.0.113.9")); err != nil {
					t.Fatal(err)
				}
			} else {
				listRow(t, a, "203.0.113.9", ssh.FingerprintSHA256(recorded))
			}
			d.dials = 0
			f := agentForm("203.0.113.9")
			f.HostKey = ssh.FingerprintSHA256(offered)
			if err := a.CheckHostKey(f); err == nil {
				t.Fatal("CheckHostKey passed a disagreeing fingerprint")
			}
			_, err := a.Check(context.Background(), f)
			hk := changedOf(t, err, ssh.FingerprintSHA256(recorded), ssh.FingerprintSHA256(offered))
			if hk.Presented != "" || d.dials != 0 {
				t.Fatalf("changed %+v after %d dials", hk, d.dials)
			}
			f.HostKey = ssh.FingerprintSHA256(recorded)
			if err := a.CheckHostKey(f); err != nil {
				t.Fatal(err)
			}
			if _, err := a.Check(context.Background(), f); err != nil {
				t.Fatalf("an agreeing fingerprint was refused: %v", err)
			}
		})
	}
}

// With no record at all, a fingerprint on the form is compared with the
// key the box presents on first contact, as before.
func TestAFormHostKeyOnFirstContactIsComparedWithThePresentedKey(t *testing.T) {
	key, other := hostKey(t), hostKey(t)
	d := &keyDialer{key: key}
	a := withKeyDialer(t, d)
	f := agentForm("203.0.113.9")
	f.HostKey = ssh.FingerprintSHA256(other)
	_, err := a.Check(context.Background(), f)
	var ce *flow.CodedError
	if !errors.As(err, &ce) || ce.Code != "host-key-mismatch" {
		t.Fatalf("err = %v, want host-key-mismatch", err)
	}
	f.HostKey = ssh.FingerprintSHA256(key)
	if _, err := a.Check(context.Background(), f); err != nil {
		t.Fatal(err)
	}
}

// A check that adopts the key a person confirmed replaces it in
// known_hosts and on the listed row, and plain dials then pass.
func TestAdoptingAHostKeyReplacesKnownHostsAndTheRow(t *testing.T) {
	old, rebuilt := hostKey(t), hostKey(t)
	d := &keyDialer{key: old}
	a := withKeyDialer(t, d)
	if _, err := a.Check(context.Background(), agentForm("203.0.113.9")); err != nil {
		t.Fatal(err)
	}
	listRow(t, a, "203.0.113.9", ssh.FingerprintSHA256(old))
	d.key = rebuilt
	f := agentForm("203.0.113.9")
	f.HostKey, f.AdoptHostKey = ssh.FingerprintSHA256(rebuilt), true
	if _, err := a.Check(context.Background(), f); err != nil {
		t.Fatalf("adopt: %v", err)
	}
	if known, _ := d.hk.Recorded("203.0.113.9", 22); known != ssh.FingerprintSHA256(rebuilt) {
		t.Fatalf("known_hosts holds %s", known)
	}
	rows, _ := a.Servers.Load()
	if len(rows) != 1 || rows[0].HostKey != ssh.FingerprintSHA256(rebuilt) {
		t.Fatalf("rows %+v", rows)
	}
	if _, err := a.Check(context.Background(), agentForm("203.0.113.9")); err != nil {
		t.Fatalf("a plain check after the adoption: %v", err)
	}
	// Adopting never happens outside Check.
	d.key = old
	f.HostKey = ssh.FingerprintSHA256(old)
	if _, err := a.ResetSecondFactor(context.Background(), f, "carol", func(flow.Event) {}); err == nil {
		t.Fatal("a reset adopted a key")
	}
	if known, _ := d.hk.Recorded("203.0.113.9", 22); known != ssh.FingerprintSHA256(rebuilt) {
		t.Fatalf("known_hosts holds %s", known)
	}
}

// known_hosts is under the config directory.
func TestTheHostKeyFileIsTheConfigDirectorys(t *testing.T) {
	d := &keyDialer{key: hostKey(t)}
	a := withKeyDialer(t, d)
	a.Check(context.Background(), agentForm("203.0.113.9"))
	if d.hk.Path != filepath.Join(a.ConfigDir, "known_hosts") {
		t.Fatalf("path %s", d.hk.Path)
	}
}

// quietHealth makes a's health probe answer at once with nothing, so
// AddExisting records only what the SSH check learned.
func quietHealth(a *Actions) {
	a.Downloads.Base = "http://127.0.0.1:1/"
	a.Health = func(context.Context, string) (apibase.HealthInfo, error) {
		return apibase.HealthInfo{}, context.DeadlineExceeded
	}
}

// Adding a server on first contact stores the key the box presented on
// its row, so the row pins it: a later dial after known_hosts lost the
// host's line still refuses another key.
func TestAddExistingStoresTheHostKeyItLearned(t *testing.T) {
	key, other := hostKey(t), hostKey(t)
	d := &keyDialer{key: key}
	a := withKeyDialer(t, d)
	quietHealth(a)
	row, err := a.AddExisting(context.Background(), agentForm("203.0.113.9"))
	if err != nil {
		t.Fatal(err)
	}
	if row.HostKey != ssh.FingerprintSHA256(key) {
		t.Fatalf("row host key %q, want %s", row.HostKey, ssh.FingerprintSHA256(key))
	}
	if rows, _ := a.Servers.Load(); len(rows) != 1 || rows[0].HostKey != ssh.FingerprintSHA256(key) {
		t.Fatalf("stored rows %+v", rows)
	}
	if err := os.Remove(a.knownHostsPath()); err != nil {
		t.Fatal(err)
	}
	d.key = other
	_, err = a.Check(context.Background(), agentForm("203.0.113.9"))
	changedOf(t, err, ssh.FingerprintSHA256(key), ssh.FingerprintSHA256(other))
	if known, _ := d.hk.Recorded("203.0.113.9", 22); known != "" {
		t.Fatalf("a refused key was recorded: %s", known)
	}
	d.key = key
	if _, err := a.Check(context.Background(), agentForm("203.0.113.9")); err != nil {
		t.Fatalf("the pinned key was refused: %v", err)
	}
}

// A passing check stores the verified key on a listed row that records
// none, and leaves a row that records one as it is.
func TestAPassingCheckBackfillsARowWithNoHostKey(t *testing.T) {
	key := hostKey(t)
	d := &keyDialer{key: key}
	a := withKeyDialer(t, d)
	listRow(t, a, "203.0.113.9", "")
	listRow(t, a, "198.51.100.4", ssh.FingerprintSHA256(key))
	for _, host := range []string{"203.0.113.9", "198.51.100.4"} {
		if _, err := a.Check(context.Background(), agentForm(host)); err != nil {
			t.Fatal(err)
		}
	}
	rows, _ := a.Servers.Load()
	if len(rows) != 2 {
		t.Fatalf("rows %+v", rows)
	}
	for _, r := range rows {
		if r.HostKey != ssh.FingerprintSHA256(key) {
			t.Fatalf("row %s host key %q", r.Host, r.HostKey)
		}
	}
}
