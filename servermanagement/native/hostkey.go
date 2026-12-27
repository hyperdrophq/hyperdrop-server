package native

import (
	"errors"
	"net"
	"path/filepath"
	"strconv"
	"strings"

	"hyperdrop/core/provision"
	"hyperdrop/servermanagement/flow"
	"hyperdrop/servermanagement/servers"
)

// The SSH host key a dial requires. Server Management records a box's key in
// known_hosts on first contact and, for a listed server, as the row's
// HostKey. Every dial compares the presented key with both: the form's
// HostKey is the pin when set, else the listed row's, and known_hosts
// refuses a key other than the one it holds. A fingerprint on the form
// never replaces a recorded key: one that disagrees with the record is
// refused before anything dials. Only a check whose form has AdoptHostKey
// set (a Server Management window, once a person confirmed the key the box
// presented) replaces the record, in known_hosts and on the row.

// dialPlan is the host key check of one dial.
type dialPlan struct {
	hk *provision.HostKeys
	// addr is the box's host:port.
	addr string
	// recorded is set when the pin is the key Server Management recorded for the
	// box (known_hosts or the listed row), so a dial refused on it is a
	// changed key rather than a mismatch with a fingerprint given for a
	// first contact.
	recorded bool
}

// knownHostsPath is where Server Management records host keys.
func (a *Actions) knownHostsPath() string { return filepath.Join(a.ConfigDir, "known_hosts") }

// rowHostKey is the fingerprint the listed row for host and port stores,
// or "" when the host is not listed, stores none, or the list cannot be
// read (the reset's and removal's guard refuses that list on its own).
func (a *Actions) rowHostKey(host string, port int) string {
	rows, err := a.Servers.Load()
	if err != nil {
		return ""
	}
	row, ok := servers.Find(rows, targetKey(host, port))
	if !ok {
		return ""
	}
	return row.HostKey
}

// plan is the host key check for one dial to the connection f names, with
// onLearn hearing a key recorded on first contact. adopt lets f.HostKey
// replace the recorded key (Check with f.AdoptHostKey). A form fingerprint
// that disagrees with the record is refused (flow.HostKeyChanged, nothing
// presented) before anything dials.
func (a *Actions) plan(f flow.ConnectForm, onLearn func(string), adopt bool) (dialPlan, error) {
	hk := &provision.HostKeys{Path: a.knownHostsPath(), OnLearn: onLearn}
	p := dialPlan{hk: hk, addr: net.JoinHostPort(f.Host, strconv.Itoa(f.Port))}
	if adopt {
		if f.HostKey == "" {
			return p, &flow.CodedError{Code: "bad-target", Message: "trusting a new host key needs the key to trust"}
		}
		hk.Pin, hk.Adopt = f.HostKey, true
		return p, nil
	}
	row := a.rowHostKey(f.Host, f.Port)
	known, err := hk.Recorded(f.Host, f.Port)
	if err != nil {
		return p, err
	}
	if f.HostKey != "" {
		for _, rec := range []string{row, known} {
			if rec != "" && !strings.EqualFold(rec, f.HostKey) {
				return p, &flow.HostKeyChanged{Host: p.addr, Recorded: rec}
			}
		}
		hk.Pin = f.HostKey
		p.recorded = row != "" || known != ""
		return p, nil
	}
	if row != "" {
		hk.Pin, p.recorded = row, true
	}
	return p, nil
}

// CheckHostKey refuses, with flow.HostKeyChanged and before anything
// dials, a connection form whose HostKey disagrees with the fingerprint
// known_hosts or the listed row records for its host.
func (a *Actions) CheckHostKey(f flow.ConnectForm) error {
	if f.Port == 0 {
		f.Port = 22
	}
	_, err := a.plan(f, nil, false)
	return err
}

// dialer is the SSH transport verifying host keys through p.
func (a *Actions) dialer(p dialPlan) provision.Dialer { return a.Dial(p.hk) }

// sshError is err as the flow places it: a refused credential is ssh-auth,
// which lands on the credential field; a key other than the one Server
// Management recorded for the box is flow.HostKeyChanged (host-key-changed, the
// presented key kept off its message); a key other than a fingerprint
// given for a first contact is host-key-mismatch, which keeps its
// sentence.
func (p dialPlan) sshError(err error) error {
	var changed *provision.HostKeyChangedError
	var mismatch *provision.HostKeyMismatchError
	switch {
	case errors.Is(err, provision.ErrAuth):
		return &flow.CodedError{Code: "ssh-auth", Message: err.Error()}
	case errors.As(err, &changed):
		return &flow.HostKeyChanged{Host: p.addr, Recorded: changed.Expected, Presented: changed.Got}
	case errors.As(err, &mismatch) && p.recorded:
		return &flow.HostKeyChanged{Host: p.addr, Recorded: mismatch.Pin, Presented: mismatch.Got}
	case errors.Is(err, provision.ErrHostKeyMismatch):
		return &flow.CodedError{Code: "host-key-mismatch", Message: err.Error()}
	}
	return err
}

// recordHostKey stores fingerprint on the listed row for host and port:
// replace set (a person adopted the key) overwrites the row's key, and
// otherwise only a row that records none takes it. Without replace, an
// unlisted host, a row that already holds a key, or a list that cannot be
// read changes nothing and writes nothing.
func (a *Actions) recordHostKey(host string, port int, fingerprint string, replace bool) error {
	if !replace {
		rows, err := a.Servers.Load()
		if err != nil {
			return nil
		}
		if row, ok := servers.Find(rows, targetKey(host, port)); !ok || row.HostKey != "" {
			return nil
		}
	}
	return a.Servers.Update(func(rows []servers.Row) ([]servers.Row, error) {
		row, ok := servers.Find(rows, targetKey(host, port))
		if !ok || (!replace && row.HostKey != "") {
			return rows, nil
		}
		for i := range rows {
			if rows[i].ID == row.ID {
				rows[i].HostKey = fingerprint
			}
		}
		return rows, nil
	})
}
