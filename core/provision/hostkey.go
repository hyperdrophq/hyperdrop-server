package provision

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

// Host keys are verified trust-on-first-use, the same shape the HTTPS side
// already uses for a server's identity (ServerEntry.ServerID).
//
// Not verifying them at all is not an option: the callback runs BEFORE
// authentication, so an unverified dial hands whatever answered the TCP
// connect a VPS root password (setup --password-stdin) and, on every path,
// HYPERDROP_ADMIN_PASSWORD plus a shell script that the target runs as root.
// The binary's sha256 does not help: the client ships the expected hash over
// the same connection, which makes it a truncation check, not an authenticity
// one.
//
// First contact with a freshly created VPS genuinely has nothing to compare
// against, so it is recorded and reported rather than refused. Everything
// after it (every update, --check and adopt) is verified, which is where the
// repeated exposure was.

// HostKeyChangedError is returned when a host presents a different key than
// the one recorded for it. It is deliberately its own type: this is the one
// SSH failure that must never be retried or shrugged off. Path is the
// known_hosts file holding the recorded key. The sentence sends the reader
// to Server Management, where a person confirms a rebuilt box's new key (Check on
// its row shows the key and asks), so the record changes in known_hosts and
// on the row together.
type HostKeyChangedError struct {
	Host     string
	Expected string
	Got      string
	Path     string
}

func (e *HostKeyChangedError) Error() string {
	return fmt.Sprintf("host key changed for %s\n  expected %s\n  got      %s\n"+
		"Refusing to send credentials. If this server was rebuilt on purpose, "+
		"confirm its new key in HyperDrop Server Management: Check on the server's row "+
		"shows the key it now presents and asks whether to trust it.", e.Host, e.Expected, e.Got)
}

// ErrHostKeyMismatch marks a dial refused because the host presented a key
// other than the pinned fingerprint (HostKeys.Pin); detect it with
// errors.Is.
var ErrHostKeyMismatch = errors.New("host key does not match the pinned fingerprint")

// HostKeyMismatchError is a pin mismatch: Host presented Got where Pin was
// required. Its sentence names both fingerprints and it unwraps to
// ErrHostKeyMismatch.
type HostKeyMismatchError struct {
	Host string
	Pin  string
	Got  string
}

func (e *HostKeyMismatchError) Error() string {
	return fmt.Sprintf("host key for %s is %s, but %s was required", e.Host, e.Got, e.Pin)
}

func (e *HostKeyMismatchError) Unwrap() error { return ErrHostKeyMismatch }

// HostKeys verifies SSH host keys against a known_hosts file, learning a
// host's key on first contact.
type HostKeys struct {
	// Path is the known_hosts file. Empty uses the default location.
	Path string
	// Pin, when set, is a SHA256 fingerprint the host MUST present, for an
	// operator who read it off their provider's console. It closes the
	// first-contact window that TOFU inherently leaves open. A pin never
	// replaces a different recorded key by itself: that host is refused with
	// HostKeyChangedError unless Adopt is set.
	Pin string
	// Adopt lets a Pin that names the presented key replace a different key
	// recorded for the host. It is set only once a person has confirmed that
	// key as the host's new one; without a Pin it adopts nothing.
	Adopt bool
	// OnLearn is called with the fingerprint when a host is recorded for the
	// first time, so the CLI and the app can show it.
	OnLearn func(fingerprint string)

	mu sync.Mutex
}

// DefaultKnownHostsPath is where host keys are recorded, beside the rest of
// the client's state; HYPERDROP_CONFIG_DIR moves it with the registry.
func DefaultKnownHostsPath() string {
	if d := strings.TrimSpace(os.Getenv("HYPERDROP_CONFIG_DIR")); d != "" {
		return filepath.Join(d, "known_hosts")
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "known_hosts"
	}
	return filepath.Join(home, ".config", "hyperdrop", "known_hosts")
}

func (h *HostKeys) path() string {
	if h.Path != "" {
		return h.Path
	}
	return DefaultKnownHostsPath()
}

// hostLine is the address form knownhosts uses as a lookup key. A non-default
// port is part of a host's identity, and knownhosts spells that "[host]:port".
func hostLine(host string, port int) string {
	return knownhosts.Normalize(net.JoinHostPort(host, strconv.Itoa(port)))
}

// Known reports whether this host already has a recorded key.
func (h *HostKeys) Known(host string, port int) bool {
	data, err := os.ReadFile(h.path())
	if err != nil {
		return false
	}
	addr := hostLine(host, port)
	for line := range strings.SplitSeq(string(data), "\n") {
		if fields := strings.Fields(line); len(fields) >= 3 && fields[0] == addr {
			return true
		}
	}
	return false
}

// Callback returns the ssh.HostKeyCallback for one dial to host:port.
func (h *HostKeys) Callback(host string, port int) ssh.HostKeyCallback {
	return func(hostname string, remote net.Addr, key ssh.PublicKey) error {
		fp := ssh.FingerprintSHA256(key)
		addr := hostLine(host, port)

		if h.Pin != "" && !strings.EqualFold(h.Pin, fp) {
			return &HostKeyMismatchError{Host: addr, Pin: h.Pin, Got: fp}
		}

		h.mu.Lock()
		defer h.mu.Unlock()

		// A pin naming this exact key replaces a different recorded one only
		// with Adopt: a person confirmed it as the key of a server rebuilt
		// on purpose (same address, new key). A fingerprint alone is
		// something anybody can read off a refusal, so it is never enough.
		adopting := h.Adopt && h.Pin != "" && strings.EqualFold(h.Pin, fp)
		switch expected, err := h.lookup(addr); {
		case err != nil:
			return err
		case expected == fp:
			return nil // already known and unchanged
		case expected != "" && !adopting:
			return &HostKeyChangedError{Host: addr, Expected: expected, Got: fp, Path: h.path()}
		case expected != "":
			if err := h.forget(addr); err != nil {
				return fmt.Errorf("replacing the recorded host key for %s: %w", addr, err)
			}
		}
		if err := h.record(addr, key); err != nil {
			return fmt.Errorf("recording host key for %s: %w", addr, err)
		}
		if h.OnLearn != nil {
			h.OnLearn(fp)
		}
		return nil
	}
}

// Recorded is the fingerprint known_hosts holds for host:port, or "" when
// it holds none.
func (h *HostKeys) Recorded(host string, port int) (string, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.lookup(hostLine(host, port))
}

// lookup returns the fingerprint recorded for addr, or "" when the host is
// unknown. Callers hold h.mu.
func (h *HostKeys) lookup(addr string) (string, error) {
	data, err := os.ReadFile(h.path())
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	for line := range strings.SplitSeq(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 3 || fields[0] != addr {
			continue
		}
		stored, _, _, _, err := ssh.ParseAuthorizedKey([]byte(strings.Join(fields[1:], " ")))
		if err != nil {
			continue // an unreadable line is not a match; a real one may follow
		}
		return ssh.FingerprintSHA256(stored), nil
	}
	return "", nil
}

// forget drops every recorded key for addr, so record can write the new one.
// Callers hold h.mu.
func (h *HostKeys) forget(addr string) error {
	data, err := os.ReadFile(h.path())
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var kept []string
	for line := range strings.SplitSeq(string(data), "\n") {
		if fields := strings.Fields(line); len(fields) >= 3 && fields[0] == addr {
			continue
		}
		if strings.TrimSpace(line) != "" {
			kept = append(kept, line)
		}
	}
	out := strings.Join(kept, "\n")
	if out != "" {
		out += "\n"
	}
	// Atomic (tmp + rename): a crash mid-rewrite must not truncate the whole
	// trust store - every recorded host key would be lost and every server
	// would be back to first-contact trust.
	p := h.path()
	tmp, err := os.CreateTemp(filepath.Dir(p), ".known_hosts-*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name()) // no-op once renamed
	if _, err := tmp.Write([]byte(out)); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), p)
}

// record appends addr's key in known_hosts format. Callers hold h.mu.
func (h *HostKeys) record(addr string, key ssh.PublicKey) error {
	p := h.path()
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(p, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = fmt.Fprintln(f, knownhosts.Line([]string{addr}, key))
	return err
}
