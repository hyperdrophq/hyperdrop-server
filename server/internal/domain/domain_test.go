package domain

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"testing"
)

func TestValid(t *testing.T) {
	good := []string{"drop.example.com", "example.co.uk", "xn--bcher-kva.example",
		"a.b.c.example.com", "1drop.example.com"}
	for _, d := range good {
		if !Valid(d) {
			t.Errorf("Valid(%q) = false, want true", d)
		}
	}
	long := "a"
	for len(long) < 64 {
		long += "a"
	}
	bad := []string{"", "example", ".example.com", "example.com.", "example..com",
		"203.0.113.7", "-bad.example.com", "bad-.example.com", "un_der.example.com",
		long + ".example.com", "drop.example.com:443", "http://drop.example.com"}
	for _, d := range bad {
		if Valid(d) {
			t.Errorf("Valid(%q) = true, want false", d)
		}
	}
}

func lookupReturning(ips ...string) func(context.Context, string) ([]net.IP, error) {
	return func(context.Context, string) ([]net.IP, error) {
		var out []net.IP
		for _, s := range ips {
			out = append(out, net.ParseIP(s))
		}
		return out, nil
	}
}

func newTestManager(t *testing.T, ip string) (*Manager, *[]string) {
	t.Helper()
	managed := &[]string{}
	m, err := Load(filepath.Join(t.TempDir(), "domain"), ip)
	if err != nil {
		t.Fatal(err)
	}
	m.Lookup = lookupReturning(ip)
	m.Manage = func(d string) error { *managed = append(*managed, d); return nil }
	return m, managed
}

func TestLoadMissingFile(t *testing.T) {
	m, err := Load(filepath.Join(t.TempDir(), "domain"), "203.0.113.7")
	if err != nil || m.Current() != "" {
		t.Fatalf("Load missing: err=%v current=%q", err, m.Current())
	}
}

func TestLoadExistingFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "domain")
	os.WriteFile(path, []byte("drop.example.com\n"), 0o600)
	m, err := Load(path, "203.0.113.7")
	if err != nil || m.Current() != "drop.example.com" {
		t.Fatalf("Load existing: err=%v current=%q", err, m.Current())
	}
}

func TestSetPersistsAndManages(t *testing.T) {
	m, managed := newTestManager(t, "203.0.113.7")
	if err := m.Set(context.Background(), "Drop.Example.com."); err != nil {
		t.Fatal(err)
	}
	if m.Current() != "drop.example.com" {
		t.Fatalf("current = %q, want normalized drop.example.com", m.Current())
	}
	data, err := os.ReadFile(m.Path)
	if err != nil || string(data) != "drop.example.com\n" {
		t.Fatalf("persisted %q err=%v", data, err)
	}
	if len(*managed) != 1 || (*managed)[0] != "drop.example.com" {
		t.Fatalf("managed = %v", *managed)
	}
	// Idempotent re-set.
	if err := m.Set(context.Background(), "drop.example.com"); err != nil {
		t.Fatal(err)
	}
}

func TestSetRejectsBadDomain(t *testing.T) {
	m, _ := newTestManager(t, "203.0.113.7")
	if err := m.Set(context.Background(), "not_a_domain"); !errors.Is(err, ErrBadDomain) {
		t.Fatalf("err = %v, want ErrBadDomain", err)
	}
}

func TestSetRequiresPublicIP(t *testing.T) {
	m, _ := newTestManager(t, "")
	if err := m.Set(context.Background(), "drop.example.com"); !errors.Is(err, ErrNoTLS) {
		t.Fatalf("err = %v, want ErrNoTLS", err)
	}
}

func TestSetChecksDNSPointsHere(t *testing.T) {
	m, _ := newTestManager(t, "203.0.113.7")
	m.Lookup = lookupReturning("198.51.100.1")
	err := m.Set(context.Background(), "drop.example.com")
	var np *ErrNotPointing
	if !errors.As(err, &np) {
		t.Fatalf("err = %v, want ErrNotPointing", err)
	}
	if np.Domain != "drop.example.com" || np.IP != "203.0.113.7" {
		t.Fatalf("ErrNotPointing = %+v", np)
	}
	if m.Current() != "" {
		t.Fatalf("failed Set must not record a domain, got %q", m.Current())
	}
}

func TestSetAcceptsMultipleARecordsContainingIP(t *testing.T) {
	m, _ := newTestManager(t, "203.0.113.7")
	m.Lookup = lookupReturning("198.51.100.1", "203.0.113.7")
	if err := m.Set(context.Background(), "drop.example.com"); err != nil {
		t.Fatal(err)
	}
}

func TestSetLookupError(t *testing.T) {
	m, _ := newTestManager(t, "203.0.113.7")
	m.Lookup = func(context.Context, string) ([]net.IP, error) {
		return nil, errors.New("SERVFAIL")
	}
	err := m.Set(context.Background(), "drop.example.com")
	var np *ErrNotPointing
	if !errors.As(err, &np) {
		t.Fatalf("lookup failure should read as not-pointing, got %v", err)
	}
}

func TestManageErrorLeavesStateUnset(t *testing.T) {
	m, _ := newTestManager(t, "203.0.113.7")
	m.Manage = func(string) error { return errors.New("acme down") }
	err := m.Set(context.Background(), "drop.example.com")
	if err == nil {
		t.Fatal("want error from Manage")
	}
	// Error responses never hide a committed mutation.
	if m.Current() != "" {
		t.Fatalf("state must stay unset on Manage error, got %q", m.Current())
	}
	if _, err := os.Stat(m.Path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("domain file must not be written on Manage error, stat err=%v", err)
	}
}

func TestLoadDropsInvalidPersistedDomain(t *testing.T) {
	path := filepath.Join(t.TempDir(), "domain")
	os.WriteFile(path, []byte("not a domain!!\n"), 0o600)
	m, err := Load(path, "203.0.113.7")
	if err != nil || m.Current() != "" {
		t.Fatalf("invalid persisted domain must be dropped: err=%v current=%q", err, m.Current())
	}
}

func TestIsCurrent(t *testing.T) {
	m, _ := newTestManager(t, "203.0.113.7")
	if err := m.Set(context.Background(), "drop.example.com"); err != nil {
		t.Fatal(err)
	}
	for _, host := range []string{"drop.example.com", "Drop.Example.COM", "drop.example.com."} {
		if !m.IsCurrent(host) {
			t.Errorf("IsCurrent(%q) = false, want true", host)
		}
	}
	for _, host := range []string{"other.example.com", "203.0.113.7", ""} {
		if m.IsCurrent(host) {
			t.Errorf("IsCurrent(%q) = true, want false", host)
		}
	}
}

// Adopt must NOT require the record to point here yet.
//
// During a migration cutover the domain still resolves to the SOURCE, and it
// only moves once this server can answer for it. Requiring the move first is a
// deadlock — which is exactly what a live cutover hit: "does not point at this
// server yet (resolves to <source>, need <destination>)".
func TestAdoptSkipsThePointsHereCheck(t *testing.T) {
	m, managed := newTestManager(t, "203.0.113.7")
	// Resolves somewhere else entirely — the source, mid-cutover.
	m.Lookup = lookupReturning("198.51.100.1")

	if err := m.Set(context.Background(), "drop.example.com"); err == nil {
		t.Fatal("Set accepted a domain pointing elsewhere — its check is the reason Adopt exists")
	}
	if err := m.Adopt("drop.example.com"); err != nil {
		t.Fatalf("Adopt refused a handover: %v", err)
	}
	if m.Current() != "drop.example.com" {
		t.Fatalf("Current() = %q after Adopt", m.Current())
	}
	if len(*managed) != 1 || (*managed)[0] != "drop.example.com" {
		t.Fatalf("certificate not managed after Adopt: %v", *managed)
	}
}

// Behind NAT there IS no local public IP — the router holds it and forwards
// 80/443 here — yet HTTPS mode is exactly what is being configured. Adopt
// must work with an empty IP when the manager knows it is behind NAT (the
// Synology boot: HYPERDROP_BEHIND_NAT=1, found live on DSM 7.3 when boot
// died on ErrNoTLS), while a plain-HTTP manager keeps refusing.
func TestAdoptWorksBehindNATWithNoIP(t *testing.T) {
	m, managed := newTestManager(t, "")
	if err := m.Adopt("drop.example.com"); !errors.Is(err, ErrNoTLS) {
		t.Fatalf("plain-HTTP adopt: err = %v, want ErrNoTLS", err)
	}
	m.BehindNAT = true
	if err := m.Adopt("drop.example.com"); err != nil {
		t.Fatalf("behind-NAT adopt refused: %v", err)
	}
	if m.Current() != "drop.example.com" {
		t.Fatalf("Current() = %q after behind-NAT adopt", m.Current())
	}
	if len(*managed) != 1 || (*managed)[0] != "drop.example.com" {
		t.Fatalf("certificate not managed: %v", *managed)
	}
}

// It still refuses nonsense — skipping the DNS check is not skipping validation.
func TestAdoptStillValidates(t *testing.T) {
	m, _ := newTestManager(t, "203.0.113.7")
	for _, bad := range []string{"", "example", "203.0.113.7", "http://drop.example.com"} {
		if err := m.Adopt(bad); err == nil {
			t.Fatalf("Adopt accepted %q", bad)
		}
	}
}

// The API can be constructed without a domain manager (the migrate
// destination does exactly that), and health asks every server for its domain.
// A nil Manager answers "no domain" rather than panicking mid-response.
func TestANilManagerHasNoDomain(t *testing.T) {
	var m *Manager
	if got := m.Current(); got != "" {
		t.Fatalf("Current() on a nil Manager = %q, want empty", got)
	}
	if m.IsCurrent("drop.example.com") {
		t.Fatal("a nil Manager must not claim any host")
	}
}
