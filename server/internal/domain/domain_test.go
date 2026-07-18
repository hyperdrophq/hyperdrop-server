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

func TestRemove(t *testing.T) {
	m, _ := newTestManager(t, "203.0.113.7")
	if err := m.Set(context.Background(), "drop.example.com"); err != nil {
		t.Fatal(err)
	}
	if err := m.Remove(); err != nil {
		t.Fatal(err)
	}
	if m.Current() != "" {
		t.Fatalf("current = %q after Remove", m.Current())
	}
	if _, err := os.Stat(m.Path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("domain file should be gone, stat err=%v", err)
	}
	if err := m.Remove(); err != nil {
		t.Fatalf("second Remove must be idempotent, got %v", err)
	}
}

func TestManageErrorKeepsState(t *testing.T) {
	m, _ := newTestManager(t, "203.0.113.7")
	m.Manage = func(string) error { return errors.New("acme down") }
	err := m.Set(context.Background(), "drop.example.com")
	if err == nil {
		t.Fatal("want error from Manage")
	}
	if m.Current() != "drop.example.com" {
		t.Fatalf("state should persist despite Manage error, got %q", m.Current())
	}
}
