package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"path/filepath"
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/caddyserver/certmagic"

	"hyperdrop/server/internal/api"
	"hyperdrop/server/internal/certpair"
	"hyperdrop/server/internal/domain"
	"hyperdrop/server/internal/forward"
)

// oldCertRig is a forwardCerts over real stores, with management recorded
// instead of performed and DNS answered from a table.
type oldCertRig struct {
	c   *forwardCerts
	fwd *forward.Store
	dom *domain.Manager
	now time.Time

	mu        sync.Mutex
	managed   []string
	unmanaged []string
	records   map[string]string
	manageErr error
}

func newOldCertRig(t *testing.T, ip, current string) *oldCertRig {
	t.Helper()
	dir := t.TempDir()
	fwd, err := forward.Load(filepath.Join(dir, "forwards"))
	if err != nil {
		t.Fatal(err)
	}
	dom, err := domain.Load(filepath.Join(dir, "domain"), ip)
	if err != nil {
		t.Fatal(err)
	}
	dom.BehindNAT = ip == ""
	r := &oldCertRig{fwd: fwd, dom: dom, now: time.Unix(1_800_000_000, 0), records: map[string]string{}}
	dom.Lookup = func(_ context.Context, host string) ([]net.IP, error) {
		r.mu.Lock()
		defer r.mu.Unlock()
		if ip, ok := r.records[host]; ok {
			return []net.IP{net.ParseIP(ip)}, nil
		}
		return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	}
	if err := dom.Adopt(current); err != nil {
		t.Fatal(err)
	}
	r.c = newForwardCerts(fwd, dom,
		func(d string) error {
			r.mu.Lock()
			defer r.mu.Unlock()
			if r.manageErr != nil {
				return r.manageErr
			}
			r.managed = append(r.managed, d)
			return nil
		},
		func(d string) {
			r.mu.Lock()
			defer r.mu.Unlock()
			r.unmanaged = append(r.unmanaged, d)
		})
	r.c.now = func() time.Time { return r.now }
	return r
}

func (r *oldCertRig) point(d, ip string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.records[d], r.records[api.ShareHost(d)] = ip, ip
}

func (r *oldCertRig) state(t *testing.T, d string) forward.Entry {
	t.Helper()
	e, ok := r.fwd.Get(d)
	if !ok {
		t.Fatalf("%s is not listed", d)
	}
	return e
}

func TestTheOldAddressIsManagedAtBoot(t *testing.T) {
	r := newOldCertRig(t, "203.0.113.7", "new.example.com")
	_ = r.fwd.Put(forward.Entry{Domain: "old.example.com", Kind: forward.KindOwn})
	r.point("old.example.com", "203.0.113.7")
	r.c.check(context.Background())
	r.c.check(context.Background())
	if !reflect.DeepEqual(r.managed, []string{"old.example.com"}) {
		t.Fatalf("managed = %v, want the old address once", r.managed)
	}
	if e := r.state(t, "old.example.com"); e.State != forward.StateForwarding {
		t.Fatalf("entry = %+v", e)
	}
}

func TestAManageFailureIsNotFatalAndIsTriedAgain(t *testing.T) {
	r := newOldCertRig(t, "203.0.113.7", "new.example.com")
	_ = r.fwd.Put(forward.Entry{Domain: "old.hyperdrop.link", Kind: forward.KindFree, Name: "old", Token: "t"})
	r.manageErr = errors.New("storage is read-only")
	r.c.check(context.Background())
	r.manageErr = nil
	r.c.check(context.Background())
	if !reflect.DeepEqual(r.managed, []string{"old.hyperdrop.link"}) {
		t.Fatalf("managed = %v", r.managed)
	}
}

func TestAnOwnDomainWhoseRecordsLeftWaitsAndResumes(t *testing.T) {
	r := newOldCertRig(t, "203.0.113.7", "new.example.com")
	_ = r.fwd.Put(forward.Entry{Domain: "old.example.com", Kind: forward.KindOwn})
	r.point("old.example.com", "203.0.113.7")
	r.c.check(context.Background())

	// Only the file origin's record moves: the pair still waits.
	r.mu.Lock()
	r.records["files.old.example.com"] = "198.51.100.1"
	r.mu.Unlock()
	r.c.check(context.Background())
	e := r.state(t, "old.example.com")
	if e.State != forward.StateWaiting || e.Detail != "files.old.example.com no longer points at this server" || e.CheckedAt != r.now.Unix() {
		t.Fatalf("entry = %+v", e)
	}
	if !reflect.DeepEqual(r.unmanaged, []string{"old.example.com"}) {
		t.Fatalf("unmanaged = %v", r.unmanaged)
	}
	r.c.check(context.Background())
	if len(r.unmanaged) != 1 {
		t.Fatalf("a waiting domain was unmanaged again: %v", r.unmanaged)
	}

	r.point("old.example.com", "203.0.113.7")
	r.c.check(context.Background())
	if e := r.state(t, "old.example.com"); e.State != forward.StateForwarding || e.Detail != "" {
		t.Fatalf("entry after the records returned = %+v", e)
	}
	if !reflect.DeepEqual(r.managed, []string{"old.example.com", "old.example.com"}) {
		t.Fatalf("managed = %v, want it managed again", r.managed)
	}
}

// Behind a router the comparison address is the one the reachability probe
// saw the server leave from.
func TestBehindARouterTheProbedAddressIsTheEvidence(t *testing.T) {
	r := newOldCertRig(t, "", "new.example.com")
	r.dom.SetPublicIP("198.51.100.20")
	_ = r.fwd.Put(forward.Entry{Domain: "old.example.com", Kind: forward.KindOwn})
	r.point("old.example.com", "203.0.113.7")
	r.c.check(context.Background())
	if e := r.state(t, "old.example.com"); e.State != forward.StateWaiting {
		t.Fatalf("entry = %+v", e)
	}
	r.point("old.example.com", "198.51.100.20")
	r.c.check(context.Background())
	if e := r.state(t, "old.example.com"); e.State != forward.StateForwarding {
		t.Fatalf("entry = %+v", e)
	}
}

// With no address to compare against, ACME arbitrates: three failures in a
// row put the domain in waiting, and its certificate is tried again a week
// later.
func TestWithNoAddressKnownThreeFailuresWait(t *testing.T) {
	r := newOldCertRig(t, "", "new.example.com")
	_ = r.fwd.Put(forward.Entry{Domain: "old.example.com", Kind: forward.KindOwn})
	r.c.check(context.Background())
	if e := r.state(t, "old.example.com"); e.State != forward.StateForwarding || len(r.managed) != 1 {
		t.Fatalf("entry = %+v, managed %v", e, r.managed)
	}
	failed := map[string]any{"identifier": "old.example.com", "error": errors.New("no valid A records")}
	r.c.event("cert_failed", failed)
	r.c.event("cert_failed", failed)
	r.c.event("cert_obtained", map[string]any{"identifier": "old.example.com"})
	r.c.event("cert_failed", failed)
	r.c.event("cert_failed", failed)
	r.c.check(context.Background())
	if e := r.state(t, "old.example.com"); e.State != forward.StateForwarding {
		t.Fatalf("two failures after a success waited: %+v", e)
	}
	r.c.event("cert_failed", failed)
	select {
	case <-r.c.wake:
	default:
		t.Fatal("the third failure asked for no check")
	}
	r.c.check(context.Background())
	e := r.state(t, "old.example.com")
	if e.State != forward.StateWaiting || e.Detail != "its certificate could not be renewed" || len(r.unmanaged) != 1 {
		t.Fatalf("entry = %+v, unmanaged %v", e, r.unmanaged)
	}
	r.now = r.now.Add(forwardCertRetry - time.Hour)
	r.c.check(context.Background())
	if len(r.managed) != 1 {
		t.Fatalf("retried inside the week: %v", r.managed)
	}
	r.now = r.now.Add(2 * time.Hour)
	r.c.check(context.Background())
	if e := r.state(t, "old.example.com"); e.State != forward.StateForwarding || len(r.managed) != 2 {
		t.Fatalf("entry after a week = %+v, managed %v", e, r.managed)
	}
}

func TestAnEndedOldAddressLeavesManagement(t *testing.T) {
	r := newOldCertRig(t, "203.0.113.7", "new.example.com")
	_ = r.fwd.Put(forward.Entry{Domain: "old.hyperdrop.link", Kind: forward.KindFree, Name: "old", Token: "t"})
	r.c.check(context.Background())
	if !r.c.old("old.hyperdrop.link") || !r.c.old("files.old.hyperdrop.link") || r.c.old("new.example.com") {
		t.Fatal("old() does not tell the old address from the current one")
	}
	// Unlisted without a word to the keeper (the API's Stop forwarding
	// tells it; this is the daily check finding it gone).
	_, _, _ = r.fwd.Remove("old.hyperdrop.link")
	r.c.check(context.Background())
	if !reflect.DeepEqual(r.unmanaged, []string{"old.hyperdrop.link"}) || r.c.old("old.hyperdrop.link") {
		t.Fatalf("unmanaged = %v", r.unmanaged)
	}
	r.c.ended("old.hyperdrop.link")
	if len(r.unmanaged) != 1 {
		t.Fatalf("ended twice: %v", r.unmanaged)
	}
}

// Moving back makes the old address current: its certificate stays managed
// and its events describe the current domain again.
func TestMovingBackKeepsTheCertificateManaged(t *testing.T) {
	r := newOldCertRig(t, "203.0.113.7", "b.example.com")
	_ = r.fwd.Put(forward.Entry{Domain: "a.example.com", Kind: forward.KindOwn})
	r.point("a.example.com", "203.0.113.7")
	r.c.check(context.Background())
	if err := r.dom.Adopt("a.example.com"); err != nil {
		t.Fatal(err)
	}
	_, _, _ = r.fwd.Remove("a.example.com")
	_ = r.fwd.Put(forward.Entry{Domain: "b.example.com", Kind: forward.KindOwn})
	r.point("b.example.com", "203.0.113.7")
	r.c.moved("b.example.com", "a.example.com")
	r.c.check(context.Background())
	if r.unmanaged != nil {
		t.Fatalf("unmanaged = %v", r.unmanaged)
	}
	if r.c.old("a.example.com") || !r.c.old("b.example.com") {
		t.Fatal("the swap is not reflected in old()")
	}
}

// fixedIssuer names the storage folder a seeded certificate lives in.
type fixedIssuer struct{}

func (fixedIssuer) Issue(context.Context, *x509.CertificateRequest) (*certmagic.IssuedCertificate, error) {
	return nil, errors.New("this issuer issues nothing")
}
func (fixedIssuer) IssuerKey() string { return "test-issuer" }

// seedPair stores a self-signed certificate for domain and its file origin
// under domain, whose first name is the file origin, as a CA that sorts the
// names emits it for most domains.
func seedPair(t *testing.T, storage certmagic.Storage, domainName string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	names := []string{api.ShareHost(domainName), domainName}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{},
		DNSNames: names, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(30 * 24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	meta, _ := json.Marshal(map[string]any{"sans": names})
	ctx := context.Background()
	for k, v := range map[string][]byte{
		certmagic.StorageKeys.SiteCert("test-issuer", domainName):       pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		certmagic.StorageKeys.SitePrivateKey("test-issuer", domainName): pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}),
		certmagic.StorageKeys.SiteMeta("test-issuer", domainName):       meta,
	} {
		if err := storage.Store(ctx, k, v); err != nil {
			t.Fatal(err)
		}
	}
}

// The unmanage boot wires removes a pair by its app domain. The cached
// certificate's first name is the file origin, and the removal still finds
// it, because the cache indexes a certificate under every name it carries.
// The current domain's pair, managed beside it, is untouched.
func TestUnmanagingAnOldPairRemovesBothHostsAndNothingElse(t *testing.T) {
	const old, current = "zeta.example.com", "share.example.com"
	managed := certpair.NewSubjects(api.ShareHost)
	storage := certpair.NewFileOriginAlias(&certmagic.FileStorage{Path: t.TempDir()}, managed)
	var cfg *certmagic.Config
	cache := certmagic.NewCache(certmagic.CacheOptions{
		GetConfigForCert:   func(certmagic.Certificate) (*certmagic.Config, error) { return cfg, nil },
		RenewCheckInterval: time.Hour,
	})
	t.Cleanup(cache.Stop)
	cfg = certmagic.New(cache, certmagic.Config{Storage: storage, SubjectTransformer: managed.Subject,
		Issuers: []certmagic.Issuer{fixedIssuer{}}})
	ctx := context.Background()
	for _, d := range []string{old, current} {
		seedPair(t, storage, d)
		managed.Add(d)
		if _, err := cfg.CacheManagedCertificate(ctx, d); err != nil {
			t.Fatalf("caching %s: %v", d, err)
		}
	}
	cached := cache.AllMatchingCertificates(old)
	if len(cached) != 1 || cached[0].Names[0] != api.ShareHost(old) {
		t.Fatalf("the seeded pair's names are %v; the test needs the file origin first", cached)
	}

	// What setupCertificates wires as forwardCerts.unmanage.
	cache.RemoveManaged([]certmagic.SubjectIssuer{{Subject: old}})
	managed.Remove(old)

	for _, host := range []string{old, api.ShareHost(old)} {
		if got := cache.AllMatchingCertificates(host); len(got) != 0 {
			t.Fatalf("%s is still served a certificate", host)
		}
	}
	if _, ok := managed.AppDomain(api.ShareHost(old)); ok {
		t.Fatal("the old file origin still maps to its domain")
	}
	for _, host := range []string{current, api.ShareHost(current)} {
		if got := cache.AllMatchingCertificates(host); len(got) != 1 {
			t.Fatalf("%s lost its certificate with the old pair", host)
		}
	}
	if app, ok := managed.AppDomain(api.ShareHost(current)); !ok || app != current {
		t.Fatal("the current file origin lost its mapping")
	}
}
