//go:build acme

package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/caddyserver/certmagic"

	"hyperdrop/server/internal/api"
	"hyperdrop/server/internal/certpair"
)

// TestAnOldPairRenewsFailsAndLeavesWithoutTouchingTheCurrentPair holds two
// pairs in one cache, the way a server holds its current domain and its old
// address, and drives CertMagic's maintenance over them:
//
//  1. both pairs renew, each under its own order;
//  2. the old domain's records stop answering, its renewal fails, and the
//     current pair still renews and is served on both of its hosts;
//  3. the old pair leaves management the way setupCertificates wires
//     forwardCerts.unmanage (by its app domain, while the cached leaf's
//     first name is the file origin), after which neither old host is served
//     a certificate and the current pair is untouched.
//
// Run with, on any machine with Docker:
//
//	cd test/pebble && docker compose up -d
//	cd ../../server && go test -tags acme -run TestAnOldPairRenewsFailsAndLeavesWithoutTouchingTheCurrentPair -v .
//	cd ../test/pebble && docker compose down
func TestAnOldPairRenewsFailsAndLeavesWithoutTouchingTheCurrentPair(t *testing.T) {
	// Both sort after the `files.` label, so each cached leaf's first name
	// is its file origin.
	const old, current = "zulu-old.example.com", "share-new.example.com"

	root := fetchPebbleTrustRoot(t)
	hostIP := hostGatewayIPv4(t)
	for _, d := range []string{old, current} {
		pointChallengeDNSAt(t, d, hostIP)
		pointChallengeDNSAt(t, api.ShareHost(d), hostIP)
	}
	waitForFreePort(t, ":5002")
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM([]byte(root)) {
		t.Fatal("the pebble trust root is not valid PEM")
	}

	dataDir := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	managed := certpair.NewSubjects(api.ShareHost)
	keys := certpair.NewKeyRecorder(certmagic.DefaultKeyGenerator)
	storage := certpair.NewFileOriginAlias(
		&certmagic.FileStorage{Path: filepath.Join(dataDir, "certmagic")}, managed)

	var eventMu sync.Mutex
	failed := map[string]int{}
	var cfg *certmagic.Config
	cache := certmagic.NewCache(certmagic.CacheOptions{
		GetConfigForCert:   func(certmagic.Certificate) (*certmagic.Config, error) { return cfg, nil },
		RenewCheckInterval: time.Hour,
		Logger:             certmagic.Default.Logger,
	})
	t.Cleanup(cache.Stop)
	cfg = certmagic.New(cache, certmagic.Config{
		Storage:            storage,
		KeySource:          keys,
		SubjectTransformer: managed.Subject,
		RenewalWindowRatio: 1,
		Logger:             certmagic.Default.Logger,
		OnEvent: func(_ context.Context, event string, data map[string]any) error {
			if event == "cert_failed" {
				subject, _ := data["identifier"].(string)
				eventMu.Lock()
				failed[subject]++
				eventMu.Unlock()
			}
			return nil
		},
	})
	template := certmagic.ACMEIssuer{
		CA: pebbleDirectory, TestCA: pebbleDirectory, Agreed: true, TrustedRoots: pool,
		AltHTTPPort: 5002, DisableTLSALPNChallenge: true,
		Profile: certpair.DomainProfile, Logger: certmagic.Default.Logger,
	}
	acmeIssuer := certmagic.NewACMEIssuer(cfg, template)
	template.Profile = certpair.IPProfile
	ipIssuer := certmagic.NewACMEIssuer(cfg, template)
	cfg.Issuers = []certmagic.Issuer{
		certpair.NewPairIssuer(boulderOrdering{inner: acmeIssuer, keys: keys}, ipIssuer, keys, api.ShareHost),
	}
	issuerKey := cfg.Issuers[0].IssuerKey()
	storedAt := func(d string) string {
		return filepath.Join(dataDir, "certmagic", filepath.FromSlash(certmagic.StorageKeys.SiteCert(issuerKey, d)))
	}
	serial := func(d string) string {
		t.Helper()
		leaf, err := readLeafPEM(storedAt(d))
		if err != nil {
			t.Fatalf("no stored certificate for %s: %v", d, err)
		}
		return leaf.SerialNumber.String()
	}

	// Each domain is its own subject and its own order.
	for _, d := range []string{old, current} {
		managed.Add(d)
		if err := cfg.ManageSync(ctx, []string{d}); err != nil {
			t.Fatalf("obtaining the first certificate for %s: %v", d, err)
		}
		cached := cache.AllMatchingCertificates(d)
		if len(cached) != 1 || cached[0].Names[0] != api.ShareHost(d) {
			t.Fatalf("the cached leaf for %s carries %v; the test needs the file origin first", d, cached)
		}
		assertNoManagedFileOriginCertificate(t, dataDir, d)
	}

	// 1. Maintenance renews both pairs.
	oldFirst, currentFirst := serial(old), serial(current)
	if err := cache.RenewManagedCertificates(ctx); err != nil {
		t.Fatalf("maintenance renewal: %v", err)
	}
	oldSecond := waitForNewStoredLeaf(t, storedAt(old), oldFirst, 3*time.Minute)
	currentSecond := waitForNewStoredLeaf(t, storedAt(current), currentFirst, 3*time.Minute)
	if len(oldSecond.DNSNames) != 2 {
		t.Fatalf("the renewed old pair carries %v, want both of its hosts", oldSecond.DNSNames)
	}
	for _, sni := range []string{old, api.ShareHost(old)} {
		if served := waitForServedLeaf(t, cfg, sni, oldSecond.SerialNumber.String(), time.Minute); served.SerialNumber.Cmp(oldSecond.SerialNumber) != 0 {
			t.Fatalf("%s is not served the renewed old pair", sni)
		}
	}

	// 2. The old domain's records stop answering here: its file origin's
	// record is withdrawn, so it resolves to the DNS server's default, an
	// address where nothing serves the challenge. Pebble
	// reuses a still-valid authorization for about half of the orders it
	// sees, and an order that reuses both of the old pair's validates
	// nothing, so a round in which the old pair renewed anyway is run again.
	clearChallengeDNS(t, api.ShareHost(old))
	oldSerial, currentSerial := oldSecond.SerialNumber.String(), currentSecond.SerialNumber.String()
	oldFailed := false
	for round := 0; round < 12 && !oldFailed; round++ {
		if err := cache.RenewManagedCertificates(ctx); err != nil {
			t.Fatalf("maintenance renewal with a failing old pair: %v", err)
		}
		renewed := waitForNewStoredLeaf(t, storedAt(current), currentSerial, 3*time.Minute)
		currentSerial = renewed.SerialNumber.String()
		for _, sni := range []string{current, api.ShareHost(current)} {
			if served := waitForServedLeaf(t, cfg, sni, currentSerial, time.Minute); served.SerialNumber.String() != currentSerial {
				t.Fatalf("%s is served serial %s, want the renewed %s: the old pair's order held the current one back",
					sni, served.SerialNumber, currentSerial)
			}
		}
		for deadline := time.Now().Add(90 * time.Second); time.Now().Before(deadline); time.Sleep(time.Second) {
			eventMu.Lock()
			n, currentFailures := failed[old], failed[current]
			eventMu.Unlock()
			if currentFailures != 0 {
				t.Fatalf("the current pair reported %d failures", currentFailures)
			}
			if n > 0 {
				oldFailed = true
				break
			}
			if got := serial(old); got != oldSerial {
				t.Logf("round %d: Pebble reused the old pair's authorizations and renewed it; running another round", round)
				oldSerial = got
				break
			}
		}
	}
	if !oldFailed {
		t.Fatal("the old pair's renewal never failed, so the test did not observe a failing old order")
	}

	// 3. The old address stops forwarding.
	cache.RemoveManaged([]certmagic.SubjectIssuer{{Subject: old}})
	managed.Remove(old)
	for _, sni := range []string{old, api.ShareHost(old)} {
		if got := cache.AllMatchingCertificates(sni); len(got) != 0 {
			t.Fatalf("%s is still served a certificate after the old pair left management", sni)
		}
	}
	for _, sni := range []string{current, api.ShareHost(current)} {
		served, err := cfg.GetCertificate(&tls.ClientHelloInfo{ServerName: sni})
		if err != nil || served.Leaf.SerialNumber.String() != currentSerial {
			t.Fatalf("%s lost its certificate with the old pair: %v", sni, err)
		}
	}
}

// clearChallengeDNS withdraws the A records pointChallengeDNSAt registered
// for name, so Pebble resolves it to challtestsrv's default address again.
func clearChallengeDNS(t *testing.T, name string) {
	t.Helper()
	resp, err := http.Post("http://localhost:8055/clear-a", "application/json", strings.NewReader(`{"host":"`+name+`."}`))
	if err != nil {
		t.Fatalf("challtestsrv POST /clear-a for %s: %v", name, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("challtestsrv POST /clear-a for %s: %s", name, resp.Status)
	}
}
