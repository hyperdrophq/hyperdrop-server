package api

import (
	"bytes"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"

	"hyperdrop/core/pqsig"
	"hyperdrop/core/webbundle"
	"hyperdrop/server/internal/webapp"
)

// A bundle an admin sends is held to the ML-DSA signature sent with it.
func TestManualInstallChecksTheMLDSASignature(t *testing.T) {
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	webNoErr(t, err)
	archive := webArchive(t, map[string]string{"index.html": "manual bundle"})
	sig, err := webbundle.Sign(webTestKey, "1.0.0", 4, "2.0.0", archive)
	webNoErr(t, err)
	sum := sha256.Sum256(archive)
	sign := func(build int) string {
		raw, err := pqsig.Sign(key, pqsig.WebBundle, fmt.Appendf(nil, "hyperdrop-web\n1.0.0\n%d\n2.0.0\n%s\n%d\n", build, hex.EncodeToString(sum[:]), len(archive)))
		webNoErr(t, err)
		return strings.TrimSpace(string(pqsig.File(raw)))
	}
	for _, c := range []struct {
		name, header string
		want         int
	}{
		{"good", sign(4), 200},
		{"another build's", sign(5), 400},
		{"not a signature", "AAAA", 400},
		{"empty", "", 400},
	} {
		dir := t.TempDir()
		st, err := webapp.Open(dir, webbundle.Keys{Ed25519: []string{webTestPub()}, MLDSA: []string{pqsig.PublicKey(key)}}, "2.0.0")
		webNoErr(t, err)
		h := newHandler(testBackendAt(t, dir), "2.0.0", testDomain(t), nil, Deployment{Web: st}).routes()
		r := httptest.NewRequest("PUT", "/api/server/web?version=1.0.0&build=4&contract=2.0.0", bytes.NewReader(archive))
		r.Header.Set("Authorization", "Bearer "+testToken)
		r.Header.Set("X-HyperDrop-Password", testAdminPassword)
		if code := seededAdminCode(t); code != "" {
			r.Header.Set("X-HyperDrop-TOTP", code)
		}
		r.Header.Set("X-HyperDrop-Signature", strings.TrimSpace(string(sig)))
		r.Header.Set("X-HyperDrop-Signature-MLDSA", c.header)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		if rec.Code != c.want || c.want == 400 && errCode(t, rec.Body.String()) != "web-bundle-invalid" {
			t.Errorf("%s: %d %s, want %d", c.name, rec.Code, rec.Body, c.want)
		}
		if _, ok := st.Current(); ok != (c.want == 200) {
			t.Errorf("%s: installed %v", c.name, ok)
		}
	}
}
