package certpair

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"fmt"

	"github.com/caddyserver/certmagic"
	"golang.org/x/net/idna"
)

// PairIssuer widens the certificate signing request CertMagic hands it so one
// certificate carries the app domain and the file origin together.
//
// CertMagic manages the app domain alone and caches what comes back under
// every SAN the leaf actually carries, so the file origin is served from this
// certificate without being managed. That is also why a request that cannot be
// widened is refused: the file origin has no other certificate to fall back to.
type PairIssuer struct {
	inner      certmagic.Issuer
	keys       *KeyRecorder
	appDomain  string
	fileDomain string
}

func NewPairIssuer(inner certmagic.Issuer, keys *KeyRecorder, appDomain, fileDomain string) *PairIssuer {
	p := &PairIssuer{inner: inner, keys: keys}
	p.appDomain = normalizeToASCII(appDomain)
	p.fileDomain = normalizeToASCII(fileDomain)
	return p
}

// normalizeToASCII converts a domain to its punycode ASCII form.
// If conversion fails, the original value is returned unchanged,
// because a name that cannot be converted will not match a CSR either way
// and the loud-refusal path is the correct outcome.
func normalizeToASCII(domain string) string {
	ascii, err := idna.ToASCII(domain)
	if err != nil {
		return domain
	}
	return ascii
}

// IssuerKey is the inner issuer's, so certificates land on the storage paths
// CertMagic would have used anyway.
func (p *PairIssuer) IssuerKey() string { return p.inner.IssuerKey() }

func (p *PairIssuer) Issue(ctx context.Context, csr *x509.CertificateRequest) (*certmagic.IssuedCertificate, error) {
	if !p.isAppDomainRequest(csr) {
		return p.inner.Issue(ctx, csr)
	}
	key, ok := p.keys.Lookup(csr.PublicKey)
	if !ok {
		return nil, fmt.Errorf("certpair: no recorded key for the %s request, refusing to order a certificate that omits %s", p.appDomain, p.fileDomain)
	}
	wider, err := widenCSR(key, p.appDomain, p.fileDomain)
	if err != nil {
		return nil, err
	}
	return p.inner.Issue(ctx, wider)
}

// PreCheck gives the inner issuer both names, so a solver that verifies
// reachability checks the file origin too.
func (p *PairIssuer) PreCheck(ctx context.Context, names []string, interactive bool) error {
	prechecker, ok := p.inner.(certmagic.PreChecker)
	if !ok {
		return nil
	}
	return prechecker.PreCheck(ctx, p.expand(names), interactive)
}

func (p *PairIssuer) expand(names []string) []string {
	if len(names) == 1 && names[0] == p.appDomain {
		return []string{p.appDomain, p.fileDomain}
	}
	return names
}

// isAppDomainRequest matches exactly the order CertMagic makes for the managed
// app domain. The separate IP certificate carries no DNS name and passes
// through untouched.
func (p *PairIssuer) isAppDomainRequest(csr *x509.CertificateRequest) bool {
	return len(csr.DNSNames) == 1 && csr.DNSNames[0] == p.appDomain && len(csr.IPAddresses) == 0
}

func widenCSR(key crypto.Signer, names ...string) (*x509.CertificateRequest, error) {
	template := new(x509.CertificateRequest)
	for _, name := range names {
		ascii, err := idna.ToASCII(name)
		if err != nil {
			return nil, fmt.Errorf("certpair: converting %q to ASCII: %w", name, err)
		}
		template.DNSNames = append(template.DNSNames, ascii)
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, template, key)
	if err != nil {
		return nil, fmt.Errorf("certpair: signing the widened request: %w", err)
	}
	csr, err := x509.ParseCertificateRequest(der)
	if err != nil {
		return nil, fmt.Errorf("certpair: parsing the widened request: %w", err)
	}
	return csr, nil
}

// PairedCertEvent answers the copy of a CertMagic certificate event that names
// the file origin, so /api/domain reports a state for both names from the one
// certificate that covers them. The second return is false for any other
// subject, including the IP certificate.
func PairedCertEvent(appDomain, fileDomain string, data map[string]any) (map[string]any, bool) {
	if subject, _ := data["identifier"].(string); subject != appDomain {
		return nil, false
	}
	paired := make(map[string]any, len(data))
	for k, v := range data {
		paired[k] = v
	}
	paired["identifier"] = fileDomain
	return paired, true
}
