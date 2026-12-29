package saml

import (
	"bytes"
	"compress/flate"
	"encoding/base64"
	"encoding/xml"
	"net/url"
	"strings"
	"time"
)

// requestID is the ID of the AuthnRequest a start with nonce sends: the nonce
// behind an underscore, so it is an XML name and never begins with a digit.
func requestID(nonce string) string { return "_" + nonce }

// authnRequest writes the AuthnRequest: its ID, version, instant (in UTC, to
// the second), destination and issuer, and nothing else. It asks for no NameID
// policy, names no ACS or binding (the provider uses the ones configured in
// it) and is unsigned.
func authnRequest(id string, issued time.Time, destination, issuer string) []byte {
	var b bytes.Buffer
	b.WriteString(`<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="`)
	xml.EscapeText(&b, []byte(id))
	b.WriteString(`" Version="2.0" IssueInstant="`)
	xml.EscapeText(&b, []byte(issued.UTC().Truncate(time.Second).Format(time.RFC3339)))
	b.WriteString(`" Destination="`)
	xml.EscapeText(&b, []byte(destination))
	b.WriteString(`"><saml:Issuer>`)
	xml.EscapeText(&b, []byte(issuer))
	b.WriteString(`</saml:Issuer></samlp:AuthnRequest>`)
	return b.Bytes()
}

// redirect answers sso with the request deflated and base64-encoded as
// SAMLRequest and relayState as RelayState added to the query sso already
// carries.
func redirect(sso *url.URL, request []byte, relayState string) string {
	var z bytes.Buffer
	// A writer at a valid level over a buffer fails neither to be made nor
	// to write.
	w, _ := flate.NewWriter(&z, flate.BestCompression)
	w.Write(request)
	w.Close()
	u := *sso
	q := u.Query()
	q.Set("SAMLRequest", base64.StdEncoding.EncodeToString(z.Bytes()))
	q.Set("RelayState", relayState)
	u.RawQuery = q.Encode()
	u.ForceQuery = false
	return u.String()
}

// spaceless answers s without the ASCII spaces, tabs and line breaks a
// provider wraps base64 with.
func spaceless(s string) string {
	return strings.Map(func(r rune) rune {
		switch r {
		case ' ', '\t', '\n', '\r', '\f', '\v':
			return -1
		}
		return r
	}, s)
}
