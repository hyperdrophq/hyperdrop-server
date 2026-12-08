package api

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"

	companylogin "hyperdrop/server/internal/login"
	"hyperdrop/server/internal/login/outbound"
	"hyperdrop/server/internal/login/saml"
	"hyperdrop/server/internal/metadb"
)

// The saml kind: any SAML 2.0 identity provider, read from its metadata,
// signing people in by HTTP-Redirect and answering by HTTP-POST to the
// login's ACS (login/saml). The details an administrator types, or someone
// else pastes through a paste link, are a label, the provider's metadata
// (an address or the document), the attributes the email and name are read
// from, a required attribute value and the pushed attribute a SCIM
// directory's people are tied to sign-ins by. They land in the login's
// pending slot, where they wait for a test sign-in to prove them, as the
// OpenID Connect kinds' do. The provider's entity id is the login's issuer
// and its one tenant; the login has no client id or secret. Its directory
// is the one the company's directory pushes (scimroster.go); until that is
// active its sign-ins are limited (limited).

const (
	// samlLabelMax bounds a SAML login's label, in characters.
	samlLabelMax = 60
	// samlMetadataURLMax bounds the metadata address, in bytes.
	samlMetadataURLMax = 2048
)

// The refusals of metadata HyperDrop cannot sign in with that an
// administrator acts on in the provider's own app.
const (
	samlSignedRequests = "This provider asks for signed sign-in requests. Turn that off in its app: HyperDrop's requests are not signed."
	samlOwnMetadata    = "This is HyperDrop's own metadata. Paste the metadata of your identity provider's app."
	samlMatchFixed     = "Revoke the SCIM token before changing how people are matched."
	// samlRefusedAddress quotes nothing of the metadata: a sign-in address
	// that is not https, or not an address at all.
	samlRefusedAddress = "This provider's sign-in address does not use https. HyperDrop signs in only over https."
)

// samlAppSteps is the text an administrator sends whoever creates the
// identity provider's app, with %[1]s the entity id, %[2]s the ACS, %[3]s
// the start address and %[4]s the paste link.
const samlAppSteps = "1. In our identity provider, create a SAML 2.0 app with Entity ID (Audience) %[1]s, " +
	"ACS (Single sign-on) URL %[2]s and, if it asks, the sign-on URL %[3]s. " +
	"Set its NameID to the person's permanent user id, format Persistent, and assign it to the people who sign in.\n" +
	"2. Paste its metadata address, or its metadata file, here: %[4]s\n"

// samlKind is the saml kind's entry in loginKinds.
func samlKind() loginKind {
	return loginKind{name: "", vendor: "SAML", directory: dirPush, scim: true, provesByTest: true,
		postBinding: &postBinding{answer: "SAMLResponse", state: "RelayState"},
		// The worst case of a saml.MetadataMaxBody document escaped into
		// JSON, every quote and line break doubled, with room for the rest.
		bodyMax:     2*saml.MetadataMaxBody + 64<<10,
		build:       samlBuild,
		shape:       samlShape,
		credentials: oidcCredentials(samlPending),
		describe:    samlDescribe,
		publish:     samlPublish,
		spMetadata:  samlSPMetadata,
		paste: &pasteSetup{request: samlSetupRequest, addresses: true, values: samlValues,
			read: oidcPasteRead(samlPending), spaced: true},
	}
}

// samlBuild builds a SAML login from c: its identity provider is the entity
// id c.Issuer with the sign-in address and certificates of c.Settings.SAML,
// held to the login client's scheme rule (outbound.SchemeAllowed). Its
// roster is the rows the company's directory pushed while that directory is
// active (c.PushDirectory), and none otherwise.
func samlBuild(r *loginRegistry, _ context.Context, c kindConfig) (companylogin.Provider, companylogin.Roster, error) {
	s := c.Settings.SAML
	if s == nil {
		return nil, nil, errors.New("saml: the login holds no identity provider details")
	}
	if !outbound.SchemeAllowed(r.outbound, s.SSOURL) {
		return nil, nil, fmt.Errorf("saml: the sign-in address %q is refused by its scheme", quotedIssuer(s.SSOURL))
	}
	certs := make([][]byte, 0, len(s.Certificates))
	for _, b64 := range s.Certificates {
		der, err := base64.StdEncoding.DecodeString(b64)
		if err != nil {
			return nil, nil, fmt.Errorf("saml: a stored certificate is not base64: %w", err)
		}
		certs = append(certs, der)
	}
	p, err := saml.New(saml.Config{IdP: saml.IdP{EntityID: c.Issuer, SSOURL: s.SSOURL, Certificates: certs},
		EmailAttribute: s.EmailAttribute, NameAttribute: s.NameAttribute,
		RequiredAttribute: c.RequiredClaim, RequiredValue: c.RequiredValue})
	if err != nil {
		return nil, nil, err
	}
	if c.PushDirectory {
		return p, r.scimRoster(c.ProviderID, firstTenantOf(c.Tenants)), nil
	}
	return p, nil, nil
}

// samlShape takes a credentials request for a SAML login: a label of at
// most samlLabelMax characters on one line, which it must have; exactly one
// of the metadata address (metadataUrl: https:// and a host, a query
// allowed, no user or fragment, at most samlMetadataURLMax bytes; http://
// only on a development server) and the metadata document (metadataXml, at
// most saml.MetadataMaxBody bytes); the email and name attributes, each at
// most saml.AttributeNameMax bytes on one line; a required attribute with
// its value, both or neither; and the SCIM match, externalId (or none) or
// userName, kept as the pending slot stores it ("" for externalId). "test"
// is taken. Every field another kind takes is refused, naming it. Each value
// but the document is kept trimmed of surrounding spaces.
func samlShape(h *handler, req *credentialsRequest) error {
	for _, f := range []struct {
		name string
		set  bool
	}{
		{"clientId", req.ClientID != ""}, {"clientSecret", req.ClientSecret != ""},
		{"rosterToken", req.RosterToken != ""}, {"tenants", req.Tenants != nil}, {"issuer", req.Issuer != ""},
		{"tenantId", req.TenantID != ""}, {"domains", req.Domains != nil}, {"confirmPending", req.ConfirmPending},
	} {
		if f.set {
			return invalid("A SAML login takes no " + f.name + ": it reads its identity provider's metadata.")
		}
	}
	req.Label = strings.TrimSpace(req.Label)
	switch {
	case req.Label == "":
		return invalid("Enter a label: it names this login on the sign-in page.")
	case utf8.RuneCountInString(req.Label) > samlLabelMax || hasControl(req.Label):
		return invalid("Enter a label of at most 60 characters, on one line.")
	}
	req.MetadataURL = strings.TrimSpace(req.MetadataURL)
	switch {
	case req.MetadataURL == "" && req.MetadataXML == "":
		return invalid("Enter the metadata address of your identity provider's app, or paste its metadata file.")
	case req.MetadataURL != "" && req.MetadataXML != "":
		return invalid("Enter the metadata address or paste the metadata file, not both.")
	case len(req.MetadataXML) > saml.MetadataMaxBody:
		return invalid("The metadata file (metadataXml) is larger than 2 MiB.")
	case req.MetadataURL != "":
		if err := h.metadataAddress(req.MetadataURL); err != nil {
			return err
		}
	}
	req.EmailAttribute, req.NameAttribute = strings.TrimSpace(req.EmailAttribute), strings.TrimSpace(req.NameAttribute)
	if len(req.EmailAttribute) > saml.AttributeNameMax || hasControl(req.EmailAttribute) || !utf8.ValidString(req.EmailAttribute) {
		return invalid("Enter the email attribute's name on one line, at most 256 bytes.")
	}
	if len(req.NameAttribute) > saml.AttributeNameMax || hasControl(req.NameAttribute) || !utf8.ValidString(req.NameAttribute) {
		return invalid("Enter the name attribute's name on one line, at most 256 bytes.")
	}
	req.RequiredClaim, req.RequiredValue = strings.TrimSpace(req.RequiredClaim), strings.TrimSpace(req.RequiredValue)
	switch {
	case req.RequiredValue != "" && req.RequiredClaim == "":
		return invalid("Name the attribute the required value must be in.")
	case req.RequiredClaim != "" && req.RequiredValue == "":
		return invalid("Enter the value the required attribute must carry.")
	case utf8.RuneCountInString(req.RequiredClaim) > oidcClaimMax || len(req.RequiredClaim) > saml.AttributeNameMax ||
		hasControl(req.RequiredClaim) || !utf8.ValidString(req.RequiredClaim) ||
		len(req.RequiredValue) > setupValueMax || hasControl(req.RequiredValue):
		return invalid("Enter a required attribute of at most 128 characters and its value on one line.")
	}
	switch req.SCIMMatch {
	case "", metadb.SCIMMatchExternalID:
		req.SCIMMatch = ""
	case metadb.SCIMMatchUserName:
	default:
		return invalid(`scimMatch is "externalId" or "userName".`)
	}
	return nil
}

// metadataAddress refuses, as 400 invalid, a metadata address raw that is
// not https:// and a host (http:// on a development server,
// Deployment.AllowPrivate), carries a user, a fragment, a space or a
// control character, or is longer than samlMetadataURLMax bytes.
func (h *handler) metadataAddress(raw string) error {
	const like = "Enter the metadata address as https:// and a host, like https://idp.acme.example/metadata, with no # or user."
	if len(raw) > samlMetadataURLMax {
		return invalid("Enter a metadata address of at most 2048 bytes.")
	}
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || u.Opaque != "" || u.User != nil || u.Fragment != "" ||
		strings.ContainsAny(raw, "# ") || hasControl(raw) {
		return invalid(like)
	}
	if u.Scheme != "https" && (u.Scheme != "http" || !h.dep.AllowPrivate) {
		return invalid("The metadata address must start with https://.")
	}
	return nil
}

// samlPending answers the pending details of a SAML login p from the
// request req, shaped (samlShape), whether an administrator typed it or a
// paste link brought it. In order: the server unable to host the login is
// provider-not-ready (setupAddresses); a SCIM match other than the login's
// own while it holds a SCIM token is 409 conflict, since the match ties
// the pushed people to their sign-ins; the metadata is parsed, or fetched
// through the login client (503 provider-unavailable when it does not
// answer); metadata asking for signed requests, a service provider's
// metadata, a sign-in address that is not an http or https address or that
// the login client's scheme rule refuses (one sentence, samlRefusedAddress,
// quoting nothing of the document) and any other document HyperDrop cannot
// sign in with (the parser's sentence naming what is wrong) are 400 invalid. The details are the entity id as the
// issuer and the one tenant, the label, the required attribute, the SCIM
// match and the provider's sign-in address and certificates, with the
// metadata address and when it was read when it was fetched. Nothing is
// stored.
func samlPending(h *handler, ctx context.Context, p metadb.LoginProvider, req credentialsRequest) (metadb.PendingCredentials, error) {
	if _, _, err := h.setupAddresses(p.ID); err != nil {
		return metadb.PendingCredentials{}, err
	}
	if p.SCIMTokenAt != nil && req.SCIMMatch != p.Settings.SCIMMatch {
		return metadb.PendingCredentials{}, refuse(http.StatusConflict, "conflict", samlMatchFixed)
	}
	var (
		idp     saml.IdP
		err     error
		fetched int64
	)
	if req.MetadataURL != "" {
		idp, err = saml.FetchMetadata(ctx, h.logins.outbound, req.MetadataURL)
		fetched = time.Now().Unix()
	} else {
		idp, err = saml.ParseMetadata([]byte(req.MetadataXML))
	}
	switch {
	case errors.Is(err, companylogin.ErrUnreachable):
		return metadb.PendingCredentials{}, errProviderUnavailable
	case errors.Is(err, saml.ErrSignedRequests):
		return metadb.PendingCredentials{}, invalid(samlSignedRequests)
	case errors.Is(err, saml.ErrNotAnIdP):
		return metadb.PendingCredentials{}, invalid(samlOwnMetadata)
	case errors.Is(err, saml.ErrSignInAddress):
		return metadb.PendingCredentials{}, invalid(samlRefusedAddress)
	case err != nil:
		return metadb.PendingCredentials{}, invalid(metadataRefusal(err))
	case !outbound.SchemeAllowed(h.logins.outbound, idp.SSOURL):
		return metadb.PendingCredentials{}, invalid(samlRefusedAddress)
	}
	certs := make([]string, 0, len(idp.Certificates))
	for _, der := range idp.Certificates {
		certs = append(certs, base64.StdEncoding.EncodeToString(der))
	}
	return metadb.PendingCredentials{Issuer: idp.EntityID, Label: req.Label,
		Tenants: []metadb.LoginTenant{{ID: idp.EntityID, Label: req.Label}},
		Settings: metadb.ProviderSettings{RequiredClaim: req.RequiredClaim, RequiredValue: req.RequiredValue,
			SCIMMatch: req.SCIMMatch, SAML: &metadb.SAMLSettings{MetadataURL: req.MetadataURL, SSOURL: idp.SSOURL,
				Certificates: certs, EmailAttribute: req.EmailAttribute, NameAttribute: req.NameAttribute, FetchedAt: fetched}}}, nil
}

// metadataRefusal is the sentence refusing metadata the parser refused with
// err: what the parser names as wrong, without control characters and cut
// to setupValueMax bytes (quotedIssuer). The parser's sentences quote at
// most a short piece of the document.
func metadataRefusal(err error) string {
	fault := strings.TrimPrefix(err.Error(), saml.ErrMetadata.Error()+": ")
	return "HyperDrop cannot sign in with this metadata: " + quotedIssuer(fault) + "."
}

// samlOut is a SAML login's identity provider as the admin screens read it:
// where its metadata is read ("" for a pasted document), its sign-in
// address, the attributes named for the email and the name, the last good
// read of the metadata address, the first failure since and what the last
// failure was, and its signing certificates by their SHA-256 fingerprints
// (hex) and when each expires.
type samlOut struct {
	MetadataURL    string           `json:"metadataUrl,omitempty"`
	SSOURL         string           `json:"ssoUrl"`
	EmailAttribute string           `json:"emailAttribute,omitempty"`
	NameAttribute  string           `json:"nameAttribute,omitempty"`
	FetchedAt      *time.Time       `json:"fetchedAt,omitempty"`
	FailingSince   *time.Time       `json:"failingSince,omitempty"`
	Failure        string           `json:"failure,omitempty"`
	Certificates   []certificateOut `json:"certificates"`
}

// certificateOut is one signing certificate: its SHA-256 fingerprint in hex
// and when it expires (absent for one that does not parse).
type certificateOut struct {
	SHA256   string     `json:"sha256"`
	NotAfter *time.Time `json:"notAfter,omitempty"`
}

// samlOutOf answers s as samlOut; nil for nil.
func samlOutOf(s *metadb.SAMLSettings) *samlOut {
	if s == nil {
		return nil
	}
	out := &samlOut{MetadataURL: s.MetadataURL, SSOURL: s.SSOURL, EmailAttribute: s.EmailAttribute,
		NameAttribute: s.NameAttribute, FetchedAt: unixTime(s.FetchedAt), FailingSince: unixTime(s.FailingSince),
		Failure: s.Failure, Certificates: []certificateOut{}}
	for _, b64 := range s.Certificates {
		der, err := base64.StdEncoding.DecodeString(b64)
		if err != nil {
			continue
		}
		sum := sha256.Sum256(der)
		c := certificateOut{SHA256: hex.EncodeToString(sum[:])}
		if cert, err := x509.ParseCertificate(der); err == nil {
			at := cert.NotAfter.UTC()
			c.NotAfter = &at
		}
		out.Certificates = append(out.Certificates, c)
	}
	return out
}

// unixTime is the instant of the unix seconds s, in UTC; nil for 0.
func unixTime(s int64) *time.Time {
	if s == 0 {
		return nil
	}
	t := time.Unix(s, 0).UTC()
	return &t
}

// samlDescribe adds a SAML login's own fields to out: its required
// attribute value and identity provider, and what waits in the pending
// slot pc (nil for nothing) with the same fields of its own.
func samlDescribe(p metadb.LoginProvider, pc *metadb.PendingCredentials, out *providerOut) {
	out.RequiredClaim, out.RequiredValue = p.Settings.RequiredClaim, p.Settings.RequiredValue
	out.SAML = samlOutOf(p.Settings.SAML)
	if pc == nil {
		return
	}
	out.Pending = &pendingLoginOut{Issuer: pc.Issuer, Label: pc.Label, Pasted: pc.Pasted,
		RequiredClaim: pc.Settings.RequiredClaim, RequiredValue: pc.Settings.RequiredValue, SAML: samlOutOf(pc.Settings.SAML)}
}

// samlPublish adds to out the addresses the identity provider's app is
// created with: the login's entity id, which is also where its service
// provider metadata is served, and its ACS (saml.SPAddresses of redirect).
func samlPublish(_ *handler, _ metadb.LoginProvider, _, redirect string, out *providerOut) {
	entityID, acs, err := saml.SPAddresses(redirect)
	if err != nil {
		return
	}
	out.EntityID, out.ACSURL, out.SPMetadataURL = entityID, acs, entityID
}

// samlValues is what the paste page of a SAML login shows besides the
// redirect and start addresses: the entity id, the ACS and the service
// provider metadata's address.
func samlValues(_, redirect, _ string) map[string]string {
	entityID, acs, err := saml.SPAddresses(redirect)
	if err != nil {
		return nil
	}
	return map[string]string{"entityId": entityID, "acsUrl": acs, "spMetadataUrl": entityID}
}

// samlSPMetadata answers the service provider metadata of the login p:
// its entity id and ACS, from its redirect address (redirectURL).
func samlSPMetadata(h *handler, p metadb.LoginProvider) ([]byte, error) {
	redirect, err := h.redirectURL(p.ID)
	if err != nil {
		return nil, err
	}
	entityID, acs, err := saml.SPAddresses(redirect)
	if err != nil {
		return nil, err
	}
	return saml.SPMetadata(entityID, acs), nil
}

// samlSetupRequest is the text an administrator sends whoever creates the
// identity provider's app of the login p: samlAppSteps, naming the login by
// its label, else "SAML".
func samlSetupRequest(p metadb.LoginProvider, server, redirect, start, paste string) string {
	name := kindName(p)
	if name == "" {
		name = "SAML"
	}
	entityID, acs, _ := saml.SPAddresses(redirect)
	return "I'm setting up sign-in with " + name + " for our HyperDrop server " + server + ". Could you create the app for it?\n\n" +
		fmt.Sprintf(samlAppSteps, entityID, acs, start, paste) +
		"\nThe paste link works once, for 7 days."
}
