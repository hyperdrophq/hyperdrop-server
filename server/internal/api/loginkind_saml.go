package api

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"hyperdrop/core/loginnotice"
	"hyperdrop/server/internal/auditlog"
	companylogin "hyperdrop/server/internal/login"
	"hyperdrop/server/internal/login/outbound"
	"hyperdrop/server/internal/login/saml"
	"hyperdrop/server/internal/metadb"
	"hyperdrop/server/internal/volsecret"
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
	// samlMatchWaiting refuses a SCIM token while the details waiting in
	// the pending slot carry another SCIM match than the live ones.
	samlMatchWaiting   = "Test or discard the waiting details first: they change how people are matched."
	samlSignedRequests = "This provider asks for signed sign-in requests. Turn that off in its app: HyperDrop's requests are not signed."
	samlOwnMetadata    = "This is HyperDrop's own metadata. Paste the metadata of your identity provider's app."
	samlMatchFixed     = "Revoke the SCIM token before changing how people are matched."
	// samlPasteNoMatch refuses a paste naming a SCIM match: how pushed
	// people are tied to sign-ins is the administrator's to set.
	samlPasteNoMatch = "A paste takes no scimMatch: only an administrator sets how people are matched."
	// samlNoDocument refuses, on the paste route, a metadata address that
	// answered with something other than a document, naming nothing of the
	// answer.
	samlNoDocument = "The metadata address did not answer with a document."
	// samlRefusedAddress refuses a sign-in address that is not a full https
	// address the login client takes, quoting nothing of the metadata.
	samlRefusedAddress = "This provider's metadata gives a sign-in address HyperDrop cannot use. It must be a full https address."
)

// samlProviders are the providers a SAML login is set up with, as the
// administrator chooses one, each with the SCIM match it sets: Okta's SCIM
// pushes the NameID (the Okta username) as the userName; the others tie
// people by the externalId ("").
var samlProviders = map[string]string{"okta": metadb.SCIMMatchUserName, "entra": "", "google": "", "other": ""}

// samlAppSteps is the text an administrator sends whoever creates the
// identity provider's app, with %[1]s the entity id, %[2]s the ACS, %[3]s
// the start address and %[4]s the paste link.
const samlAppSteps = "1. In our identity provider, create a SAML 2.0 app with Entity ID (Audience) %[1]s, " +
	"ACS (Single sign-on) URL %[2]s and, if it asks, the sign-on URL %[3]s. " +
	"Set its NameID to a value that never changes for a person (Entra: user.objectid; Okta: the Okta username; " +
	"Google: the primary email), and assign it to the people who sign in.\n" +
	"2. Paste its metadata address, or its metadata file, here: %[4]s\n"

// samlKind is the saml kind's entry in loginKinds.
func samlKind() loginKind {
	return loginKind{name: "", vendor: "SAML", directory: dirPush, scim: true, provesByTest: true,
		// A checked result holds a NameID, an email, a display name and the
		// provider's entity id, each at its bound.
		postBinding: &postBinding{answer: "SAMLResponse", state: "RelayState",
			resultMax: saml.SubjectMax + 2*displayValueMax + saml.EntityIDMax},
		// The worst case of a saml.MetadataMaxBody document escaped into
		// JSON, every quote and line break doubled, with room for the rest.
		bodyMax:     2*saml.MetadataMaxBody + 64<<10,
		build:       samlBuild,
		shape:       samlShape,
		credentials: oidcCredentials(samlPending),
		describe:    samlDescribe,
		publish:     samlPublish,
		spMetadata:  samlSPMetadata,
		refresh:     samlRefresh,
		providers:   samlProviders,
		paste: &pasteSetup{request: samlSetupRequest, addresses: true, values: samlValues,
			read: oidcPasteRead(samlPasted), spaced: true},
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
// its value, both or neither; and the SCIM match when it is present,
// externalId (or "") or userName, kept as the pending slot stores it (""
// for externalId); an absent one stays absent (samlPending keeps the
// stored match). "test" is taken. Every field another kind takes is
// refused, naming it. Each value but the document is kept trimmed of
// surrounding spaces.
func samlShape(h *handler, req *credentialsRequest) error {
	for _, f := range []struct {
		name string
		set  bool
	}{
		{"clientId", req.ClientID != ""}, {"clientSecret", req.ClientSecret != ""},
		{"slackSigningSecret", req.SlackSigningSecret != ""}, {"rosterToken", req.RosterToken != ""}, {"tenants", req.Tenants != nil}, {"issuer", req.Issuer != ""},
		{"tenantId", req.TenantID != ""}, {"domains", req.Domains != nil}, {"confirmPending", req.ConfirmPending},
	} {
		if f.set {
			return invalid("A SAML login takes no " + f.name + ".")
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
	if req.SCIMMatch == nil {
		return nil
	}
	switch *req.SCIMMatch {
	case "", metadb.SCIMMatchExternalID:
		req.SCIMMatch = new(string)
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
// request req an administrator saved (samlDetails), with the parser's own
// sentence for metadata it refuses.
func samlPending(h *handler, ctx context.Context, p metadb.LoginProvider, req credentialsRequest) (metadb.PendingCredentials, error) {
	return samlDetails(h, ctx, p, req, false)
}

// samlPasted answers the pending details of a SAML login p from the request
// req a paste link brought (samlDetails), whose sender is not signed in and
// is told less: a metadata address that answered anything but a document
// is samlNoDocument, and the parser's sentence leaves out what it would quote
// of the document (saml.Unquoted).
func samlPasted(h *handler, ctx context.Context, p metadb.LoginProvider, req credentialsRequest) (metadb.PendingCredentials, error) {
	return samlDetails(h, ctx, p, req, true)
}

// samlDetails answers the pending details of a SAML login p from the
// request req, shaped (samlShape), pasted when a paste link brought it.
// Its SCIM match is the request's, or when the
// request has none the login's stored one (storedMatch). In order: the
// server unable to host the login is provider-not-ready (setupAddresses); a
// SCIM match other than the login's own while it holds a SCIM token is 409
// conflict, since the match ties the pushed people to their sign-ins (the
// early answer: the pending write refuses the same in its transaction,
// metadb.ErrSCIMMatchFixed); the metadata is parsed, or fetched through the
// login client (503 provider-unavailable when it does not answer); metadata
// asking for signed requests, a service provider's metadata, a sign-in
// address that is not a full http or https address or that the login
// client's scheme rule refuses (one sentence, samlRefusedAddress, quoting
// nothing of the document) and any other document HyperDrop cannot sign in
// with (the parser's sentence naming what is wrong; on a paste
// samlNoDocument or the sentence without its quote) are 400 invalid. The
// details are the entity id as the issuer and the one tenant, the label, the
// required attribute, the SCIM match, the login's provider choice (which
// only PATCH samlProvider sets) and the provider's sign-in address and
// certificates, with the metadata address and when it was read when it was
// fetched. The store reads the choice again in its own transaction, and the
// stored match too when the request names none (KeepMatch), so a choice
// made while the metadata is read is kept. Nothing is stored.
func samlDetails(h *handler, ctx context.Context, p metadb.LoginProvider, req credentialsRequest, pasted bool) (metadb.PendingCredentials, error) {
	if _, _, err := h.setupAddresses(p.ID); err != nil {
		return metadb.PendingCredentials{}, err
	}
	match, err := h.storedMatch(p)
	if err != nil {
		return metadb.PendingCredentials{}, err
	}
	if req.SCIMMatch != nil {
		match = *req.SCIMMatch
	}
	if p.SCIMTokenAt != nil && match != p.Settings.SCIMMatch {
		return metadb.PendingCredentials{}, refuse(http.StatusConflict, "conflict", samlMatchFixed)
	}
	var (
		idp     saml.IdP
		fetched int64
	)
	if req.MetadataURL != "" {
		idp, err = saml.FetchMetadata(ctx, h.logins.outbound, req.MetadataURL)
		fetched = h.logins.timeNow().Unix()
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
	case err != nil && pasted && errors.Is(err, saml.ErrNoDocument):
		return metadb.PendingCredentials{}, invalid(samlNoDocument)
	case err != nil && pasted:
		return metadb.PendingCredentials{}, invalid(metadataRefusal(saml.Unquoted(err)))
	case err != nil:
		return metadb.PendingCredentials{}, invalid(metadataRefusal(err))
	case !outbound.SchemeAllowed(h.logins.outbound, idp.SSOURL):
		return metadb.PendingCredentials{}, invalid(samlRefusedAddress)
	}
	certs := certificatesOf(idp)
	return metadb.PendingCredentials{Issuer: idp.EntityID, Label: req.Label, KeepMatch: req.SCIMMatch == nil,
		Tenants: []metadb.LoginTenant{{ID: idp.EntityID, Label: req.Label}},
		Settings: metadb.ProviderSettings{RequiredClaim: req.RequiredClaim, RequiredValue: req.RequiredValue,
			SCIMMatch: match, SAMLProvider: p.Settings.SAMLProvider,
			SAML: &metadb.SAMLSettings{MetadataURL: req.MetadataURL, SSOURL: idp.SSOURL,
				Certificates: certs, EmailAttribute: req.EmailAttribute, NameAttribute: req.NameAttribute, FetchedAt: fetched}}}, nil
}

// storedMatch is the SCIM match a save or a paste of the login p keeps when
// it names none: the waiting details' when some wait (waitingDetails), else
// the live ones' ("" for externalId).
func (h *handler) storedMatch(p metadb.LoginProvider) (string, error) {
	pc, waits, err := h.waitingDetails(p)
	switch {
	case err != nil:
		return "", err
	case waits:
		return pc.Settings.SCIMMatch, nil
	}
	return p.Settings.SCIMMatch, nil
}

// waitingDetails answers the details waiting in the pending slot of the
// login p and whether any wait: none when p holds none, when the slot holds
// nothing by the time it is read, or when it does not open
// (volsecret.ErrUnreadable), as metadb.SetSCIMToken judges the same slot.
func (h *handler) waitingDetails(p metadb.LoginProvider) (metadb.PendingCredentials, bool, error) {
	if !p.HasPending {
		return metadb.PendingCredentials{}, false, nil
	}
	pc, digest, err := h.db.PendingSlot(p.ID)
	switch {
	case errors.Is(err, volsecret.ErrUnreadable):
		return metadb.PendingCredentials{}, false, nil
	case err != nil:
		return metadb.PendingCredentials{}, false, err
	}
	return pc, digest != "", nil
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
// failure was, its signing certificates by their SHA-256 fingerprints (hex)
// and when each expires, and the SCIM match the details carry (externalId
// or userName, always answered).
type samlOut struct {
	MetadataURL    string           `json:"metadataUrl,omitempty"`
	SSOURL         string           `json:"ssoUrl"`
	EmailAttribute string           `json:"emailAttribute,omitempty"`
	NameAttribute  string           `json:"nameAttribute,omitempty"`
	FetchedAt      *time.Time       `json:"fetchedAt,omitempty"`
	FailingSince   *time.Time       `json:"failingSince,omitempty"`
	Failure        string           `json:"failure,omitempty"`
	Certificates   []certificateOut `json:"certificates"`
	SCIMMatch      string           `json:"scimMatch"`
}

// certificateOut is one signing certificate: its SHA-256 fingerprint in hex
// and when it expires (absent for one that does not parse).
type certificateOut struct {
	SHA256   string     `json:"sha256"`
	NotAfter *time.Time `json:"notAfter,omitempty"`
}

// samlOutOf answers the SAML details of the settings ps as samlOut; nil
// when they hold none.
func samlOutOf(ps metadb.ProviderSettings) *samlOut {
	s := ps.SAML
	if s == nil {
		return nil
	}
	out := &samlOut{MetadataURL: s.MetadataURL, SSOURL: s.SSOURL, EmailAttribute: s.EmailAttribute,
		NameAttribute: s.NameAttribute, FetchedAt: unixTime(s.FetchedAt), FailingSince: unixTime(s.FailingSince),
		Failure: s.Failure, Certificates: []certificateOut{}, SCIMMatch: metadb.SCIMMatchOf(ps)}
	for _, b64 := range s.Certificates {
		der, err := base64.StdEncoding.DecodeString(b64)
		if err != nil {
			continue
		}
		c := certificateOut{SHA256: fingerprint(der)}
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

// samlDescribe adds a SAML login's own fields to out: its provider choice,
// its required attribute value and identity provider, and what waits in the
// pending slot pc (nil for nothing) with the same fields of its own.
func samlDescribe(p metadb.LoginProvider, pc *metadb.PendingCredentials, out *providerOut) {
	out.SAMLProvider = p.Settings.SAMLProvider
	out.RequiredClaim, out.RequiredValue = p.Settings.RequiredClaim, p.Settings.RequiredValue
	out.SAML = samlOutOf(p.Settings)
	if pc == nil {
		return
	}
	out.Pending = &pendingLoginOut{Issuer: pc.Issuer, Label: pc.Label, Pasted: pc.Pasted,
		RequiredClaim: pc.Settings.RequiredClaim, RequiredValue: pc.Settings.RequiredValue, SAML: samlOutOf(pc.Settings)}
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
// its label, else "SAML". A redirect address the entity id and the ACS
// cannot be derived from (saml.SPAddresses) is the provider-not-ready
// refusal a server with no domain gets (setupNotReady).
func samlSetupRequest(p metadb.LoginProvider, server, redirect, start, paste string) (string, error) {
	name := kindName(p)
	if name == "" {
		name = "SAML"
	}
	entityID, acs, err := saml.SPAddresses(redirect)
	if err != nil {
		return "", setupNotReady(notReadyDomain)
	}
	return "I'm setting up sign-in with " + name + " for our HyperDrop server " + server + ". Could you create the app for it?\n\n" +
		fmt.Sprintf(samlAppSteps, entityID, acs, start, paste) +
		"\nThe paste link works once, for 7 days.", nil
}

// samlOtherProvider is the failure a refresh records when the metadata
// address names another entity id than the login's, quoting none.
const samlOtherProvider = "The metadata address now describes another identity provider. The last good details are kept."

// samlFailureMax bounds a refresh failure's sentence, in bytes.
const samlFailureMax = 240

// samlRefresh reads the metadata of the SAML login p again at now, when it
// is due: the login holds verified details read from a metadata address,
// its last good read is older than metadataRefreshAge and its last failed
// one older than metadataRetryAfter (refreshTimes). The read goes through
// the login client, bounded by its own timeout and the metadata's 2 MiB.
// A read naming the login's entity id, with a sign-in address the login
// client's scheme rule takes, is written with now as its time, clearing any
// failure; when it names other certificates or another sign-in address the
// built provider is forgotten (loginRegistry.forget) and one login-setting
// entry is written by the server (field metadata, the certificates'
// fingerprints and the sign-in address before and after), and it answers
// true; the server's log says the same (metadataChangeLine). Such a read
// also records a loginnotice.TrustChange in the same write, which every
// administrator is told of (pushlogintrust.go) and an administrator's
// settings carry for a week; only a difference this read takes up is one,
// never what an administrator saved. The same
// certificates in another order are no change: the stored list is kept as
// it is. Any failure (no answer, a document HyperDrop cannot sign in with,
// another entity id, a refused sign-in address) keeps the stored
// certificates and sign-in address and records when it failed, the first
// failure since the last good read and a sentence the server composed
// (samlRefreshFailure, or samlOtherProvider), quoting nothing of the
// document. A login adopted anew since it was read (metadb.ErrLoginExpired), or
// deleted, is left as it is, and a read the server's stop cut short
// records nothing.
func samlRefresh(h *handler, ctx context.Context, p metadb.LoginProvider, now time.Time) (bool, error) {
	s := p.Settings.SAML
	if s == nil || s.MetadataURL == "" || p.VerifiedAt == nil || !p.HasCredentials {
		return false, nil
	}
	_, age, retry := h.refreshTimes()
	if s.FetchedAt != 0 && !now.After(time.Unix(s.FetchedAt, 0).Add(age)) {
		return false, nil
	}
	if s.FailedAt != 0 && !now.After(time.Unix(s.FailedAt, 0).Add(retry)) {
		return false, nil
	}
	rctx, cancel := context.WithTimeout(ctx, outbound.Timeout)
	idp, err := saml.FetchMetadata(rctx, h.logins.outbound, s.MetadataURL)
	cancel()
	if ctx.Err() != nil {
		return false, nil
	}
	failure := ""
	switch {
	case err != nil:
		failure = samlRefreshFailure(err)
	case idp.EntityID != p.Issuer:
		failure = samlOtherProvider
	case !outbound.SchemeAllowed(h.logins.outbound, idp.SSOURL):
		failure = samlRefusedAddress
	}
	if h.metadataReadHook != nil {
		h.metadataReadHook(p.ID)
	}
	read := *s
	if failure != "" {
		read.FailedAt, read.Failure = now.Unix(), failure
		if read.FailingSince == 0 {
			read.FailingSince = now.Unix()
		}
	} else {
		read.SSOURL = idp.SSOURL
		if certs := certificatesOf(idp); !sameCertificates(certs, s.Certificates) {
			read.Certificates = certs
		}
		read.FetchedAt, read.FailedAt, read.FailingSince, read.Failure = now.Unix(), 0, 0, ""
	}
	changed := failure == "" && (read.SSOURL != s.SSOURL || !slices.Equal(read.Certificates, s.Certificates))
	var trust *loginnotice.TrustChange
	if changed {
		trust = &loginnotice.TrustChange{Login: p.ID, Certificates: !slices.Equal(read.Certificates, s.Certificates),
			Digest: loginnotice.TrustDigest(fingerprintsOf(&read), read.SSOURL), At: now.UTC().Truncate(time.Second)}
	}
	switch err := h.db.RefreshSAMLMetadata(p.ID, *p.VerifiedAt, p.Issuer, read, trust); {
	case errors.Is(err, metadb.ErrLoginExpired), errors.Is(err, metadb.ErrNoSuchProvider):
		return false, nil
	case err != nil:
		return false, err
	}
	if failure != "" {
		if s.FailingSince == 0 {
			log.Printf("company login %s: reading its metadata failed: %s", p.ID, failure)
		}
		return false, nil
	}
	if !changed {
		return false, nil
	}
	log.Print(metadataChangeLine(p.ID, s, &read))
	h.logins.forget(p.ID)
	h.auditBy(auditlog.KindSystem, auditlog.ActLoginSetting, auditWhat{Target: loginName(p),
		Detail: auditlog.FieldChanged{Field: "metadata", Old: metadataSummary(s), New: metadataSummary(&read)}})
	return true, nil
}

// samlRefreshFailure is the sentence a refresh records for the read that
// failed with err, at most samlFailureMax bytes: a fixed sentence for an
// address that does not answer, signed requests, a service provider's
// metadata and a refused sign-in address, and the parser's own sentence
// (metadataRefusal) for any other document, without what it would quote of
// the document (saml.Unquoted): the sentence is stored, answered on the
// login's record and logged, and nobody pasted the document it was read
// from.
func samlRefreshFailure(err error) string {
	err = saml.Unquoted(err)
	switch {
	case errors.Is(err, companylogin.ErrUnreachable):
		return "The metadata address did not answer."
	case errors.Is(err, saml.ErrSignedRequests):
		return samlSignedRequests
	case errors.Is(err, saml.ErrNotAnIdP):
		return "The metadata address now serves a service provider's metadata, not an identity provider's."
	case errors.Is(err, saml.ErrSignInAddress):
		return samlRefusedAddress
	}
	return quotedCut(metadataRefusal(err), samlFailureMax)
}

// sameCertificates reports whether a and b list the same certificates,
// in any order.
func sameCertificates(a, b []string) bool {
	return slices.Equal(slices.Sorted(slices.Values(a)), slices.Sorted(slices.Values(b)))
}

// metadataChangeLine is the server's log line for a refresh of the login id
// that took the metadata after in place of before: the login, the
// fingerprints of the certificates it now holds (metadataSummary's) and,
// when it moved, that the sign-in address changed. It quotes nothing of the
// document.
func metadataChangeLine(id string, before, after *metadb.SAMLSettings) string {
	fps, _, _ := strings.Cut(metadataSummary(after), " ")
	line := "company login " + id + ": its metadata address now lists the certificates " + fps
	if after.SSOURL != before.SSOURL {
		line += ", and its sign-in address changed"
	}
	return line
}

// certificatesOf answers the signing certificates of idp, base64 DER.
func certificatesOf(idp saml.IdP) []string {
	certs := make([]string, 0, len(idp.Certificates))
	for _, der := range idp.Certificates {
		certs = append(certs, base64.StdEncoding.EncodeToString(der))
	}
	return certs
}

// fingerprint answers the SHA-256 fingerprint, hex, of the certificate der.
func fingerprint(der []byte) string {
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:])
}

// metadataSummary is what an audit entry records of the metadata s: its
// certificates' fingerprints, comma-separated (one that does not decode
// left out), then a space and the sign-in address, cut as a refusal quotes
// a value (quotedIssuer).
func metadataSummary(s *metadb.SAMLSettings) string {
	return strings.Join(fingerprintsOf(s), ",") + " " + quotedIssuer(s.SSOURL)
}

// fingerprintsOf answers the fingerprints of the certificates s holds, in
// its order, one that does not decode left out.
func fingerprintsOf(s *metadb.SAMLSettings) []string {
	fps := make([]string, 0, len(s.Certificates))
	for _, c := range s.Certificates {
		if der, err := base64.StdEncoding.DecodeString(c); err == nil {
			fps = append(fps, fingerprint(der))
		}
	}
	return fps
}
