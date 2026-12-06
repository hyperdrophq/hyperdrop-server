package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"unicode"

	companylogin "hyperdrop/server/internal/login"
	"hyperdrop/server/internal/login/oidc"
	"hyperdrop/server/internal/metadb"
)

// The OpenID Connect kinds: Google Workspace, Microsoft Entra ID, Okta and
// any other OpenID Connect provider ("oidc"), one provider package for the
// four (login/oidc). Credentials an administrator types, or someone else
// pastes through a paste link, land in the login's pending slot,
// where they wait for a test sign-in to prove them; the live credentials,
// verification and on or off stay as they are meanwhile. None of the four
// reads a directory with its credentials, so a login of these kinds is
// limited (limited) until a directory of its own is active.

// OIDCBases is where the kinds with a fixed issuer reach it: Google's
// issuer, and the base Microsoft's tenant issuers sit under
// (<Microsoft>/<tenant id>/v2.0).
type OIDCBases struct{ Google, Microsoft string }

// oidcBasesOr answers b with each empty field set to the provider's own
// address.
func oidcBasesOr(b OIDCBases) OIDCBases {
	if b.Google == "" {
		b.Google = "https://accounts.google.com"
	}
	if b.Microsoft == "" {
		b.Microsoft = "https://login.microsoftonline.com"
	}
	b.Google, b.Microsoft = strings.TrimSuffix(b.Google, "/"), strings.TrimSuffix(b.Microsoft, "/")
	return b
}

// The limits on what an administrator types for these kinds.
const (
	// oidcLabelMax bounds a login's label, in bytes.
	oidcLabelMax = 60
	// oidcDomainsMax bounds a Google login's domains.
	oidcDomainsMax = 20
	// oidcClaimMax bounds the name of a required claim, in bytes.
	oidcClaimMax = 128
	// wellKnown is the path of an issuer's discovery document under it.
	wellKnown = "/.well-known/openid-configuration"
)

// tenantGUID is an Entra directory (tenant) id: a GUID in its 8-4-4-4-12
// form.
var tenantGUID = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

// oidcKinds is the four kinds' entries in loginKinds, by their stored
// names.
func oidcKinds() map[string]loginKind {
	out := map[string]loginKind{}
	for kind, k := range map[string]loginKind{
		"google":    {name: "Google Workspace", directory: dirPull, pkce: true, provesByTest: true},
		"microsoft": {name: "Microsoft Entra ID", directory: dirPush, pkce: true, provesByTest: true},
		"okta":      {name: "Okta", directory: dirPush, pkce: true, provesByTest: true},
		"oidc":      {name: "", directory: dirPush, pkce: true, provesByTest: true},
	} {
		k.build = oidcBuild(kind)
		k.shape = oidcShape(kind, k.name)
		k.credentials = oidcCredentials(oidcPending(kind))
		k.describe = oidcDescribe(kind)
		k.paste = &pasteSetup{request: oidcSetupRequest(kind), addresses: true, read: oidcPasteRead(oidcPending(kind)),
			spaced: true}
		out[kind] = k
	}
	return out
}

// oidcBuild builds a login of kind from c through its issuer's discovery
// document; such a login has no roster.
func oidcBuild(kind string) func(r *loginRegistry, ctx context.Context, c kindConfig) (companylogin.Provider, companylogin.Roster, error) {
	return func(r *loginRegistry, ctx context.Context, c kindConfig) (companylogin.Provider, companylogin.Roster, error) {
		p, err := oidc.New(ctx, oidc.Config{Kind: kind, Issuer: c.Issuer, ClientID: c.ClientID, ClientSecret: c.ClientSecret,
			Tenants: c.Tenants, RequiredClaim: c.RequiredClaim, RequiredValue: c.RequiredValue, HTTP: r.outbound})
		if err != nil {
			return nil, nil, err
		}
		return p, nil, nil
	}
}

// invalid is the 400 invalid refusal saying msg.
func invalid(msg string) error { return refuse(http.StatusBadRequest, "invalid", msg) }

// oidcShape takes a credentials request for a login of kind, named name
// ("" for a login named by its label): the client id and secret, each set
// and at most setupValueMax bytes; a label of at most oidcLabelMax bytes on
// one line, which an "oidc" login must have; the issuer address of an Okta
// or "oidc" login (issuerAddress), and none for Google or Entra, whose
// issuer the server knows; a Google login's domains (googleDomains) and an
// Entra login's tenant id, a GUID kept in lower case; and, on an "oidc"
// login alone, a required claim with its value, both or neither. A pasted
// confirmation, a bot token, workspaces, and any field another kind takes
// are refused. Each value is kept trimmed of surrounding spaces.
func oidcShape(kind, name string) func(h *handler, req *credentialsRequest) error {
	title := name
	if title == "" {
		title = "An OpenID Connect login"
	}
	return func(h *handler, req *credentialsRequest) error {
		switch {
		case req.ConfirmPending:
			return invalid("This login's details are typed in here, so there are no pasted details to confirm.")
		case req.RosterToken != "":
			return invalid(title + " takes no bot token.")
		case req.Tenants != nil:
			return invalid(title + " takes no workspaces: it admits its company's people.")
		}
		req.ClientID, req.ClientSecret = strings.TrimSpace(req.ClientID), strings.TrimSpace(req.ClientSecret)
		if !credentialsShaped(req.ClientID) {
			return invalid("Enter the client ID the provider gave the app.")
		}
		if !credentialsShaped(req.ClientSecret) {
			return invalid("Enter the client secret the provider gave the app.")
		}
		req.Label = strings.TrimSpace(req.Label)
		if len(req.Label) > oidcLabelMax || hasControl(req.Label) {
			return invalid("Enter a label of at most 60 characters, on one line.")
		}
		if kind == "oidc" && req.Label == "" {
			return invalid("Enter a label: it names this login on the sign-in page.")
		}
		switch kind {
		case "google", "microsoft":
			if req.Issuer != "" {
				return invalid(title + " takes no issuer address: the server knows it.")
			}
		default:
			issuer, err := h.issuerAddress(req.Issuer)
			if err != nil {
				return err
			}
			req.Issuer = issuer
		}
		if kind == "google" {
			domains, err := googleDomains(req.Domains)
			if err != nil {
				return err
			}
			req.Domains = domains
		} else if req.Domains != nil {
			return invalid(title + " takes no domains.")
		}
		req.TenantID = strings.TrimSpace(req.TenantID)
		if kind == "microsoft" {
			if !tenantGUID.MatchString(req.TenantID) {
				return invalid("Enter the directory (tenant) ID from the app's overview in Entra, a GUID like " +
					"00000000-0000-0000-0000-000000000000; common, organizations and consumers are not a tenant.")
			}
			req.TenantID = strings.ToLower(req.TenantID)
		} else if req.TenantID != "" {
			return invalid(title + " takes no tenant ID.")
		}
		req.RequiredClaim, req.RequiredValue = strings.TrimSpace(req.RequiredClaim), strings.TrimSpace(req.RequiredValue)
		switch {
		case kind != "oidc" && (req.RequiredClaim != "" || req.RequiredValue != ""):
			return invalid(title + " takes no required claim.")
		case req.RequiredValue != "" && req.RequiredClaim == "":
			return invalid("Name the claim the required value must be in.")
		case req.RequiredClaim != "" && req.RequiredValue == "":
			return invalid("Enter the value the required claim must carry.")
		case len(req.RequiredClaim) > oidcClaimMax || hasControl(req.RequiredClaim) ||
			len(req.RequiredValue) > setupValueMax || hasControl(req.RequiredValue):
			return invalid("Enter a required claim of at most 128 characters and its value on one line.")
		}
		return nil
	}
}

// hasControl reports whether s holds a control character, a line break
// among them.
func hasControl(s string) bool {
	return strings.IndexFunc(s, unicode.IsControl) >= 0
}

// issuerAddress answers the issuer address raw names: trimmed of
// surrounding spaces and of a trailing discovery path or one trailing
// slash. It must be an https:// address with a host and no user, query or
// fragment; an http:// one is taken only on a development server
// (Deployment.AllowPrivate). Any other is 400 invalid.
func (h *handler) issuerAddress(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if t, ok := strings.CutSuffix(s, wellKnown); ok {
		s = t
	} else {
		s = strings.TrimSuffix(s, "/")
	}
	if s == "" || len(s) > setupValueMax {
		return "", invalid("Enter the issuer address, like https://acme.okta.com.")
	}
	u, err := url.Parse(s)
	if err != nil || u.Host == "" || u.Opaque != "" || u.User != nil || u.RawQuery != "" || u.ForceQuery ||
		u.Fragment != "" || strings.ContainsAny(s, "?# ") {
		return "", invalid("Enter the issuer address as https:// and a host, like https://acme.okta.com, with no ? or #.")
	}
	if u.Scheme != "https" && (u.Scheme != "http" || !h.dep.AllowPrivate) {
		return "", invalid("The issuer address must start with https://.")
	}
	return s, nil
}

// googleDomains answers a Google login's domains: one to oidcDomainsMax,
// each a host name with at least one dot, kept in lower case and trimmed,
// none twice. Any other list is 400 invalid.
func googleDomains(in []string) ([]string, error) {
	if len(in) == 0 {
		return nil, invalid("Enter the company's Google Workspace domains, like example.com.")
	}
	if len(in) > oidcDomainsMax {
		return nil, invalid("Enter at most 20 domains.")
	}
	out := make([]string, 0, len(in))
	for _, d := range in {
		d = strings.ToLower(strings.TrimSpace(d))
		if !hostName(d) {
			if len(d) > 64 {
				d = d[:64] + "…"
			}
			return nil, invalid("\"" + d + "\" is not a domain. Enter domains like example.com.")
		}
		for _, have := range out {
			if have == d {
				return nil, invalid(d + " is among the domains twice.")
			}
		}
		out = append(out, d)
	}
	return out, nil
}

// hostName reports whether d is a lower-case host name of two labels or
// more: letters, digits and inner hyphens, each label 1 to 63 bytes, at
// most 253 in all.
func hostName(d string) bool {
	if len(d) > 253 || !strings.Contains(d, ".") {
		return false
	}
	for _, label := range strings.Split(d, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return true
}

// pendingSavedOut answers credentials stored in the pending slot: pending
// is always true, provider is the login as it reads now, and url, on a
// save that started its test, the provider's page the web client sends the
// browser to.
type pendingSavedOut struct {
	Pending  bool         `json:"pending"`
	Provider *providerOut `json:"provider"`
	URL      string       `json:"url,omitempty"`
}

// oidcReader reads the shaped request req for the login p into the
// credentials its pending slot is to hold (oidcPending).
type oidcReader func(h *handler, ctx context.Context, p metadb.LoginProvider, req credentialsRequest) (metadb.PendingCredentials, error)

// oidcPending answers the pending credentials of a login p of kind from
// the request req, shaped (oidcShape), whether an administrator typed it or
// a paste link brought it. In order: the server unable to host the login is
// provider-not-ready (setupAddresses); the issuer (typed, Google's, or the
// Entra tenant's) is read from its discovery document (discoverIssuer: 503
// provider-unavailable when it does not answer, 400 invalid when it reports
// another issuer, names an endpoint that is not https or leaves one out). The credentials are the client id and secret, the issuer,
// the label (by default a Google login's first domain and an Okta login's
// issuer host), the tenants (Google's domains, the Entra tenant, or the
// issuer itself) and an "oidc" login's required claim. Nothing is stored.
func oidcPending(kind string) oidcReader {
	return func(h *handler, ctx context.Context, p metadb.LoginProvider, req credentialsRequest) (metadb.PendingCredentials, error) {
		if _, _, err := h.setupAddresses(p.ID); err != nil {
			return metadb.PendingCredentials{}, err
		}
		bases := h.logins.oidcBases
		issuer := req.Issuer
		switch kind {
		case "google":
			issuer = bases.Google
		case "microsoft":
			issuer = bases.Microsoft + "/" + req.TenantID + "/v2.0"
		}
		issuer, err := h.discoverIssuer(ctx, issuer)
		if err != nil {
			return metadb.PendingCredentials{}, err
		}
		pc := metadb.PendingCredentials{ClientID: req.ClientID, ClientSecret: req.ClientSecret, Issuer: issuer, Label: req.Label}
		switch kind {
		case "google":
			for _, d := range req.Domains {
				pc.Tenants = append(pc.Tenants, metadb.LoginTenant{ID: d, Label: d})
			}
			if pc.Label == "" {
				pc.Label = req.Domains[0]
			}
		case "microsoft":
			pc.Tenants = []metadb.LoginTenant{{ID: req.TenantID, Label: pc.Label}}
		default:
			if u, err := url.Parse(issuer); err == nil && pc.Label == "" {
				pc.Label = u.Host
			}
			pc.Tenants = []metadb.LoginTenant{{ID: issuer, Label: pc.Label}}
			pc.Settings = metadb.ProviderSettings{RequiredClaim: req.RequiredClaim, RequiredValue: req.RequiredValue}
		}
		return pc, nil
	}
}

// oidcCredentials is postProviderCredentials for a login p, its request
// shaped (oidcShape) and the server unlocked: the credentials are read
// (pending: oidcPending's refusals), then the step-up, and they replace
// whatever waits in the pending slot → 200 {"pending": true, "provider":
// providerOut}. The live credentials, their verification, on or off and the
// provider the registry built from them are untouched. With "test" (the
// caller a web session, checked by postProviderCredentials), the test's
// start first takes its place on the caps, before anything is fetched
// (holdTest: 429 locked-out, or 503), and once the credentials are stored
// the test of exactly that save, named by its digest, starts (testSaved),
// its start stored as the test route stores one and the sign-in cookie set
// → 200 with "url" too. The one step-up covers the save and the test. A
// start that cannot be made after the save is the answer, with no start
// stored: provider-unavailable or 503 past the stored starts' cap, the
// credentials left pending; or login-expired, a later save having replaced
// them in the slot. Every refusal after the save names it, "saved" being
// its digest (writeTestRefusal); a refusal before it names none.
func oidcCredentials(pending oidcReader) func(h *handler, w http.ResponseWriter, r *http.Request, p metadb.LoginProvider, req credentialsRequest) {
	return func(h *handler, w http.ResponseWriter, r *http.Request, p metadb.LoginProvider, req credentialsRequest) {
		var th *testHold
		if req.Test {
			if th = h.holdTest(w, r, p); th == nil {
				return
			}
			defer h.releaseTest(th)
		}
		ctx, cancel := context.WithTimeout(r.Context(), setupCallTimeout)
		defer cancel()
		pc, err := pending(h, ctx, p, req)
		if err != nil {
			writeRefusal(w, err)
			return
		}
		if !h.requireCurrentPasswordAndCode(w, r, req.CurrentPassword, req.TOTP) {
			return
		}
		digest, err := h.db.SavePendingSlot(p.ID, pc)
		if err != nil {
			writeRefusal(w, err)
			return
		}
		saved, err := h.db.LoginProvider(p.ID)
		if err != nil {
			writeTestRefusal(w, th, err, digest)
			return
		}
		out, err := h.providerOut(saved)
		if err != nil {
			writeTestRefusal(w, th, err, digest)
			return
		}
		answer := pendingSavedOut{Pending: true, Provider: &out}
		if th != nil {
			authURL, ok := h.testSaved(w, r, th, saved, digest)
			if !ok {
				return
			}
			answer.URL = authURL
		}
		writeJSON(w, http.StatusOK, answer)
	}
}

// oidcPasteRead is the paste link's read for these kinds: the pasted
// details are read as typed ones are (pending) → {"pending": true}. They
// wait in the pending slot until an administrator's test sign-in proves
// them (logintest.go); nothing else makes them the login's own.
func oidcPasteRead(pending oidcReader) func(h *handler, ctx context.Context, p metadb.LoginProvider, req credentialsRequest) (metadb.PendingCredentials, map[string]any, error) {
	return func(h *handler, ctx context.Context, p metadb.LoginProvider, req credentialsRequest) (metadb.PendingCredentials, map[string]any, error) {
		pc, err := pending(h, ctx, p, req)
		if err != nil {
			return metadb.PendingCredentials{}, nil, err
		}
		return pc, map[string]any{"pending": true}, nil
	}
}

// oidcAppSteps are, by kind, the steps of the text an administrator sends
// whoever creates the provider's app (oidcSetupRequest), with %[1]s the
// redirect address, %[2]s the start address and %[3]s the paste link.
var oidcAppSteps = map[string]string{
	"google": "1. In the Google Cloud console, create an OAuth client ID of the type Web application, " +
		"with this authorized redirect URI: %[1]s\n" +
		"2. Paste its Client ID and Client Secret, with our Google Workspace domains, here: %[3]s\n",
	"microsoft": "1. In Microsoft Entra ID, register an app for the accounts in our directory only, " +
		"with this Web redirect URI: %[1]s\n" +
		"2. Under Token configuration, add the optional claim acct to its ID token; under Certificates & secrets, create a client secret.\n" +
		"3. Paste the Directory (tenant) ID, the Application (client) ID and the client secret's value here: %[3]s\n",
	"okta": "1. In Okta, create an app integration of the type OIDC Web Application, with this sign-in redirect URI: %[1]s " +
		"and this initiate login URI: %[2]s, and assign it to the people who sign in.\n" +
		"2. Paste our Okta address (like https://acme.okta.com), its Client ID and its Client Secret here: %[3]s\n",
	"oidc": "1. In our identity provider, create an OpenID Connect web application (a confidential client, authorization code flow), " +
		"with this redirect URI: %[1]s and, if it asks for one, this initiate login URI: %[2]s\n" +
		"2. Paste its issuer address, Client ID and Client Secret, with a name for the sign-in button, here: %[3]s\n",
}

// oidcSetupRequest is the text an administrator sends whoever creates the
// provider's app of a login of kind: the kind's steps (oidcAppSteps).
func oidcSetupRequest(kind string) func(p metadb.LoginProvider, server, redirect, start, paste string) string {
	return func(p metadb.LoginProvider, server, redirect, start, paste string) string {
		name := kindName(p)
		if name == "" {
			name = "OpenID Connect"
		}
		return "I'm setting up sign-in with " + name + " for our HyperDrop server " + server + ". Could you create the app for it?\n\n" +
			fmt.Sprintf(oidcAppSteps[kind], redirect, start, paste) +
			"\nThe paste link works once, for 7 days."
	}
}

// discoverIssuer reads issuer's discovery document and answers the issuer
// to store: issuer itself when the document reports it, or the reported
// one when the two differ by a trailing slash alone and the reported
// address's own document reports it too. An issuer that does not answer is
// errProviderUnavailable; a document reporting another issuer, or not one
// at all, naming an endpoint the login client's scheme rule refuses
// (oidc.ErrEndpointRefused), or leaving out an endpoint a sign-in needs
// (oidc.ErrIncomplete), is 400 invalid, before anything is saved.
func (h *handler) discoverIssuer(ctx context.Context, issuer string) (string, error) {
	reported, err := oidc.Discover(ctx, h.logins.outbound, issuer)
	if err == nil && reported != issuer && strings.TrimSuffix(reported, "/") == strings.TrimSuffix(issuer, "/") {
		issuer = reported
		reported, err = oidc.Discover(ctx, h.logins.outbound, issuer)
	}
	switch {
	case errors.Is(err, companylogin.ErrUnreachable):
		return "", errProviderUnavailable
	case errors.Is(err, oidc.ErrEndpointRefused):
		return "", invalid("This provider names sign-in addresses that don't use https. HyperDrop signs in only over https.")
	case errors.Is(err, oidc.ErrIncomplete):
		return "", invalid("This address does not answer as a complete OpenID Connect issuer. Check the address and try again.")
	case err != nil:
		return "", invalid("This address does not answer as an OpenID Connect issuer. Check the address and try again.")
	case reported != issuer:
		if len(reported) > setupValueMax {
			reported = reported[:setupValueMax] + "…"
		}
		return "", invalid("This address reports its issuer as " + reported + ". Enter that address.")
	}
	return issuer, nil
}

// oidcDescribe adds a login of kind's own fields to out: a Google login's
// domains, an Entra login's tenant, an "oidc" login's required claim, and
// what waits in the pending slot pc (nil for nothing) without its secret,
// with the same fields of its own.
func oidcDescribe(kind string) func(p metadb.LoginProvider, pc *metadb.PendingCredentials, out *providerOut) {
	return func(p metadb.LoginProvider, pc *metadb.PendingCredentials, out *providerOut) {
		switch kind {
		case "google":
			out.Domains = tenantIDs(p)
		case "microsoft":
			if len(p.Tenants) > 0 {
				out.TenantID = p.Tenants[0].ID
			}
		case "oidc":
			out.RequiredClaim, out.RequiredValue = p.Settings.RequiredClaim, p.Settings.RequiredValue
		}
		if pc == nil {
			return
		}
		pend := &pendingLoginOut{Issuer: pc.Issuer, ClientID: pc.ClientID, Label: pc.Label, Pasted: pc.Pasted}
		switch kind {
		case "google":
			for _, t := range pc.Tenants {
				pend.Domains = append(pend.Domains, t.ID)
			}
		case "microsoft":
			if len(pc.Tenants) > 0 {
				pend.TenantID = pc.Tenants[0].ID
			}
		case "oidc":
			pend.RequiredClaim, pend.RequiredValue = pc.Settings.RequiredClaim, pc.Settings.RequiredValue
		}
		out.Pending = pend
	}
}
