package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"hyperdrop/server/internal/auditlog"
	companylogin "hyperdrop/server/internal/login"
	"hyperdrop/server/internal/login/oidc"
	"hyperdrop/server/internal/metadb"
)

// The OpenID Connect kinds: Google Workspace, Microsoft Entra ID, Okta,
// Keycloak, authentik and any other OpenID Connect provider ("oidc"), one
// provider package for the six (login/oidc), each kind a profile of rules
// and words (oidcProfile). Credentials an administrator types, or someone
// else pastes through a paste link, land in the login's pending slot,
// where they wait for a test sign-in to prove them; the live credentials,
// verification and on or off stay as they are meanwhile. None of the six
// reads a directory with its credentials, so a login of these kinds is
// limited (limited) until a directory of its own is active: for the kinds
// taking SCIM, the one the company's directory pushes (scimroster.go).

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
	// oidcLabelMax bounds a login's label, in characters.
	oidcLabelMax = 60
	// oidcDomainsMax bounds a Google login's domains.
	oidcDomainsMax = 20
	// oidcClaimMax bounds the name of a required claim, in characters.
	oidcClaimMax = 128
	// wellKnown is the path of an issuer's discovery document under it.
	wellKnown = "/.well-known/openid-configuration"
)

// tenantGUID is an Entra directory (tenant) id: a GUID in its 8-4-4-4-12
// form.
var tenantGUID = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

// claimRule is whether a kind's credentials take a required claim with its
// value: none, optional, or required.
type claimRule int

const (
	claimNone claimRule = iota
	claimOptional
	claimRequired
)

// The refusals of a provider that signs ID tokens only with the client
// secret (oidc.ErrSymmetricOnly), which the server never verifies.
const (
	symmetricOnlyGeneric = "This provider signs its tokens only with the client secret. " +
		"Choose a signing key for the app in your provider, then save again."
	symmetricOnlyAuthentik = "authentik signs this application's tokens with its client secret. " +
		"Choose a Signing Key on the provider, like the authentik Self-signed Certificate, then save again."
)

// oidcProfile is what one OpenID Connect kind is: its row and its own rules.
type oidcProfile struct {
	row loginKind // name, vendor, directory, pkce, provesByTest, scim
	// fixedIssuer: the server knows the issuer (Google, Entra), so none is
	// typed.
	fixedIssuer bool
	// labelRequired: the login is named by its label, which must be typed.
	labelRequired bool
	// claim is whether the credentials take a required claim.
	claim claimRule
	// issuer is the kind's rule on the trimmed issuer address, run before
	// issuerAddress: it answers the address tidied to the kind's issuer or
	// a 400 invalid refusal; nil: none.
	issuer func(raw string) (string, error)
	// example is the issuer address issuerAddress's refusals show; "":
	// Okta's.
	example string
	// dottedClaim refuses a required claim whose name holds a dot with this
	// sentence; "": such a name is taken.
	dottedClaim string
	// symmetricOnly is the refusal of a provider signing only with the
	// client secret; "": symmetricOnlyGeneric.
	symmetricOnly string
	// reported answers the refusal of a reported issuer other than the one
	// asked; nil or "": the generic one naming it.
	reported func(reported string) string
}

// oidcProfiles is every OpenID Connect kind's profile, by its stored name.
func oidcProfiles() map[string]oidcProfile {
	row := func(name, vendor, directory string, scim bool) loginKind {
		return loginKind{name: name, vendor: vendor, directory: directory, pkce: true, provesByTest: true, scim: scim}
	}
	return map[string]oidcProfile{
		"google":    {row: row("Google Workspace", "", dirPull, false), fixedIssuer: true},
		"microsoft": {row: row("Microsoft Entra ID", "", dirPush, true), fixedIssuer: true},
		"okta":      {row: row("Okta", "Okta", dirPush, true)},
		"oidc":      {row: row("", "", dirPush, true), labelRequired: true, claim: claimOptional},
		"keycloak": {row: row("", "Keycloak", dirPush, false), labelRequired: true, claim: claimRequired, issuer: keycloakIssuer,
			example: keycloakExample,
			dottedClaim: "Keycloak nests a claim whose name has a dot, like realm_access.roles, and HyperDrop reads only a " +
				"claim at the top of the ID token. Add a mapper whose token claim name has no dot, like groups."},
		"authentik": {row: row("", "authentik", dirPush, true), labelRequired: true, claim: claimOptional, issuer: authentikIssuer,
			example:       authentikExample,
			symmetricOnly: symmetricOnlyAuthentik, reported: authentikReported},
	}
}

// oidcKinds is the OpenID Connect kinds' entries in loginKinds, by their
// stored names, built from their profiles.
func oidcKinds() map[string]loginKind {
	out := map[string]loginKind{}
	for kind, pr := range oidcProfiles() {
		k := pr.row
		k.build = oidcBuild(kind)
		k.shape = oidcShape(kind, pr)
		k.credentials = oidcCredentials(oidcPending(kind, pr))
		k.describe = oidcDescribe(kind, pr)
		k.paste = &pasteSetup{request: oidcSetupRequest(kind, pr), addresses: true, read: oidcPasteRead(oidcPending(kind, pr)),
			spaced: true}
		out[kind] = k
	}
	return out
}

// The addresses a Keycloak and an authentik login's refusals show.
const (
	keycloakExample  = "https://sso.acme.example/realms/acme"
	authentikExample = "https://auth.acme.example/application/o/hyperdrop/"
	// keycloakRealmExample and authentikIssuerExample are the sentences
	// asking for them.
	keycloakRealmExample   = "Enter the realm's address, like " + keycloakExample + "."
	authentikIssuerExample = "Enter the application's issuer, like " + authentikExample + "."
)

// authentikShared are the slugs of authentik's addresses under
// /application/o/ that are the same for every application.
var authentikShared = map[string]bool{"authorize": true, "token": true, "userinfo": true, "introspect": true,
	"revoke": true, "device": true}

// cutAfter answers raw, an address with a scheme and a host, cut at the end
// of the path segment that follows the first run of segments named in
// prefix, with no query or fragment, and the segments it keeps, each
// decoded. The path is split on the slashes raw itself spells as slashes
// (url.URL.RawPath, which holds raw's own spelling whenever it differs from
// the one url.URL.String writes; EscapedPath would spell it anew, turning an
// encoded slash into a real one, when raw also holds a character such as
// '"' or '|' that a path does not carry unencoded), and each segment is
// compared decoded. ok is false when raw is no such address, its path holds
// no such run followed by a segment that is not empty, any segment of its
// path, kept or not, is "." or "..", or a segment it would keep decodes to
// one holding a slash or a ';': cutting there would name another path than
// raw does, to a server that resolves dot segments or reads path
// parameters, or its host is empty (https://:443/...). The answer spells
// each segment it keeps as raw does, in RFC 3986's normal form
// (normalEscapes), when that spelling is a valid escaped one, so a realm
// holding ( ) ! * or ' keeps the spelling its provider's issuer has, and
// any other segment in the one way url.URL.String writes it.
func cutAfter(raw string, prefix ...string) (cut string, kept []string, ok bool) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Hostname() == "" || u.Opaque != "" {
		return "", nil, false
	}
	path := u.RawPath
	if path == "" {
		path = u.EscapedPath()
	}
	escaped := strings.Split(path, "/")
	segs := make([]string, len(escaped))
	for i, e := range escaped {
		if segs[i], err = url.PathUnescape(e); err != nil || segs[i] == "." || segs[i] == ".." {
			return "", nil, false
		}
	}
	for i := 0; i+len(prefix) < len(segs); i++ {
		end := i + len(prefix) + 1
		if !slices.Equal(segs[i:end-1], prefix) || segs[end-1] == "" {
			continue
		}
		kept = segs[:end]
		for _, seg := range kept {
			if strings.ContainsAny(seg, "/;") {
				return "", nil, false
			}
		}
		spelled := make([]string, end)
		for i, seg := range kept {
			spelled[i] = segmentSpelling(escaped[i], seg)
		}
		u.Path, u.RawPath = strings.Join(kept, "/"), strings.Join(spelled, "/")
		u.RawQuery, u.ForceQuery, u.Fragment, u.RawFragment = "", false, "", ""
		return u.String(), kept, true
	}
	return "", nil, false
}

// segmentSpelling is how a cut address spells one path segment raw spelled
// typed and that decodes to decoded: typed in its normal form
// (normalEscapes) when url.URL writes a path holding it as typed, else the
// one way it writes decoded.
func segmentSpelling(typed, decoded string) string {
	if u, err := url.Parse("/" + typed); err == nil && u.Path == "/"+decoded && u.EscapedPath() == "/"+typed {
		return normalEscapes(typed)
	}
	return strings.TrimPrefix((&url.URL{Path: "/" + decoded}).EscapedPath(), "/")
}

// normalEscapes is s, a valid escaped path segment, in RFC 3986's normal
// form (§ 6.2.2): each escape of an unreserved character (a letter, a
// digit, - . _ ~) written as that character and every other escape's hex
// digits in upper case, every other character as s has it. It decodes to
// what s decodes to, and it is how a provider spells its own issuer.
func normalEscapes(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] != '%' || i+2 >= len(s) {
			b.WriteByte(s[i])
			continue
		}
		v, err := strconv.ParseUint(s[i+1:i+3], 16, 8)
		if err != nil {
			b.WriteByte(s[i])
			continue
		}
		if c := byte(v); unreserved(c) {
			b.WriteByte(c)
		} else {
			b.WriteString("%" + strings.ToUpper(s[i+1:i+3]))
		}
		i += 2
	}
	return b.String()
}

// unreserved reports whether c is an unreserved character of RFC 3986
// (§ 2.3), which an address means the same whether it is escaped or not.
func unreserved(c byte) bool {
	return 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' || c == '-' || c == '.' || c == '_' || c == '~'
}

// keycloakIssuer is a Keycloak login's issuer rule: the realm's address,
// what comes before /realms/ kept (the /auth prefix, a relative path) and
// everything after the realm dropped (an account console, an endpoint, a
// discovery address, a query, a fragment). The admin console's address
// (a path holding /admin/ and /console, or /admin/realms/, the admin REST
// API's), an address it cannot cut (cutAfter) and the master realm are 400
// invalid.
func keycloakIssuer(raw string) (string, error) {
	if u, err := url.Parse(raw); err == nil && strings.Contains(u.Path, "/admin/") && strings.Contains(u.Path, "/console") {
		return "", invalid("That is Keycloak's admin console. " + keycloakRealmExample)
	}
	cut, kept, ok := cutAfter(raw, "realms")
	switch {
	case !ok:
		return "", invalid(keycloakRealmExample)
	case len(kept) >= 3 && kept[len(kept)-3] == "admin":
		return "", invalid("That is Keycloak's admin console. " + keycloakRealmExample)
	case kept[len(kept)-1] == "master":
		return "", invalid("The master realm is for administering Keycloak. Enter the realm your company's people sign in to.")
	}
	return cut, nil
}

// authentikIssuer is an authentik login's issuer rule: the application's
// issuer without its trailing slash, which discovery gives back
// (discoverIssuer), what comes before /application/o/ kept and everything
// after the slug dropped. An address it cannot cut (cutAfter), or one of
// the addresses shared by every application (authentikShared), is 400
// invalid.
func authentikIssuer(raw string) (string, error) {
	cut, kept, ok := cutAfter(raw, "application", "o")
	switch {
	case !ok:
		return "", invalid(authentikIssuerExample)
	case authentikShared[kept[len(kept)-1]]:
		return "", invalid("That address is the same for every authentik application. " + authentikIssuerExample)
	}
	return cut, nil
}

// authentikReported is an authentik login's refusal of a reported issuer
// other than the one asked: an issuer whose path is empty or "/" is the
// provider's global Issuer mode; "" for any other.
func authentikReported(reported string) string {
	if u, err := url.Parse(reported); err == nil && (u.Path == "" || u.Path == "/") {
		return "This authentik provider gives every application the same issuer. " +
			"Set its Issuer mode to the one based on the application slug, then save again."
	}
	return ""
}

// oidcBuild builds a login of kind from c through its issuer's discovery
// document; its roster is the rows the company's directory pushed while
// that directory is active (c.PushDirectory), and none otherwise.
func oidcBuild(kind string) func(r *loginRegistry, ctx context.Context, c kindConfig) (companylogin.Provider, companylogin.Roster, error) {
	return func(r *loginRegistry, ctx context.Context, c kindConfig) (companylogin.Provider, companylogin.Roster, error) {
		p, err := oidc.New(ctx, oidc.Config{Kind: kind, Issuer: c.Issuer, ClientID: c.ClientID, ClientSecret: c.ClientSecret,
			Tenants: c.Tenants, RequiredClaim: c.RequiredClaim, RequiredValue: c.RequiredValue, HTTP: r.outbound})
		if err != nil {
			return nil, nil, err
		}
		if c.PushDirectory {
			return p, r.scimRoster(c.ProviderID, firstTenantOf(c.Tenants)), nil
		}
		return p, nil, nil
	}
}

// invalid is the 400 invalid refusal saying msg.
func invalid(msg string) error { return refuse(http.StatusBadRequest, "invalid", msg) }

// oidcShape takes a credentials request for a login of kind, its profile
// pr: the client id and secret, each set and at most setupValueMax bytes; a
// label of at most oidcLabelMax characters on one line, which a kind named by
// its label must have; the issuer address of a kind whose issuer is typed,
// tidied by the kind's own rule (pr.issuer) and then issuerAddress, and
// none for Google or Entra, whose issuer the server knows; a Google login's
// domains (googleDomains) and an Entra login's tenant id, a GUID kept in
// lower case; and a required claim with its value, both or neither, where
// the kind takes one (pr.claim), both where it requires one, a claim
// name with no dot where the kind refuses one (pr.dottedClaim), and none of
// the claims that describe the sign-in (signInClaims). A pasted
// confirmation, a bot token, workspaces, the SAML kind's fields
// (samlFieldsIn) and any field another kind takes are refused. Each value
// is kept trimmed of surrounding spaces.
func oidcShape(kind string, pr oidcProfile) func(h *handler, req *credentialsRequest) error {
	title := pr.row.name
	if title == "" {
		title = pr.row.vendor
	}
	if title == "" {
		title = "An OpenID Connect login"
	}
	return func(h *handler, req *credentialsRequest) error {
		switch {
		case req.ConfirmPending:
			return invalid("This login's details are typed in here, so there are no pasted details to confirm.")
		case req.SlackSigningSecret != "":
			return invalid(title + " takes no Slack signing secret.")
		case req.RosterToken != "":
			return invalid(title + " takes no bot token.")
		case req.Tenants != nil:
			return invalid(title + " takes no workspaces: it admits its company's people.")
		case samlFieldsIn(*req):
			return invalid(title + " takes no SAML metadata, attribute names or SCIM match.")
		}
		req.ClientID, req.ClientSecret = strings.TrimSpace(req.ClientID), strings.TrimSpace(req.ClientSecret)
		if !credentialsShaped(req.ClientID) {
			return invalid("Enter the client ID the provider gave the app.")
		}
		if !credentialsShaped(req.ClientSecret) {
			return invalid("Enter the client secret the provider gave the app.")
		}
		req.Label = strings.TrimSpace(req.Label)
		if utf8.RuneCountInString(req.Label) > oidcLabelMax || hasControl(req.Label) {
			return invalid("Enter a label of at most 60 characters, on one line.")
		}
		if pr.labelRequired && req.Label == "" {
			return invalid("Enter a label: it names this login on the sign-in page.")
		}
		if pr.fixedIssuer {
			if req.Issuer != "" {
				return invalid(title + " takes no issuer address: the server knows it.")
			}
		} else {
			raw := strings.TrimSpace(req.Issuer)
			if pr.issuer != nil {
				tidied, err := pr.issuer(raw)
				if err != nil {
					return err
				}
				raw = tidied
			}
			issuer, err := h.issuerAddress(raw, pr.example)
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
		case pr.claim == claimNone && (req.RequiredClaim != "" || req.RequiredValue != ""):
			return invalid(title + " takes no required claim.")
		case pr.claim == claimRequired && req.RequiredClaim == "" && req.RequiredValue == "":
			return invalid("Enter the claim and its value that let people in. Without them, everyone in the realm could sign in.")
		case pr.dottedClaim != "" && strings.Contains(req.RequiredClaim, "."):
			return invalid(pr.dottedClaim)
		case signInClaims[req.RequiredClaim]:
			return invalid("The claim " + req.RequiredClaim + " describes the sign-in, not the person, so it cannot decide " +
				"who signs in. Name a claim your provider sets for the people this login lets in, like groups.")
		case req.RequiredValue != "" && req.RequiredClaim == "":
			return invalid("Name the claim the required value must be in.")
		case req.RequiredClaim != "" && req.RequiredValue == "":
			return invalid("Enter the value the required claim must carry.")
		case utf8.RuneCountInString(req.RequiredClaim) > oidcClaimMax || hasControl(req.RequiredClaim) ||
			len(req.RequiredValue) > setupValueMax || hasControl(req.RequiredValue):
			return invalid("Enter a required claim of at most 128 characters and its value on one line.")
		}
		return nil
	}
}

// signInClaims are the ID token claims that describe the sign-in rather
// than the person: who issued it and for whom, its times, its hashes and
// session, and how the person authenticated. A required claim is never one
// of them, since a value every token of the issuer or the app carries
// admits everyone, and one each token makes up admits nobody.
var signInClaims = map[string]bool{
	"iss": true, "aud": true, "azp": true, "sub": true, "typ": true, "nonce": true, "iat": true, "exp": true,
	"nbf": true, "auth_time": true, "at_hash": true, "c_hash": true, "acr": true, "amr": true, "sid": true, "jti": true,
}

// hasControl reports whether s holds a control character or a line or
// paragraph separator (U+2028, U+2029): anything that breaks a line.
func hasControl(s string) bool {
	return strings.IndexFunc(s, func(r rune) bool { return unicode.IsControl(r) || r == '\u2028' || r == '\u2029' }) >= 0
}

// issuerAddress answers the issuer address raw names: trimmed of
// surrounding spaces and of a trailing discovery path (with or without a
// slash after it) or one trailing slash. It must be an https:// address
// with a host and no user, query or fragment; an http:// one is taken only on a development server
// (Deployment.AllowPrivate). Any other is 400 invalid, its sentence showing
// the address example ("" for Okta's, https://acme.okta.com).
func (h *handler) issuerAddress(raw, example string) (string, error) {
	if example == "" {
		example = "https://acme.okta.com"
	}
	s := strings.TrimSpace(raw)
	if t, ok := strings.CutSuffix(strings.TrimSuffix(s, "/"), wellKnown); ok {
		s = t
	} else {
		s = strings.TrimSuffix(s, "/")
	}
	if s == "" || len(s) > setupValueMax {
		return "", invalid("Enter the issuer address, like " + example + ".")
	}
	u, err := url.Parse(s)
	if err != nil || u.Hostname() == "" || u.Opaque != "" || u.User != nil || u.RawQuery != "" || u.ForceQuery ||
		u.Fragment != "" || strings.ContainsAny(s, "?# ") {
		return "", invalid("Enter the issuer address as https:// and a host, like " + example + ", with no ? or #.")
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
// another issuer, names an endpoint that is not https, leaves one out or signs
// only with the client secret). The credentials are the client id and secret, the issuer,
// the label (by default a Google login's first domain and an Okta login's
// issuer host), the tenants (Google's domains, the Entra tenant, or the
// issuer itself) and the required claim of a kind that takes one. Nothing
// is stored.
func oidcPending(kind string, pr oidcProfile) oidcReader {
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
		issuer, err := h.discoverIssuer(ctx, issuer, pr)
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
		}
		if pr.claim != claimNone {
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
		if !h.requireStepUp(w, r, req.CurrentPassword, req.TOTP) {
			return
		}
		digest, err := h.db.SavePendingSlot(p.ID, pc)
		if err != nil {
			writeRefusal(w, err)
			return
		}
		h.auditLogin(r, auditlog.ActLoginCredentials, p, nil)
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
// Keycloak's and authentik's name each field under the label its console
// shows.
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
	"keycloak": "1. In our Keycloak realm, create an OpenID Connect client with Client authentication on and Standard flow on, " +
		"with this address in Valid redirect URIs: %[1]s and this one in Home URL: %[2]s\n" +
		"2. Add a Group Membership mapper to the client with the token claim name groups and Add to ID token on, " +
		"and put the people who sign in into one group.\n" +
		"3. Paste the realm's address (like https://sso.acme.example/realms/acme), the Client ID and the Client Secret, " +
		"with a name for the sign-in button, the claim groups and the group's full path (like /hyperdrop-users), here: %[3]s\n",
	"authentik": "1. In authentik, create an application with an OAuth2/OpenID Provider: " +
		"the Authorization Flow default-provider-authorization-implicit-consent, Client Type Confidential, a Signing Key chosen, " +
		"this address in Redirect URIs/Origins (RegEx), matching Strict: %[1]s and this one in Launch URL: %[2]s. " +
		"Bind the group of the people who sign in to the application.\n" +
		"2. Paste the provider's issuer (like https://auth.acme.example/application/o/hyperdrop/), its Client ID and its Client Secret, " +
		"with a name for the sign-in button, here: %[3]s\n",
}

// oidcSetupRequest is the text an administrator sends whoever creates the
// provider's app of a login of kind, its profile pr: the kind's steps
// (oidcAppSteps), naming the product (pr.row.vendor), else the login
// (kindName), else "OpenID Connect".
func oidcSetupRequest(kind string, pr oidcProfile) func(p metadb.LoginProvider, server, redirect, start, paste string) (string, error) {
	return func(p metadb.LoginProvider, server, redirect, start, paste string) (string, error) {
		name := pr.row.vendor
		if name == "" {
			name = kindName(p)
		}
		if name == "" {
			name = "OpenID Connect"
		}
		return "I'm setting up sign-in with " + name + " for our HyperDrop server " + server + ". Could you create the app for it?\n\n" +
			fmt.Sprintf(oidcAppSteps[kind], redirect, start, paste) +
			"\nThe paste link works once, for 7 days.", nil
	}
}

// discoverIssuer reads issuer's discovery document for a login of the
// profile pr and answers the issuer to store: issuer itself when the
// document reports it, or the reported one when the two differ by a
// trailing slash alone: both spellings name the same document, which is
// read once. An issuer that does not answer is errProviderUnavailable; a document
// reporting another issuer (in the kind's words, pr.reported, where it has
// its own), or not one at all, naming an endpoint the login client's scheme
// rule refuses (oidc.ErrEndpointRefused), leaving out an endpoint a sign-in
// needs (oidc.ErrIncomplete), or advertising only algorithms signed with
// the client secret (oidc.ErrSymmetricOnly, pr.symmetricOnly), is 400
// invalid, before anything is saved.
func (h *handler) discoverIssuer(ctx context.Context, issuer string, pr oidcProfile) (string, error) {
	reported, err := oidc.Discover(ctx, h.logins.outbound, issuer)
	if (err == nil || errors.Is(err, oidc.ErrSymmetricOnly)) && reported != issuer &&
		strings.TrimSuffix(reported, "/") == strings.TrimSuffix(issuer, "/") {
		issuer = reported
	}
	switch {
	case errors.Is(err, companylogin.ErrUnreachable):
		return "", errProviderUnavailable
	case errors.Is(err, oidc.ErrEndpointRefused):
		return "", invalid("This provider names sign-in addresses that don't use https. HyperDrop signs in only over https.")
	case errors.Is(err, oidc.ErrIncomplete):
		return "", invalid("This address does not answer as a complete OpenID Connect issuer. Check the address and try again.")
	case errors.Is(err, oidc.ErrSymmetricOnly):
		if pr.symmetricOnly != "" {
			return "", invalid(pr.symmetricOnly)
		}
		return "", invalid(symmetricOnlyGeneric)
	case err != nil:
		return "", invalid("This address does not answer as an OpenID Connect issuer. Check the address and try again.")
	case reported != issuer:
		if pr.reported != nil {
			if msg := pr.reported(reported); msg != "" {
				return "", invalid(msg)
			}
		}
		return "", invalid("This address reports its issuer as " + quotedIssuer(reported) + ". Enter that address.")
	}
	return issuer, nil
}

// quotedIssuer is reported as a refusal quotes it: quotedCut at
// setupValueMax bytes.
func quotedIssuer(reported string) string { return quotedCut(reported, setupValueMax) }

// quotedCut is s as a sentence the server composes quotes it: without
// control, format or line and paragraph separator characters or invalid
// UTF-8, and cut at a character boundary to at most max bytes, an ellipsis
// marking a cut.
func quotedCut(s string, max int) string {
	clean := strings.Map(func(r rune) rune {
		if r == utf8.RuneError || unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == '\u2028' || r == '\u2029' {
			return -1
		}
		return r
	}, s)
	if len(clean) <= max {
		return clean
	}
	cut := max
	for cut > 0 && !utf8.RuneStart(clean[cut]) {
		cut--
	}
	return clean[:cut] + "…"
}

// oidcDescribe adds a login of kind's own fields to out, its profile pr: a
// Google login's domains, an Entra login's tenant, the required claim of a
// kind that takes one, and what waits in the pending slot pc (nil for
// nothing) without its secret, with the same fields of its own.
func oidcDescribe(kind string, pr oidcProfile) func(p metadb.LoginProvider, pc *metadb.PendingCredentials, out *providerOut) {
	return func(p metadb.LoginProvider, pc *metadb.PendingCredentials, out *providerOut) {
		switch kind {
		case "google":
			out.Domains = tenantIDs(p)
		case "microsoft":
			if len(p.Tenants) > 0 {
				out.TenantID = p.Tenants[0].ID
			}
		}
		if pr.claim != claimNone {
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
		}
		if pr.claim != claimNone {
			pend.RequiredClaim, pend.RequiredValue = pc.Settings.RequiredClaim, pc.Settings.RequiredValue
		}
		out.Pending = pend
	}
}
