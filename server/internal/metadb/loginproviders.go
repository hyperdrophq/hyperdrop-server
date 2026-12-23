package metadb

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"time"

	"hyperdrop/core/loginnotice"
	"hyperdrop/server/internal/volsecret"
)

// Company-login providers. At most one provider is stored. The client id is
// stored in plain text; the client secret, the roster token and the pending
// credentials are sealed under loginKey with the provider id as associated
// data.

var (
	// ErrProviderExists is a second provider created while one exists.
	ErrProviderExists = errors.New("a company login is already set up")
	// ErrNoSuchProvider names a provider id that is not stored.
	ErrNoSuchProvider = errors.New("no such company login")
	// ErrProviderInUse is a provider deleted while accounts are bound to it.
	ErrProviderInUse = errors.New("accounts still sign in with this company login")
	// ErrLoginExpired is a setup link that is unknown, spent or past its
	// seven days.
	ErrLoginExpired = errors.New("the setup link is no longer valid")
	// ErrProviderNotReady is a provider turned on while it holds no
	// credentials.
	ErrProviderNotReady = errors.New("the company login has no credentials")
	// ErrTenantMismatch is new credentials for a different team or
	// organization while identities of the stored one exist.
	ErrTenantMismatch = errors.New("the credentials belong to a different workspace than the accounts bound to this login")
	// ErrNoTenants is credentials stored or adopted with no tenant: a
	// company login needs at least one.
	ErrNoTenants = errors.New("metadb: a company login needs at least one tenant")
	// ErrEmptyMetadataRead is a read of a saml login's metadata handed to
	// RefreshSAMLMetadata with no sign-in address or no certificate: a
	// failed read hands back the stored ones.
	ErrEmptyMetadataRead = errors.New("metadb: a metadata read needs a sign-in address and a certificate")
)

// providerKinds maps each provider kind to the issuer a new row of it starts
// with; "" is an issuer the administrator supplies.
var providerKinds = map[string]string{"slack": "https://slack.com", "google": "https://accounts.google.com",
	"microsoft": "", "okta": "", "oidc": "", "keycloak": "", "authentik": "", "saml": ""}

// setupLinkTTL is how long a setup link works.
const setupLinkTTL = 7 * 24 * time.Hour

// LoginTenant is one team (or organization member team) a provider admits.
type LoginTenant struct{ ID, Label string }

// LoginProvider is a stored company login. The secrets are read separately
// (ProviderSecrets).
type LoginProvider struct {
	ID, Kind, Label, Issuer, ClientID, EnterpriseID string
	AutoCreate, Enabled                             bool
	DefaultQuotaBytes                               int64
	CreatedAt                                       time.Time
	VerifiedAt                                      *time.Time
	HasCredentials, HasPending                      bool
	HasSlackSigningSecret                           bool
	NeedsRedirect                                   string // "" = none
	UnknownSince                                    *time.Time
	Tenants                                         []LoginTenant
	// RedirectURL is the redirect address the stored credentials were
	// verified with; "" when none is recorded.
	RedirectURL string
	// MatchDone is set once an administrator has passed or skipped matching
	// the existing accounts to their people at the provider.
	MatchDone bool
	// DefaultGroups are the group ids an account the login creates joins
	// besides Everyone; none when none are stored.
	DefaultGroups []string
	// Settings are the kind's own options.
	Settings ProviderSettings
	// DirectoryState is the login's directory: DirectoryConnecting,
	// DirectoryActive, or "" for none (directory.go).
	DirectoryState string
	// SCIMTokenAt is when the login's SCIM token was set, nil when it holds
	// none; SCIMLastRequestAt is the last request that token made, to the
	// minute, nil when none came (scim.go). The token's hash is never read
	// here.
	SCIMTokenAt, SCIMLastRequestAt *time.Time
	// SCIMMatchDone is set once an administrator has passed the match step
	// with the login's SCIM directory's pushed people listed
	// (SetSCIMMatchDone); activating the directory waits for it.
	SCIMMatchDone bool
}

// ProviderSettings are a login's options, stored as JSON in
// login_providers.settings; NULL reads as the zero value.
type ProviderSettings struct {
	RequiredClaim string `json:"requiredClaim,omitempty"`
	RequiredValue string `json:"requiredValue,omitempty"`
	// SCIMMatch is the pushed attribute a SCIM row's subject is read from:
	// SCIMMatchUserName, or "" for SCIMMatchExternalID. It is written
	// through the pending slot and adopted with it, so each adoption carries
	// the match its details hold, and by a saml login's provider choice
	// (SetSAMLProvider), in use and waiting alike.
	SCIMMatch string `json:"scimMatch,omitempty"`
	// SAMLProvider is the provider a saml login is set up with, as the
	// administrator chose it (okta, entra, google or other); "" when none
	// was chosen. It is written only by SetSAMLProvider, and the details
	// saved or pasted after it carry it into the pending slot and back.
	SAMLProvider string `json:"samlProvider,omitempty"`
	// SAML is a saml login's identity provider: where its metadata is read
	// and what it said. nil for every other kind, and for a saml login
	// holding no details yet.
	SAML *SAMLSettings `json:"saml,omitempty"`
}

// SAMLSettings are a saml login's identity provider as its metadata
// describes it, and the state of the daily read of that metadata. The
// tenant and issuer are the provider's entity id; it has no client secret.
type SAMLSettings struct {
	// MetadataURL is where the metadata is read; "" for metadata pasted,
	// which is never refreshed.
	MetadataURL string `json:"metadataUrl,omitempty"`
	// SSOURL is the provider's HTTP-Redirect single sign-on address.
	SSOURL string `json:"ssoUrl"`
	// Certificates are the provider's signing certificates, base64 DER; an
	// answer any of them signs verifies.
	Certificates []string `json:"certificates"`
	// EmailAttribute and NameAttribute name the attributes the email and
	// the display name are read from; "" when none is set.
	EmailAttribute string `json:"emailAttribute,omitempty"`
	NameAttribute  string `json:"nameAttribute,omitempty"`
	// FetchedAt is the last good read, unix seconds; FailedAt the last
	// failed one; FailingSince the first failure since the last good read;
	// Failure what the last failure was, for the login's page.
	FetchedAt    int64  `json:"fetchedAt,omitempty"`
	FailedAt     int64  `json:"failedAt,omitempty"`
	FailingSince int64  `json:"failingSince,omitempty"`
	Failure      string `json:"failure,omitempty"`
}

// ProviderSecrets are a provider's sealed values. The Slack signing secret is optional.
type ProviderSecrets struct{ ClientSecret, RosterToken, SlackSigningSecret string }

// PendingCredentials are the values waiting for an administrator to prove
// them: for Slack the three an invited person pasted through a setup link,
// with the workspace they were verified to reach; for the other kinds the
// client id and secret with the issuer, label, tenants and settings. At is
// when they were stored; the store functions ignore the value passed in.
type PendingCredentials struct {
	ClientID, ClientSecret, RosterToken, SlackSigningSecret string
	Workspace                                               PendingWorkspace
	Issuer, Label                                           string
	Tenants                                                 []LoginTenant
	Settings                                                ProviderSettings
	At                                                      time.Time
	// Pasted is set on credentials a paste link stored
	// (StorePendingCredentials) and clear on the administrator's own save
	// (SavePendingCredentials); either store sets it, whatever it holds.
	Pasted bool
	// KeepMatch asks a store to take the login's stored SCIM match, read in
	// its own transaction (pendingChoiceTx), in place of
	// Settings.SCIMMatch. It is never stored: an opened slot answers false.
	KeepMatch bool
}

// PendingWorkspace is what pending credentials were verified to be installed
// in: a workspace (TeamID, Name), which belongs to an organisation when
// EnterpriseID is set, or an organisation alone (TeamID empty).
type PendingWorkspace struct {
	TeamID, Name, EnterpriseID, EnterpriseName string
}

type pendingJSON struct {
	ClientID           string            `json:"clientId"`
	ClientSecret       string            `json:"clientSecret"`
	RosterToken        string            `json:"rosterToken"`
	SlackSigningSecret string            `json:"slackSigningSecret,omitempty"`
	TeamID             string            `json:"teamId,omitempty"`
	TeamName           string            `json:"teamName,omitempty"`
	EnterpriseID       string            `json:"enterpriseId,omitempty"`
	EnterpriseName     string            `json:"enterpriseName,omitempty"`
	Issuer             string            `json:"issuer,omitempty"`
	Label              string            `json:"label,omitempty"`
	Tenants            []pendingTenant   `json:"tenants,omitempty"`
	Settings           *ProviderSettings `json:"settings,omitempty"`
	At                 int64             `json:"at"`
	Pasted             bool              `json:"pasted,omitempty"`
}

type pendingTenant struct {
	ID    string `json:"id"`
	Label string `json:"label,omitempty"`
}

func (p PendingCredentials) json(at time.Time) pendingJSON {
	w := p.Workspace
	j := pendingJSON{ClientID: p.ClientID, ClientSecret: p.ClientSecret, RosterToken: p.RosterToken, SlackSigningSecret: p.SlackSigningSecret, TeamID: w.TeamID,
		TeamName: w.Name, EnterpriseID: w.EnterpriseID, EnterpriseName: w.EnterpriseName, Issuer: p.Issuer,
		Label: p.Label, At: toNS(at), Pasted: p.Pasted}
	for _, t := range p.Tenants {
		j.Tenants = append(j.Tenants, pendingTenant{t.ID, t.Label})
	}
	if p.Settings != (ProviderSettings{}) {
		s := p.Settings
		j.Settings = &s
	}
	return j
}

func (j pendingJSON) credentials() PendingCredentials {
	p := PendingCredentials{ClientID: j.ClientID, ClientSecret: j.ClientSecret, RosterToken: j.RosterToken, SlackSigningSecret: j.SlackSigningSecret,
		Workspace: PendingWorkspace{j.TeamID, j.TeamName, j.EnterpriseID, j.EnterpriseName},
		Issuer:    j.Issuer, Label: j.Label, At: fromNS(j.At), Pasted: j.Pasted}
	for _, t := range j.Tenants {
		p.Tenants = append(p.Tenants, LoginTenant{t.ID, t.Label})
	}
	if j.Settings != nil {
		p.Settings = *j.Settings
	}
	return p
}

const providerCols = `id, kind, label, issuer, client_id, enterprise_id, auto_create, default_quota_bytes,
	enabled, created_at, verified_at, client_secret_sealed IS NOT NULL, pending_credentials_sealed IS NOT NULL,
	needs_redirect, unknown_since, redirect_url, match_done, default_groups, settings, directory_state,
	scim_token_at, scim_last_request_at, scim_match_done,
	kind = 'slack' AND slack_signing_sealed IS NOT NULL AND verified_at IS NOT NULL AND slack_signing_at IS verified_at`

func scanProvider(row interface{ Scan(...any) error }) (LoginProvider, error) {
	var p LoginProvider
	var clientID, enterprise, redirect, verifiedRedirect, groups, settings, directory sql.NullString
	var auto, enabled, hasCreds, hasPending int
	var created int64
	var verified, unknown, matchDone, scimToken, scimRequest, scimMatch sql.NullInt64
	err := row.Scan(&p.ID, &p.Kind, &p.Label, &p.Issuer, &clientID, &enterprise, &auto, &p.DefaultQuotaBytes,
		&enabled, &created, &verified, &hasCreds, &hasPending, &redirect, &unknown, &verifiedRedirect, &matchDone, &groups, &settings, &directory,
		&scimToken, &scimRequest, &scimMatch, &p.HasSlackSigningSecret)
	if err != nil {
		return p, err
	}
	if p.DefaultGroups, err = parseGroupIDs(groups.String, groups.Valid); err != nil {
		return p, err
	}
	if settings.Valid {
		if err := json.Unmarshal([]byte(settings.String), &p.Settings); err != nil {
			return p, fmt.Errorf("metadb: login settings: %w", err)
		}
	}
	p.ClientID, p.EnterpriseID, p.NeedsRedirect = clientID.String, enterprise.String, redirect.String
	p.RedirectURL, p.MatchDone, p.DirectoryState = verifiedRedirect.String, matchDone.Int64 != 0, directory.String
	p.AutoCreate, p.Enabled = auto != 0, enabled != 0
	p.HasCredentials, p.HasPending = hasCreds != 0, hasPending != 0
	p.CreatedAt = fromNS(created)
	p.VerifiedAt, p.UnknownSince = fromNSPtr(verified), fromNSPtr(unknown)
	p.SCIMTokenAt, p.SCIMLastRequestAt = fromNSPtr(scimToken), fromNSPtr(scimRequest)
	p.SCIMMatchDone = scimMatch.Int64 != 0
	return p, nil
}

func loadProvider(tx *sql.Tx, id string) (LoginProvider, error) {
	p, err := scanProvider(tx.QueryRow(`SELECT `+providerCols+` FROM login_providers WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return p, ErrNoSuchProvider
	}
	if err != nil {
		return p, err
	}
	rows, err := tx.Query(`SELECT tenant, label FROM login_provider_tenants WHERE provider_id = ? ORDER BY tenant`, id)
	if err != nil {
		return p, err
	}
	err = eachRow(rows, func() error {
		var t LoginTenant
		if err := rows.Scan(&t.ID, &t.Label); err != nil {
			return err
		}
		p.Tenants = append(p.Tenants, t)
		return nil
	})
	return p, err
}

// CreateLoginProvider stores an unconfigured provider of the kind with an
// empty label, disabled, and answers ErrProviderExists when one exists.
func (db *DB) CreateLoginProvider(kind string, quota int64, now time.Time) (LoginProvider, error) {
	issuer, ok := providerKinds[kind]
	if !ok {
		return LoginProvider{}, fmt.Errorf("metadb: unknown login provider kind %q", kind)
	}
	var p LoginProvider
	err := db.write(func(tx *sql.Tx) error {
		var n int
		if err := tx.QueryRow(`SELECT count(*) FROM login_providers`).Scan(&n); err != nil {
			return err
		}
		if n > 0 {
			return ErrProviderExists
		}
		id := randomHex(8)
		if _, err := tx.Exec(`INSERT INTO login_providers(id, kind, label, issuer, default_quota_bytes, created_at)
			VALUES(?, ?, '', ?, ?, ?)`, id, kind, issuer, quota, toNS(now)); err != nil {
			return err
		}
		var err error
		p, err = loadProvider(tx, id)
		return err
	})
	return p, err
}

// LoginProvider answers one provider, or ErrNoSuchProvider.
func (db *DB) LoginProvider(id string) (p LoginProvider, err error) {
	err = db.read(func(tx *sql.Tx) error {
		p, err = loadProvider(tx, id)
		return err
	})
	return p, err
}

// LoginProviders answers every provider, oldest first.
func (db *DB) LoginProviders() (out []LoginProvider, err error) {
	err = db.read(func(tx *sql.Tx) error {
		ids, err := queryStrings(tx, `SELECT id FROM login_providers ORDER BY created_at, id`)
		if err != nil {
			return err
		}
		for _, id := range ids {
			p, err := loadProvider(tx, id)
			if err != nil {
				return err
			}
			out = append(out, p)
		}
		return nil
	})
	return out, err
}

// ProviderSecrets opens the provider's sealed secrets; a provider with none
// answers empty values. A seal that does not open is volsecret.ErrUnreadable.
func (db *DB) ProviderSecrets(id string) (ProviderSecrets, error) {
	var secret, roster, signing []byte
	err := db.read(func(tx *sql.Tx) error {
		return tx.QueryRow(`SELECT client_secret_sealed, roster_token_sealed,
			CASE WHEN slack_signing_at = verified_at THEN slack_signing_sealed END FROM login_providers WHERE id = ?`, id).
			Scan(&secret, &roster, &signing)
	})
	if errors.Is(err, sql.ErrNoRows) {
		return ProviderSecrets{}, ErrNoSuchProvider
	}
	if err != nil {
		return ProviderSecrets{}, err
	}
	var s ProviderSecrets
	if secret != nil {
		b, err := openLogin(db.loginKey, id, secret)
		if err != nil {
			return ProviderSecrets{}, err
		}
		s.ClientSecret = string(b)
	}
	if roster != nil {
		b, err := openLogin(db.loginKey, id, roster)
		if err != nil {
			return ProviderSecrets{}, err
		}
		s.RosterToken = string(b)
	}
	if signing != nil {
		b, err := openLogin(db.loginKey, id+"\x00slack-events", signing)
		if err != nil {
			return ProviderSecrets{}, err
		}
		s.SlackSigningSecret = string(b)
	}
	return s, nil
}

// SetProviderCredentials stores credentials the caller has verified with the
// redirect address redirectURL: it seals the secrets, replaces the tenants,
// records the redirect address, clears the address told to the
// administrators (SetNeedsRedirect), stamps verified_at and drops any pending
// credentials. An empty tenant set is refused (ErrNoTenants). With identities bound it
// refuses ErrTenantMismatch when the enterprise id differs or the new tenants
// share no id with the stored ones (or none are stored), TenantsMismatch.
func (db *DB) SetProviderCredentials(id, clientID, label, enterpriseID string, tenants []LoginTenant, s ProviderSecrets,
	redirectURL string, now time.Time) error {
	if len(tenants) == 0 {
		return ErrNoTenants
	}
	secret, err := sealLogin(db.loginKey, id, []byte(s.ClientSecret))
	if err != nil {
		return err
	}
	// A rollback may change the credentials while leaving additive columns
	// untouched. Only accept a signing secret from this verification.
	var signing []byte
	var signingAt any
	if s.SlackSigningSecret != "" {
		signing, err = sealLogin(db.loginKey, id+"\x00slack-events", []byte(s.SlackSigningSecret))
		if err != nil {
			return err
		}
		signingAt = toNS(now)
	}
	roster, err := sealLogin(db.loginKey, id, []byte(s.RosterToken))
	if err != nil {
		return err
	}
	return db.write(func(tx *sql.Tx) error {
		cur, err := loadProvider(tx, id)
		if err != nil {
			return err
		}
		var identities int
		if err := tx.QueryRow(`SELECT count(*) FROM user_identities WHERE provider_id = ?`, id).Scan(&identities); err != nil {
			return err
		}
		if identities > 0 && TenantsMismatch(cur, enterpriseID, tenants) {
			return ErrTenantMismatch
		}
		if _, err := tx.Exec(`UPDATE login_providers SET client_id = ?, label = ?, enterprise_id = ?,
			client_secret_sealed = ?, roster_token_sealed = ?, verified_at = ?, pending_credentials_sealed = NULL,
			slack_signing_sealed = ?, slack_signing_at = ?, redirect_url = ?, needs_redirect = NULL WHERE id = ?`,
			clientID, label, nullIfEmpty(enterpriseID), secret, roster, toNS(now), signing, signingAt, nullIfEmpty(redirectURL), id); err != nil {
			return err
		}
		if _, err := tx.Exec(`DELETE FROM login_provider_tenants WHERE provider_id = ?`, id); err != nil {
			return err
		}
		for _, t := range tenants {
			if _, err := tx.Exec(`INSERT OR REPLACE INTO login_provider_tenants(provider_id, tenant, label) VALUES(?, ?, ?)`,
				id, t.ID, t.Label); err != nil {
				return err
			}
		}
		return nil
	})
}

// TenantsMismatch reports whether credentials for the organisation
// enterpriseID admitting tenants belong to another workspace than the stored
// provider cur: another organisation, or no tenant in common.
func TenantsMismatch(cur LoginProvider, enterpriseID string, tenants []LoginTenant) bool {
	if cur.EnterpriseID != enterpriseID {
		return true
	}
	have := map[string]bool{}
	for _, t := range cur.Tenants {
		have[t.ID] = true
	}
	for _, t := range tenants {
		if have[t.ID] {
			return false
		}
	}
	return true
}

// providerOnlyUsers lists the accounts bound to the provider that hold the
// password marker and are not administrators.
func providerOnlyUsers(tx *sql.Tx, id string) ([]string, error) {
	return queryStrings(tx, `SELECT DISTINCT u.username FROM users u
		JOIN user_identities i ON i.username = u.username
		WHERE i.provider_id = ? AND u.password_hash = ? AND u.role <> ? ORDER BY u.username`,
		id, ProviderPasswordMarker, RoleAdmin)
}

// signOutProviderOnly deletes every token of the provider-only accounts and
// answers how many accounts there were.
func signOutProviderOnly(tx *sql.Tx, id string) (int, error) {
	names, err := providerOnlyUsers(tx, id)
	if err != nil {
		return 0, err
	}
	for _, n := range names {
		if _, err := tx.Exec(`DELETE FROM tokens WHERE username = ?`, n); err != nil {
			return 0, err
		}
	}
	return len(names), nil
}

// ClearProviderCredentials removes the client id, both sealed secrets, the
// pending credentials, the verified redirect address, the address told to the
// administrators and verified_at, and turns the login off, so new
// credentials admit nobody until an administrator turns it on. It keeps the
// tenants and enterprise id that record which workspace the bound
// identities belong to, and signs out every provider-only account of the
// provider (never an administrator), answering how many. It also removes
// the login's SCIM token and releases the groups its directory pushed
// (releaseSCIMGroupsTx), and the login's directory goes to none at now
// (setDirectoryStateTx), so the sign-ins it leaves, an administrator's the
// login made, end on a schedule again.
func (db *DB) ClearProviderCredentials(id string, now time.Time) (signedOut int, err error) {
	err = db.write(func(tx *sql.Tx) error {
		if _, err := loadProvider(tx, id); err != nil {
			return err
		}
		if signedOut, err = signOutProviderOnly(tx, id); err != nil {
			return err
		}
		if _, err = tx.Exec(`UPDATE login_providers SET client_id = NULL, client_secret_sealed = NULL,
			roster_token_sealed = NULL, slack_signing_sealed = NULL, slack_signing_at = NULL,
			pending_credentials_sealed = NULL, verified_at = NULL, redirect_url = NULL,
			needs_redirect = NULL, enabled = 0, scim_token_hash = NULL, scim_token_at = NULL WHERE id = ?`, id); err != nil {
			return err
		}
		if err := releaseSCIMGroupsTx(tx, id); err != nil {
			return err
		}
		return setDirectoryStateTx(tx, id, "", now)
	})
	return signedOut, err
}

// SetProviderAdmission sets whether an unknown member gets an account and the
// quota it starts with.
func (db *DB) SetProviderAdmission(id string, autoCreate bool, quota int64) error {
	return db.updateProvider(id, `UPDATE login_providers SET auto_create = ?, default_quota_bytes = ? WHERE id = ?`,
		autoCreate, quota, id)
}

// SetProviderDefaultGroups stores the group ids an account the login creates
// joins, without repeats: ErrNoSuchProvider for an unknown provider,
// ErrNotFound for an id that is no group, ErrGroupFollows for a group that
// follows a user group, with nothing written.
func (db *DB) SetProviderDefaultGroups(id string, ids []string) error {
	return db.write(func(tx *sql.Tx) error {
		if err := providerExists(tx, id); err != nil {
			return err
		}
		ids, err := checkDefaultGroups(tx, ids)
		if err != nil {
			return err
		}
		raw, err := encodeGroupIDs(ids)
		if err != nil {
			return err
		}
		_, err = tx.Exec(`UPDATE login_providers SET default_groups = ? WHERE id = ?`, raw, id)
		return err
	})
}

// providerDefaultGroupsTx answers the provider's default group ids inside tx.
func providerDefaultGroupsTx(tx *sql.Tx, id string) ([]string, error) {
	var raw sql.NullString
	if err := tx.QueryRow(`SELECT default_groups FROM login_providers WHERE id = ?`, id).Scan(&raw); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNoSuchProvider
		}
		return nil, err
	}
	return parseGroupIDs(raw.String, raw.Valid)
}

// SetProviderEnabled turns the login on or off. Turning it off signs out every
// provider-only account (never an administrator) and answers how many.
// Turning it on is refused with ErrProviderNotReady while it holds no
// credentials; it replaces the password of every account bound to the login
// that is not an administrator's with ProviderPasswordMarker (an account
// linked or demoted while the login was off kept its password until now),
// their tokens staying. When limited answers that the login's sign-ins end
// on a schedule, asked of the login as this transaction reads it
// (LimitedBy), each such account's sign-ins are given an end counted from
// now (writeMarkerTx).
func (db *DB) SetProviderEnabled(id string, on bool, limited LimitedBy, now time.Time) (signedOut int, err error) {
	err = db.write(func(tx *sql.Tx) error {
		cur, err := loadProvider(tx, id)
		if err != nil {
			return err
		}
		if on && !cur.HasCredentials {
			return ErrProviderNotReady
		}
		if !on {
			if signedOut, err = signOutProviderOnly(tx, id); err != nil {
				return err
			}
		}
		if on {
			names, err := queryStrings(tx, `SELECT DISTINCT u.username FROM users u
				JOIN user_identities i ON i.username = u.username
				WHERE i.provider_id = ? AND u.role <> ? AND u.password_hash <> ? ORDER BY u.username`,
				id, RoleAdmin, ProviderPasswordMarker)
			if err != nil {
				return err
			}
			ends := limited != nil && limited(cur)
			for _, name := range names {
				if err := writeMarkerTx(tx, name, ends, now); err != nil {
					return err
				}
			}
		}
		_, err = tx.Exec(`UPDATE login_providers SET enabled = ? WHERE id = ?`, on, id)
		return err
	})
	return signedOut, err
}

// DeleteLoginProvider removes the provider with its sync runs, refused with
// ErrProviderInUse while identities are bound to it. Every group following a
// user group of the provider is left following nothing, its members kept
// (unlinkProviderGroups).
func (db *DB) DeleteLoginProvider(id string) error {
	return db.write(func(tx *sql.Tx) error {
		if _, err := loadProvider(tx, id); err != nil {
			return err
		}
		var n int
		if err := tx.QueryRow(`SELECT count(*) FROM user_identities WHERE provider_id = ?`, id).Scan(&n); err != nil {
			return err
		}
		if n > 0 {
			return ErrProviderInUse
		}
		if err := unlinkProviderGroups(tx, id); err != nil {
			return err
		}
		_, err := tx.Exec(`DELETE FROM login_providers WHERE id = ?`, id)
		return err
	})
}

// setupLinkHash is what the database keeps of a setup link.
func setupLinkHash(raw string) string {
	sum := sha256.Sum256([]byte("hyperdrop-login-setup\n" + raw))
	return hex.EncodeToString(sum[:])
}

// MintSetupLink answers a new setup link's raw value, the only moment it
// exists, valid for seven days and replacing the provider's previous one.
func (db *DB) MintSetupLink(id string, now time.Time) (raw string, err error) {
	raw = randomSecret()
	err = db.updateProvider(id, `UPDATE login_providers SET setup_link_hash = ?, setup_link_expires_at = ? WHERE id = ?`,
		setupLinkHash(raw), toNS(now.Add(setupLinkTTL)), id)
	if err != nil {
		return "", err
	}
	return raw, nil
}

// updateProvider runs one UPDATE naming the provider id as its last argument
// and answers ErrNoSuchProvider when no row matched.
func (db *DB) updateProvider(id, query string, args ...any) error {
	n, err := db.execCount(query, args...)
	if err == nil && n == 0 {
		err = ErrNoSuchProvider
	}
	return err
}

// linkProviderID answers the id of the provider the unspent, unexpired setup
// link raw belongs to, or ErrLoginExpired.
func linkProviderID(tx *sql.Tx, raw string, now time.Time) (string, error) {
	var id string
	err := tx.QueryRow(`SELECT id FROM login_providers WHERE setup_link_hash = ? AND setup_link_expires_at > ?`,
		setupLinkHash(raw), toNS(now)).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrLoginExpired
	}
	return id, err
}

// SetupLinkProvider answers the provider a setup link opens, without spending
// it, or ErrLoginExpired.
func (db *DB) SetupLinkProvider(raw string, now time.Time) (p LoginProvider, err error) {
	err = db.read(func(tx *sql.Tx) error {
		id, err := linkProviderID(tx, raw, now)
		if err != nil {
			return err
		}
		p, err = loadProvider(tx, id)
		return err
	})
	return p, err
}

// StorePendingCredentials seals the pasted values for the provider the link
// opens, replacing any pending ones, marked Pasted, and spends the link,
// with the login's provider choice and, under p.KeepMatch, its stored SCIM
// match as its transaction reads them (pendingChoiceTx). It refuses
// ErrSCIMMatchFixed (matchKeptTx), spending nothing, for values carrying
// another SCIM match than the live details while the login holds a SCIM
// token.
func (db *DB) StorePendingCredentials(raw string, p PendingCredentials, now time.Time) error {
	p.Pasted = true
	return db.write(func(tx *sql.Tx) error {
		id, err := linkProviderID(tx, raw, now)
		if err != nil {
			return err
		}
		p := p
		if err := db.pendingChoiceTx(tx, id, &p); err != nil {
			return err
		}
		if err := matchKeptTx(tx, id, p.Settings); err != nil {
			return err
		}
		body, err := json.Marshal(p.json(now))
		if err != nil {
			return err
		}
		sealed, err := sealLogin(db.loginKey, id, body)
		if err != nil {
			return err
		}
		_, err = tx.Exec(`UPDATE login_providers SET pending_credentials_sealed = ?,
			setup_link_hash = NULL, setup_link_expires_at = NULL WHERE id = ?`, sealed, id)
		return err
	})
}

// pendingChoiceTx fills p, inside tx, with what the login id holds at the
// moment of a pending write: its SAML provider choice ("" for a login
// without one, as every other kind is), and, when p.KeepMatch, its stored
// SCIM match, the waiting details' when some wait and open, else the live
// ones'. A choice or match written by SetSAMLProvider just before is so
// never reverted by details read before it. An unknown login is
// ErrNoSuchProvider.
func (db *DB) pendingChoiceTx(tx *sql.Tx, id string, p *PendingCredentials) error {
	cur, err := loadProvider(tx, id)
	if err != nil {
		return err
	}
	p.Settings.SAMLProvider = cur.Settings.SAMLProvider
	if !p.KeepMatch {
		return nil
	}
	p.Settings.SCIMMatch = cur.Settings.SCIMMatch
	pend, err := db.openPendingTx(tx, id)
	switch {
	case errors.Is(err, ErrLoginExpired), errors.Is(err, volsecret.ErrUnreadable):
	case err != nil:
		return err
	default:
		p.Settings.SCIMMatch = pend.Settings.SCIMMatch
	}
	return nil
}

// PendingCredentials opens the credentials waiting for the administrator; a
// provider with none answers the zero value.
func (db *DB) PendingCredentials(id string) (PendingCredentials, error) {
	pc, _, err := db.PendingSlot(id)
	return pc, err
}

// PendingSlot opens the credentials waiting in the provider's pending slot
// and answers, from the same read, the digest of the save that stored them:
// the SHA-256 (hex) of the sealed slot. Each save seals under a new random
// nonce, so another save, even of the same values, has another digest, and
// the digest tells nothing of what is sealed. A provider with nothing
// pending answers the zero value and "".
func (db *DB) PendingSlot(id string) (PendingCredentials, string, error) {
	var sealed []byte
	err := db.read(func(tx *sql.Tx) error {
		return tx.QueryRow(`SELECT pending_credentials_sealed FROM login_providers WHERE id = ?`, id).Scan(&sealed)
	})
	if errors.Is(err, sql.ErrNoRows) {
		return PendingCredentials{}, "", ErrNoSuchProvider
	}
	if err != nil || sealed == nil {
		return PendingCredentials{}, "", err
	}
	body, err := openLogin(db.loginKey, id, sealed)
	if err != nil {
		return PendingCredentials{}, "", err
	}
	var j pendingJSON
	if err := json.Unmarshal(body, &j); err != nil {
		return PendingCredentials{}, "", volsecret.ErrUnreadable
	}
	return j.credentials(), pendingDigest(sealed), nil
}

// pendingDigest is the digest of the save that sealed a pending slot as
// sealed: the SHA-256 (hex) of the sealed bytes.
func pendingDigest(sealed []byte) string {
	sum := sha256.Sum256(sealed)
	return hex.EncodeToString(sum[:])
}

// openPendingTx opens the pending slot of the provider id inside tx; a
// provider with none answers ErrLoginExpired.
func (db *DB) openPendingTx(tx *sql.Tx, id string) (PendingCredentials, error) {
	var sealed []byte
	err := tx.QueryRow(`SELECT pending_credentials_sealed FROM login_providers WHERE id = ?`, id).Scan(&sealed)
	if errors.Is(err, sql.ErrNoRows) {
		return PendingCredentials{}, ErrNoSuchProvider
	}
	if err != nil {
		return PendingCredentials{}, err
	}
	if sealed == nil {
		return PendingCredentials{}, ErrLoginExpired
	}
	body, err := openLogin(db.loginKey, id, sealed)
	if err != nil {
		return PendingCredentials{}, err
	}
	var j pendingJSON
	if err := json.Unmarshal(body, &j); err != nil {
		return PendingCredentials{}, volsecret.ErrUnreadable
	}
	return j.credentials(), nil
}

// SavePendingCredentials seals p into the provider's pending slot, replacing
// any there, stamped now, not marked Pasted (SavePendingSlot), with the
// login's provider choice and, under p.KeepMatch, its stored SCIM match as
// its transaction reads them (pendingChoiceTx). It touches no live
// credential and no setup link, and refuses ErrSCIMMatchFixed
// (matchKeptTx) for p carrying another SCIM match than the live details
// while the login holds a SCIM token.
func (db *DB) SavePendingCredentials(id string, p PendingCredentials) error {
	_, err := db.SavePendingSlot(id, p)
	return err
}

// SavePendingSlot is SavePendingCredentials answering the digest of the save
// it made, the one PendingSlot answers while the slot still holds it; any
// later save, even of the same values, has another.
func (db *DB) SavePendingSlot(id string, p PendingCredentials) (string, error) {
	p.Pasted = false
	var sealed []byte
	err := db.write(func(tx *sql.Tx) error {
		p := p
		if err := db.pendingChoiceTx(tx, id, &p); err != nil {
			return err
		}
		if err := matchKeptTx(tx, id, p.Settings); err != nil {
			return err
		}
		body, err := json.Marshal(p.json(time.Now()))
		if err != nil {
			return err
		}
		if sealed, err = sealLogin(db.loginKey, id, body); err != nil {
			return err
		}
		res, err := tx.Exec(`UPDATE login_providers SET pending_credentials_sealed = ? WHERE id = ?`, sealed, id)
		if err != nil {
			return err
		}
		if n, err := res.RowsAffected(); err != nil {
			return err
		} else if n == 0 {
			return ErrNoSuchProvider
		}
		return nil
	})
	if err != nil {
		return "", err
	}
	return pendingDigest(sealed), nil
}

// Adoption is what a successful test sign-in hands AdoptPendingCredentials.
type Adoption struct {
	// Proven is the pending credentials the test sign-in was built from.
	Proven PendingCredentials
	// RedirectURL is the redirect address the test sign-in used.
	RedirectURL string
	// Bind, when set, is the identity the test sign-in proved; nil when the
	// caller is bound already.
	Bind *Identity
}

// AdoptPendingCredentials makes the provider's pending credentials its live
// ones, in one transaction: it refuses ErrLoginExpired when there are none or
// they differ from a.Proven, ErrTenantMismatch when identities exist and the
// issuer or tenants belong to another login (judged before a.Bind is bound),
// ErrNoTenants for an empty tenant set, and ErrSCIMMatchFixed (matchKeptTx)
// for details carrying another SCIM match than the live ones while the login
// holds a SCIM token. It binds
// a.Bind (a member answer at now), seals the secret, replaces the tenants,
// and writes the client id, issuer, label, settings and redirect address,
// verified_at = now, clearing the pending slot and needs_redirect. Any
// refusal leaves everything as it was. A bind that changed a HyperDrop group
// (bindIdentityTx) wakes the change watchers.
func (db *DB) AdoptPendingCredentials(id string, a Adoption, now time.Time) error {
	_, err := db.AdoptPendingCredentialsGroups(id, a, now)
	return err
}

// AdoptPendingCredentialsGroups is AdoptPendingCredentials answering the
// changes its bind of a.Bind made to the HyperDrop groups.
func (db *DB) AdoptPendingCredentialsGroups(id string, a Adoption, now time.Time) (groups []SCIMGroupChange, err error) {
	err = db.write(func(tx *sql.Tx) error {
		cur, err := loadProvider(tx, id)
		if err != nil {
			return err
		}
		pend, err := db.openPendingTx(tx, id)
		if err != nil {
			return err
		}
		pend.At, a.Proven.At = time.Time{}, time.Time{}
		if !reflect.DeepEqual(pend, a.Proven) {
			return ErrLoginExpired
		}
		if len(pend.Tenants) == 0 {
			return ErrNoTenants
		}
		if err := matchKeptTx(tx, id, pend.Settings); err != nil {
			return err
		}
		var identities int
		if err := tx.QueryRow(`SELECT count(*) FROM user_identities WHERE provider_id = ?`, id).Scan(&identities); err != nil {
			return err
		}
		if identities > 0 && ((cur.Issuer != "" && cur.Issuer != pend.Issuer) ||
			TenantsMismatch(cur, cur.EnterpriseID, pend.Tenants)) {
			return ErrTenantMismatch
		}
		if a.Bind != nil {
			b := *a.Bind
			b.ProviderID = id
			b.LastCheck, b.LastCheckAt = "member", &now
			if groups, err = bindIdentityTx(tx, b, false, nil, now); err != nil {
				return err
			}
		}
		secret, err := sealLogin(db.loginKey, id, []byte(pend.ClientSecret))
		if err != nil {
			return err
		}
		var roster any
		if pend.RosterToken != "" {
			if roster, err = sealLogin(db.loginKey, id, []byte(pend.RosterToken)); err != nil {
				return err
			}
		}
		settings, err := settingsJSON(pend.Settings)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(`UPDATE login_providers SET client_id = ?, label = ?, issuer = ?, settings = ?,
			client_secret_sealed = ?, roster_token_sealed = ?, verified_at = ?, pending_credentials_sealed = NULL,
			redirect_url = ?, needs_redirect = NULL WHERE id = ?`, pend.ClientID, pend.Label, pend.Issuer, settings,
			secret, roster, toNS(now), nullIfEmpty(a.RedirectURL), id); err != nil {
			return err
		}
		if _, err := tx.Exec(`DELETE FROM login_provider_tenants WHERE provider_id = ?`, id); err != nil {
			return err
		}
		for _, t := range pend.Tenants {
			if _, err := tx.Exec(`INSERT OR REPLACE INTO login_provider_tenants(provider_id, tenant, label) VALUES(?, ?, ?)`,
				id, t.ID, t.Label); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if len(groups) > 0 {
		db.notify()
	}
	return groups, nil
}

// RefreshSAMLMetadata writes a read of a saml login's metadata, in one
// transaction: it refuses ErrLoginExpired unless the login's verified_at is
// still verifiedAt and its issuer still entityID (the details the read was
// made for), and unless it holds SAML details; then ErrEmptyMetadataRead
// when s has no SSOURL or no certificate, so a refresh never empties the
// last good details. It replaces only the metadata fields (SSOURL,
// Certificates, FetchedAt, FailedAt, FailingSince and Failure) from s;
// every other setting, the MetadataURL and the attribute names stay as
// stored, and the pending slot is not touched. A non-nil change, the read
// taking up other certificates or another sign-in address, is recorded in
// the same transaction (recordLoginTrustChange).
func (db *DB) RefreshSAMLMetadata(id string, verifiedAt time.Time, entityID string, s SAMLSettings, change *loginnotice.TrustChange) error {
	return db.write(func(tx *sql.Tx) error {
		var issuer string
		var verified sql.NullInt64
		var raw sql.NullString
		err := tx.QueryRow(`SELECT issuer, verified_at, settings FROM login_providers WHERE id = ?`, id).
			Scan(&issuer, &verified, &raw)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNoSuchProvider
		}
		if err != nil {
			return err
		}
		if !verified.Valid || verified.Int64 != toNS(verifiedAt) || issuer != entityID || !raw.Valid {
			return ErrLoginExpired
		}
		var cur ProviderSettings
		if err := json.Unmarshal([]byte(raw.String), &cur); err != nil {
			return fmt.Errorf("metadb: login settings: %w", err)
		}
		if cur.SAML == nil {
			return ErrLoginExpired
		}
		if s.SSOURL == "" || len(s.Certificates) == 0 {
			return ErrEmptyMetadataRead
		}
		saml := *cur.SAML
		saml.SSOURL, saml.Certificates, saml.FetchedAt = s.SSOURL, s.Certificates, s.FetchedAt
		saml.FailedAt, saml.FailingSince, saml.Failure = s.FailedAt, s.FailingSince, s.Failure
		cur.SAML = &saml
		settings, err := settingsJSON(cur)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(`UPDATE login_providers SET settings = ? WHERE id = ?`, settings, id); err != nil {
			return err
		}
		if change == nil {
			return nil
		}
		return recordLoginTrustChange(tx, *change)
	})
}

// settingsJSON is the stored form of s: NULL for the zero value.
func settingsJSON(s ProviderSettings) (any, error) {
	if s == (ProviderSettings{}) {
		return nil, nil
	}
	b, err := json.Marshal(s)
	return string(b), err
}

// SetSAMLProvider records provider as the login id's SAML provider choice
// with match as its SCIM match ("" for SCIMMatchExternalID), in one
// transaction, in the details in use and in the details waiting in the
// pending slot alike, so a test adopting them keeps both. It refuses
// ErrSCIMMatchFixed (matchKeptTx) for another match than the login's while
// it holds a SCIM token. The waiting details keep everything else, their
// time and whether they were pasted included, and are sealed anew, so the
// digest a test names changes; a slot that does not open is left as it is.
// Every other setting stays.
func (db *DB) SetSAMLProvider(id, provider, match string) error {
	return db.write(func(tx *sql.Tx) error {
		p, err := loadProvider(tx, id)
		if err != nil {
			return err
		}
		s := p.Settings
		s.SAMLProvider, s.SCIMMatch = provider, match
		if err := matchKeptTx(tx, id, s); err != nil {
			return err
		}
		settings, err := settingsJSON(s)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(`UPDATE login_providers SET settings = ? WHERE id = ?`, settings, id); err != nil {
			return err
		}
		pend, err := db.openPendingTx(tx, id)
		switch {
		case errors.Is(err, ErrLoginExpired), errors.Is(err, volsecret.ErrUnreadable):
			return nil
		case err != nil:
			return err
		}
		pend.Settings.SAMLProvider, pend.Settings.SCIMMatch = provider, match
		body, err := json.Marshal(pend.json(pend.At))
		if err != nil {
			return err
		}
		sealed, err := sealLogin(db.loginKey, id, body)
		if err != nil {
			return err
		}
		_, err = tx.Exec(`UPDATE login_providers SET pending_credentials_sealed = ? WHERE id = ?`, sealed, id)
		return err
	})
}

// SetNeedsRedirect records the redirect address the administrators were
// told the provider's app must be given; "" clears it.
func (db *DB) SetNeedsRedirect(id, url string) error {
	return db.updateProvider(id, `UPDATE login_providers SET needs_redirect = ? WHERE id = ?`, nullIfEmpty(url), id)
}

// SetProviderRedirect records url as the redirect address the provider's
// app is known to take, and clears the address told to the administrators.
func (db *DB) SetProviderRedirect(id, url string) error {
	return db.updateProvider(id, `UPDATE login_providers SET redirect_url = ?, needs_redirect = NULL WHERE id = ?`,
		nullIfEmpty(url), id)
}

// SetProviderMatchDone records whether an administrator has passed or
// skipped the step that matches existing accounts to their people at the
// provider.
func (db *DB) SetProviderMatchDone(id string, done bool) error {
	var v any
	if done {
		v = 1
	}
	return db.updateProvider(id, `UPDATE login_providers SET match_done = ? WHERE id = ?`, v, id)
}

// SetProviderUnknownSince records when the provider's roster first could not
// be read; nil clears it.
func (db *DB) SetProviderUnknownSince(id string, t *time.Time) error {
	return db.updateProvider(id, `UPDATE login_providers SET unknown_since = ? WHERE id = ?`, toNSPtr(t), id)
}

// ProviderAccountCount counts the provider-only accounts bound to the
// provider: the ones turning it off or clearing it signs out.
func (db *DB) ProviderAccountCount(id string) (n int, err error) {
	err = db.read(func(tx *sql.Tx) error {
		names, err := providerOnlyUsers(tx, id)
		n = len(names)
		return err
	})
	return n, err
}

// ProviderPasswordCount counts the accounts bound to the provider that are
// not administrators' and hold a password of their own: the ones turning
// the login on leaves signing in with it alone.
func (db *DB) ProviderPasswordCount(id string) (n int, err error) {
	err = db.read(func(tx *sql.Tx) error {
		return tx.QueryRow(`SELECT count(DISTINCT u.username) FROM users u
			JOIN user_identities i ON i.username = u.username
			WHERE i.provider_id = ? AND u.password_hash <> ? AND u.role <> ?`,
			id, ProviderPasswordMarker, RoleAdmin).Scan(&n)
	})
	return n, err
}

// ProviderIdentityCount counts the identities bound to the provider: the
// accounts that keep it from being deleted.
func (db *DB) ProviderIdentityCount(id string) (n int, err error) {
	err = db.read(func(tx *sql.Tx) error {
		return tx.QueryRow(`SELECT count(*) FROM user_identities WHERE provider_id = ?`, id).Scan(&n)
	})
	return n, err
}

// ProviderSubjects maps each subject bound at the provider to the account it
// is bound to.
func (db *DB) ProviderSubjects(id string) (map[string]string, error) {
	out := map[string]string{}
	err := db.read(func(tx *sql.Tx) error {
		rows, err := tx.Query(`SELECT subject, username FROM user_identities WHERE provider_id = ?`, id)
		if err != nil {
			return err
		}
		return eachRow(rows, func() error {
			var subject, name string
			if err := rows.Scan(&subject, &name); err != nil {
				return err
			}
			out[subject] = name
			return nil
		})
	})
	return out, err
}

// unmatchedTeamAccountsFrom selects the accounts of the Everyone group that
// are not administrators and that no company login identity binds, from the
// FROM clause on; its arguments are EveryoneID and RoleAdmin.
const unmatchedTeamAccountsFrom = `FROM group_members m JOIN users u ON u.username = m.username
	WHERE m.group_id = ? AND u.role <> ?
	AND NOT EXISTS (SELECT 1 FROM user_identities i WHERE i.username = u.username)`

// UnmatchedTeamAccounts counts the accounts of the Everyone group that are
// not administrators and that no company login identity binds: the accounts
// an administrator matches to their people before a login creates accounts
// on its own, and the ones the match step lists.
func (db *DB) UnmatchedTeamAccounts() (n int, err error) {
	err = db.read(func(tx *sql.Tx) error {
		return tx.QueryRow(`SELECT count(*) `+unmatchedTeamAccountsFrom, EveryoneID, RoleAdmin).Scan(&n)
	})
	return n, err
}

//lint:file-ignore S1016 the tenant records are spelled field by field so a field added to one is a compile error in the other.
