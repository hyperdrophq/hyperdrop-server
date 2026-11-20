package metadb

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"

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
)

// providerIssuers maps a provider kind to the issuer its tokens carry.
var providerIssuers = map[string]string{"slack": "https://slack.com"}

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
	NeedsRedirect                                   string // "" = none
	UnknownSince                                    *time.Time
	Tenants                                         []LoginTenant
	// RedirectURL is the redirect address the stored credentials were
	// verified with; "" when none is recorded.
	RedirectURL string
	// MatchDone is set once an administrator has passed or skipped matching
	// the existing accounts to their people at the provider.
	MatchDone bool
	// DefaultGroups are the group ids an account the login creates joins;
	// Everyone alone when none are stored.
	DefaultGroups []string
}

// ProviderSecrets are a provider's two sealed values.
type ProviderSecrets struct{ ClientSecret, RosterToken string }

// PendingCredentials are the three values an invited person pasted through a
// setup link, with the workspace they were verified to reach then, held until
// an administrator accepts them. StorePendingCredentials sets At to the time
// it stores them and ignores the value passed in.
type PendingCredentials struct {
	ClientID, ClientSecret, RosterToken string
	Workspace                           PendingWorkspace
	At                                  time.Time
}

// PendingWorkspace is what pending credentials were verified to be installed
// in: a workspace (TeamID, Name), which belongs to an organisation when
// EnterpriseID is set, or an organisation alone (TeamID empty).
type PendingWorkspace struct {
	TeamID, Name, EnterpriseID, EnterpriseName string
}

type pendingJSON struct {
	ClientID       string `json:"clientId"`
	ClientSecret   string `json:"clientSecret"`
	RosterToken    string `json:"rosterToken"`
	TeamID         string `json:"teamId,omitempty"`
	TeamName       string `json:"teamName,omitempty"`
	EnterpriseID   string `json:"enterpriseId,omitempty"`
	EnterpriseName string `json:"enterpriseName,omitempty"`
	At             int64  `json:"at"`
}

const providerCols = `id, kind, label, issuer, client_id, enterprise_id, auto_create, default_quota_bytes,
	enabled, created_at, verified_at, client_secret_sealed IS NOT NULL, pending_credentials_sealed IS NOT NULL,
	needs_redirect, unknown_since, redirect_url, match_done, default_groups`

func scanProvider(row interface{ Scan(...any) error }) (LoginProvider, error) {
	var p LoginProvider
	var clientID, enterprise, redirect, verifiedRedirect, groups sql.NullString
	var auto, enabled, hasCreds, hasPending int
	var created int64
	var verified, unknown, matchDone sql.NullInt64
	err := row.Scan(&p.ID, &p.Kind, &p.Label, &p.Issuer, &clientID, &enterprise, &auto, &p.DefaultQuotaBytes,
		&enabled, &created, &verified, &hasCreds, &hasPending, &redirect, &unknown, &verifiedRedirect, &matchDone, &groups)
	if err != nil {
		return p, err
	}
	if p.DefaultGroups, err = parseGroupIDs(groups.String, groups.Valid); err != nil {
		return p, err
	}
	p.ClientID, p.EnterpriseID, p.NeedsRedirect = clientID.String, enterprise.String, redirect.String
	p.RedirectURL, p.MatchDone = verifiedRedirect.String, matchDone.Int64 != 0
	p.AutoCreate, p.Enabled = auto != 0, enabled != 0
	p.HasCredentials, p.HasPending = hasCreds != 0, hasPending != 0
	p.CreatedAt = fromNS(created)
	p.VerifiedAt, p.UnknownSince = fromNSPtr(verified), fromNSPtr(unknown)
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
	issuer, ok := providerIssuers[kind]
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
	var secret, roster []byte
	err := db.read(func(tx *sql.Tx) error {
		return tx.QueryRow(`SELECT client_secret_sealed, roster_token_sealed FROM login_providers WHERE id = ?`, id).
			Scan(&secret, &roster)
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
	return s, nil
}

// SetProviderCredentials stores credentials the caller has verified with the
// redirect address redirectURL: it seals the secrets, replaces the tenants,
// records the redirect address, clears the address told to the
// administrators (SetNeedsRedirect), stamps verified_at and drops any pending
// credentials. An empty tenant set is refused. With identities bound it
// refuses ErrTenantMismatch when the enterprise id differs or the new tenants
// share no id with the stored ones (or none are stored), TenantsMismatch.
func (db *DB) SetProviderCredentials(id, clientID, label, enterpriseID string, tenants []LoginTenant, s ProviderSecrets,
	redirectURL string, now time.Time) error {
	if len(tenants) == 0 {
		return errors.New("metadb: a company login needs at least one tenant")
	}
	secret, err := sealLogin(db.loginKey, id, []byte(s.ClientSecret))
	if err != nil {
		return err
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
			redirect_url = ?, needs_redirect = NULL WHERE id = ?`, clientID, label, nullIfEmpty(enterpriseID), secret, roster, toNS(now),
			nullIfEmpty(redirectURL), id); err != nil {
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
// provider (never an administrator), answering how many.
func (db *DB) ClearProviderCredentials(id string) (signedOut int, err error) {
	err = db.write(func(tx *sql.Tx) error {
		if _, err := loadProvider(tx, id); err != nil {
			return err
		}
		if signedOut, err = signOutProviderOnly(tx, id); err != nil {
			return err
		}
		_, err = tx.Exec(`UPDATE login_providers SET client_id = NULL, client_secret_sealed = NULL,
			roster_token_sealed = NULL, pending_credentials_sealed = NULL, verified_at = NULL, redirect_url = NULL,
			needs_redirect = NULL, enabled = 0 WHERE id = ?`, id)
		return err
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
// Turning it on is refused with ErrTeamsOff while the server's Teams switch
// is off, and with ErrProviderNotReady while it holds no credentials; it
// replaces the password of every account bound to the login that is not an
// administrator's with ProviderPasswordMarker (an account linked while the
// login was off kept its password until now), their tokens staying.
func (db *DB) SetProviderEnabled(id string, on bool) (signedOut int, err error) {
	err = db.write(func(tx *sql.Tx) error {
		cur, err := loadProvider(tx, id)
		if err != nil {
			return err
		}
		if on {
			var teams string
			err := tx.QueryRow(`SELECT value FROM meta WHERE key = ?`, settingPrefix+teamsSetting).Scan(&teams)
			if errors.Is(err, sql.ErrNoRows) || (err == nil && teams != "1") {
				return ErrTeamsOff
			}
			if err != nil {
				return err
			}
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
			if _, err := tx.Exec(`UPDATE users SET password_hash = ?1 WHERE role <> ?2 AND password_hash <> ?1
				AND username IN (SELECT username FROM user_identities WHERE provider_id = ?3)`,
				ProviderPasswordMarker, RoleAdmin, id); err != nil {
				return err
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
	return db.write(func(tx *sql.Tx) error {
		res, err := tx.Exec(query, args...)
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
// opens, replacing any pending ones, and spends the link.
func (db *DB) StorePendingCredentials(raw string, p PendingCredentials, now time.Time) error {
	w := p.Workspace
	body, err := json.Marshal(pendingJSON{p.ClientID, p.ClientSecret, p.RosterToken, w.TeamID, w.Name, w.EnterpriseID,
		w.EnterpriseName, toNS(now)})
	if err != nil {
		return err
	}
	return db.write(func(tx *sql.Tx) error {
		id, err := linkProviderID(tx, raw, now)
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

// PendingCredentials opens the credentials waiting for the administrator; a
// provider with none answers the zero value.
func (db *DB) PendingCredentials(id string) (PendingCredentials, error) {
	var sealed []byte
	err := db.read(func(tx *sql.Tx) error {
		return tx.QueryRow(`SELECT pending_credentials_sealed FROM login_providers WHERE id = ?`, id).Scan(&sealed)
	})
	if errors.Is(err, sql.ErrNoRows) {
		return PendingCredentials{}, ErrNoSuchProvider
	}
	if err != nil || sealed == nil {
		return PendingCredentials{}, err
	}
	body, err := openLogin(db.loginKey, id, sealed)
	if err != nil {
		return PendingCredentials{}, err
	}
	var j pendingJSON
	if err := json.Unmarshal(body, &j); err != nil {
		return PendingCredentials{}, volsecret.ErrUnreadable
	}
	return PendingCredentials{j.ClientID, j.ClientSecret, j.RosterToken,
		PendingWorkspace{j.TeamID, j.TeamName, j.EnterpriseID, j.EnterpriseName}, fromNS(j.At)}, nil
}

// DropPendingCredentials discards the credentials waiting for the
// administrator.
func (db *DB) DropPendingCredentials(id string) error {
	return db.updateProvider(id, `UPDATE login_providers SET pending_credentials_sealed = NULL WHERE id = ?`, id)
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

// UnmatchedTeamAccounts counts the accounts of the Everyone group that are
// not administrators and that no company login identity binds: the accounts
// an administrator matches to their people before a login creates accounts
// on its own.
func (db *DB) UnmatchedTeamAccounts() (n int, err error) {
	err = db.read(func(tx *sql.Tx) error {
		return tx.QueryRow(`SELECT count(*) FROM group_members m JOIN users u ON u.username = m.username
			WHERE m.group_id = ? AND u.role <> ?
			AND NOT EXISTS (SELECT 1 FROM user_identities i WHERE i.username = u.username)`,
			EveryoneID, RoleAdmin).Scan(&n)
	})
	return n, err
}
