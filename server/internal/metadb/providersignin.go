package metadb

import (
	"database/sql"
	"errors"
	"time"
)

// An app signed in through the browser holds an ordinary device token: the
// app opens the system browser, the person signs in there with the company
// login and confirms, and the server mints the token the app collects. Its
// sign_in_method is 'provider'.

// SignInMethodProvider is the sign_in_method of a device token an app
// collected after the person signed in with a company login in the browser,
// and of a web session a company login signed in (MintWebSessionForIdentity,
// CreateBoundAccount).
const SignInMethodProvider = "provider"

// MintProviderSignIn mints the device token of an app signed in through the
// browser for the account name, which the company login providerID vouched
// for as subject, answering the account and the token's raw value, for a
// browser flow that did not pass the account's second factor: an account
// with a confirmed second factor is refused (ErrTOTPRequired), so a factor
// confirmed after the person said yes is never skipped, and no approver is
// named on the token. MintProviderSignInAs is the mint for a flow that
// passed the factor, or whose approver the token names.
func (db *DB) MintProviderSignIn(name, providerID, subject, label, platform string, now time.Time) (u User, raw string, err error) {
	return db.MintProviderSignInAs(ProviderSignIn{Username: name, ProviderID: providerID, Subject: subject, Label: label,
		Platform: platform}, now)
}

// ProviderSignIn is an app's sign-in a company login vouched for in the
// browser: the account, the login and the person's subject at it, the
// app's label and client platform, whether the browser flow passed the
// account's second factor, and who approved it when the approval is to be
// named on the token ("" for none).
type ProviderSignIn struct {
	Username, ProviderID, Subject string
	Label, Platform               string
	FactorPassed                  bool
	ApprovedBy                    string
}

// MintProviderSignInAs mints the device token of the app's sign-in s.
// Everything is read and written in one transaction, in this order:
//   - the provider is stored, enabled, holds credentials verified at some
//     point and has no redirect address recorded as owed to it
//     (needs_redirect) (ErrProviderNotReady otherwise). A new redirect
//     address the caller computes but has not recorded is the caller's to
//     check;
//   - the subject is still bound to name at the provider
//     (ErrNoSuchIdentity otherwise);
//   - the account can sign in at now (ErrInactive when it is suspended or
//     expired, ErrSignInOff when its sign-in is off). An administrator is
//     admitted;
//   - an account with a confirmed second factor is admitted only when the
//     browser flow passed it (FactorPassed; ErrTOTPRequired otherwise);
//   - the account holds fewer than MaxTokensPerAccount tokens
//     (ErrTooManyDevices): this mint never trims, so it cannot push another
//     device out.
//
// The token is labelled label, created at now to the second, marked
// SignInMethodProvider and carries platform when it is a well-formed client
// platform ("" otherwise), and carries ApprovedBy as its approved_by_label
// (NULL when ""), which GET /api/me/tokens lists as approvedBy. A refusal
// writes nothing. The account is answered as the transaction leaves it,
// holding the new token.
func (db *DB) MintProviderSignInAs(s ProviderSignIn, now time.Time) (u User, raw string, err error) {
	name, providerID, subject, label, platform := s.Username, s.ProviderID, s.Subject, s.Label, s.Platform
	err = db.write(func(tx *sql.Tx) error {
		if err := providerReady(tx, providerID); err != nil {
			return err
		}
		id, err := identityWhere(tx, `provider_id = ? AND subject = ?`, providerID, subject)
		if err != nil {
			return err
		}
		if id.Username != name {
			return ErrNoSuchIdentity
		}
		if u, err = scanUser(tx, name); err != nil {
			return err
		}
		if !u.Active(now) {
			return ErrInactive
		}
		if u.SignInOffAt != nil {
			return ErrSignInOff
		}
		if u.TwoFactorEnabled() && !s.FactorPassed {
			return ErrTOTPRequired
		}
		if len(u.Tokens) >= MaxTokensPerAccount {
			return ErrTooManyDevices
		}
		var tokenID string
		if raw, tokenID, err = insertTokenRow(tx, name, label, secs(now)); err != nil {
			return err
		}
		if !clientPlatformShape.MatchString(platform) {
			platform = ""
		}
		if _, err := tx.Exec(`UPDATE tokens SET sign_in_method = ?, client_platform = ?, approved_by_label = ? WHERE id = ?`,
			SignInMethodProvider, platform, nullIfEmpty(s.ApprovedBy), tokenID); err != nil {
			return err
		}
		u, err = scanUser(tx, name)
		return err
	})
	if err != nil {
		return User{}, "", err
	}
	return u, raw, nil
}

// providerReady answers ErrProviderNotReady unless the provider is stored,
// enabled, holds a client secret and a verified stamp, and has no redirect
// address recorded as owed to it.
func providerReady(tx *sql.Tx, id string) error {
	var ready bool
	err := tx.QueryRow(`SELECT enabled = 1 AND client_secret_sealed IS NOT NULL AND verified_at IS NOT NULL
		AND needs_redirect IS NULL FROM login_providers WHERE id = ?`, id).Scan(&ready)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && !ready) {
		return ErrProviderNotReady
	}
	return err
}
