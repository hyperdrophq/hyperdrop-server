package metadb

import (
	"database/sql"
	"errors"
	"time"
)

// A computer signed in by phone holds an ordinary device token that one of
// the account's signed-in devices approved. The token row records the
// approver twice: via_token, which a revoke of the approver clears, and
// approved_by_label, the approver's label at the approval, which stays. Its
// sign_in_method is 'phone', and a token so marked never approves another
// sign-in. Every such mint writes one sign_in_events row, the audit record
// the daily limit is counted from, so a restart does not reset the limit.
// An account keeps its newest SignInEventsKept rows, each for at most
// SignInEventsFor (PruneSignInEvents).

// SignInMethodPhone is the sign_in_method of a computer a phone signed in.
const SignInMethodPhone = "phone"

// SignInMethodApproved is the sign_in_method of a browser or a phone another
// device approved. It raises the same alarm as SignInMethodPhone, the two being
// what a relayed approval hands an attacker, and it is a value of its own
// because a token marked SignInMethodPhone may never approve another device,
// which a phone added this way may.
const SignInMethodApproved = "approved"

// SignInMethodPassword is the sign_in_method of a web session the account's
// password signed in (MintWebSessionIfPasswordIs).
const SignInMethodPassword = "password"

// SignInMethodHandoff is the sign_in_method of a web session one of the
// account's signed-in apps opened in a browser (MintWebHandoffSession). It
// raises no sign-in alarm: the person asked for it in that app, and the
// session holds no more than the token that opened it.
const SignInMethodHandoff = "handoff"

const (
	// DesktopSignInsPerDay is how many computers one approving device may
	// sign in within DesktopSignInWindow.
	DesktopSignInsPerDay = 3
	// DesktopSignInWindow is the span DesktopSignInsPerDay is counted over.
	DesktopSignInWindow = 24 * time.Hour
	// SignInEventsKept is how many audit rows an account keeps, newest first.
	SignInEventsKept = 100
	// SignInEventsFor is how long an audit row is kept.
	SignInEventsFor = 90 * 24 * time.Hour
)

// MintDesktopSignIn mints the device token of a computer that the account's
// device token approverID approved, answering the account and the token's
// raw value. Everything is read and written in one transaction, in this
// order:
//   - approverID is still one of name's device tokens, not a web session,
//     not ended at now and not itself signed in by phone (ErrNoSuchToken
//     otherwise: it was signed out, or the password changed, since the
//     approval);
//   - the account is active (ErrInactive) and not an administrator's
//     (ErrAdminRefused);
//   - the pushed directory of the login the account is bound to, when it is
//     active, assigns the person (accountAssignedTx: ErrNotAssigned);
//   - the approver approved fewer than DesktopSignInsPerDay sign-ins in the
//     last DesktopSignInWindow (ErrSignInLimit);
//   - the account holds fewer than MaxTokensPerAccount sign-ins that have
//     not ended
//     (ErrTooManyDevices): this mint never trims, so it cannot push another
//     device out.
//
// The token is labelled label, carries platform when it is a well-formed
// client platform, and records the approver as via_token and its label as
// approved_by_label, and ends no later than the approver (approverEnd).
// The audit row records addrMark, the computer's address
// as the caller marked it, and the account's rows beyond the newest
// SignInEventsKept are deleted. The account is answered as the transaction
// leaves it, holding the new token.
func (db *DB) MintDesktopSignIn(name, approverID, label, platform, addrMark string, now time.Time) (u User, raw string, err error) {
	err = db.write(func(tx *sql.Tx) error {
		var approverLabel string
		var method sql.NullString
		err := tx.QueryRow(`SELECT label, sign_in_method FROM tokens WHERE id = ? AND username = ? AND kind IS NULL`,
			approverID, name).Scan(&approverLabel, &method)
		if errors.Is(err, sql.ErrNoRows) || method.String == SignInMethodPhone {
			return ErrNoSuchToken
		}
		if err != nil {
			return err
		}
		end, ended, err := approverEnd(tx, approverID, now)
		if err != nil {
			return err
		}
		if ended {
			return ErrNoSuchToken
		}
		if u, err = scanUser(tx, name); err != nil {
			return err
		}
		if !u.Active(now) {
			return ErrInactive
		}
		if u.IsAdmin() {
			return ErrAdminRefused
		}
		if err := accountAssignedTx(tx, u); err != nil {
			return err
		}
		n, err := signInsApprovedSince(tx, approverID, now.Add(-DesktopSignInWindow))
		if err != nil {
			return err
		}
		if n >= DesktopSignInsPerDay {
			return ErrSignInLimit
		}
		if liveTokens(u.Tokens, now) >= MaxTokensPerAccount {
			return ErrTooManyDevices
		}
		var id string
		if raw, id, err = insertTokenRow(tx, name, label, secs(now)); err != nil {
			return err
		}
		if !clientPlatformShape.MatchString(platform) {
			platform = ""
		}
		if _, err := tx.Exec(`UPDATE tokens SET via_token = ?, sign_in_method = ?, approved_by_label = ?, client_platform = ?
			WHERE id = ?`, approverID, SignInMethodPhone, approverLabel, platform, id); err != nil {
			return err
		}
		if err := setDeviceEnd(tx, id, end); err != nil {
			return err
		}
		if _, err := tx.Exec(`INSERT INTO sign_in_events(username, at, token_id, label, approver_token_id, approver_label, addr_mark)
			VALUES(?, ?, ?, ?, ?, ?, ?)`, name, toNS(now), id, clampLabel(label), approverID, approverLabel, addrMark); err != nil {
			return err
		}
		if _, err := tx.Exec(`DELETE FROM sign_in_events WHERE username = ?1 AND id NOT IN
			(SELECT id FROM sign_in_events WHERE username = ?1 ORDER BY at DESC, id DESC LIMIT ?2)`, name, SignInEventsKept); err != nil {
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

// SignInsApprovedSince answers how many computers the device token
// approverID signed in at or after since, counted from the audit rows, so
// the count outlives a restart and the token's own revoke.
func (db *DB) SignInsApprovedSince(approverID string, since time.Time) (n int, err error) {
	err = db.read(func(tx *sql.Tx) error {
		n, err = signInsApprovedSince(tx, approverID, since)
		return err
	})
	return
}

func signInsApprovedSince(tx *sql.Tx, approverID string, since time.Time) (n int, err error) {
	err = tx.QueryRow(`SELECT count(*) FROM sign_in_events WHERE approver_token_id = ? AND at >= ?`,
		approverID, toNS(since)).Scan(&n)
	return
}

// PruneSignInEvents deletes every audit row written before olderThan and
// answers how many.
func (db *DB) PruneSignInEvents(olderThan time.Time) (int, error) {
	return db.execCount(`DELETE FROM sign_in_events WHERE at < ?`, toNS(olderThan))
}
