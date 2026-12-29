package metadb

import (
	"database/sql"
	"errors"
	"time"
)

// ErrNoSuchPick names a person no pick of the provider holds.
var ErrNoSuchPick = errors.New("this person is not picked")

// ErrPickLeft is a message to a picked person the daily sync found gone
// from the provider's directory (LeftAt set): nobody is sent word who
// cannot sign in.
var ErrPickLeft = errors.New("this picked person has left the directory")

// Pick is a person an administrator gave access through a company login
// before they have an account: their first sign-in creates it
// (CreateBoundAccount with the pick's subject as PickKey) with QuotaBytes.
// LeftAt is when the daily sync first found the person gone from the
// provider's directory (MarkPicks); nil while they are a member.
type Pick struct {
	ProviderID, Subject, DisplayName, Email, PickedBy string
	QuotaBytes                                        int64
	PickedAt                                          time.Time
	MessagedAt                                        *time.Time // when the person was sent word of it; nil = not yet
	LeftAt                                            *time.Time
}

// PutPick stores the pick unless the person is already picked or an
// account is bound to them, and answers whether it stored it: an existing
// pick is kept as it is. The
// provider must exist (ErrNoSuchProvider). A new pick has not left; LeftAt
// is ignored.
func (db *DB) PutPick(p Pick) (inserted bool, err error) {
	err = db.write(func(tx *sql.Tx) error {
		if err := providerExists(tx, p.ProviderID); err != nil {
			return err
		}
		// A person an account is already bound to is nobody's pick: read
		// under this write, so a binding made since the caller looked keeps
		// the pick out.
		res, err := tx.Exec(`INSERT INTO login_picks(provider_id, subject, display_name, email, quota_bytes,
			picked_by, picked_at, messaged_at) SELECT ?, ?, ?, ?, ?, ?, ?, ?
			WHERE NOT EXISTS (SELECT 1 FROM user_identities WHERE provider_id = ? AND subject = ?)
			ON CONFLICT(provider_id, subject) DO NOTHING`,
			p.ProviderID, p.Subject, nullIfEmpty(p.DisplayName), nullIfEmpty(p.Email), p.QuotaBytes,
			p.PickedBy, toNS(p.PickedAt), toNSPtr(p.MessagedAt), p.ProviderID, p.Subject)
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		inserted = n == 1
		return err
	})
	return inserted, err
}

const pickCols = `provider_id, subject, display_name, email, quota_bytes, picked_by, picked_at, messaged_at, left_at`

func scanPick(row interface{ Scan(...any) error }) (Pick, error) {
	var p Pick
	var name, email sql.NullString
	var picked int64
	var messaged, left sql.NullInt64
	if err := row.Scan(&p.ProviderID, &p.Subject, &name, &email, &p.QuotaBytes, &p.PickedBy, &picked, &messaged, &left); err != nil {
		return p, err
	}
	p.DisplayName, p.Email = name.String, email.String
	p.PickedAt, p.MessagedAt, p.LeftAt = fromNS(picked), fromNSPtr(messaged), fromNSPtr(left)
	return p, nil
}

// Picks answers the provider's picks, oldest first.
func (db *DB) Picks(providerID string) (out []Pick, err error) {
	err = db.read(func(tx *sql.Tx) error {
		rows, err := tx.Query(`SELECT `+pickCols+` FROM login_picks WHERE provider_id = ? ORDER BY picked_at, subject`, providerID)
		if err != nil {
			return err
		}
		return eachRow(rows, func() error {
			p, err := scanPick(rows)
			out = append(out, p)
			return err
		})
	})
	return out, err
}

// PickOf answers the provider's pick of subject, or ErrNoSuchPick.
func (db *DB) PickOf(providerID, subject string) (p Pick, err error) {
	err = db.read(func(tx *sql.Tx) error {
		p, err = scanPick(tx.QueryRow(`SELECT `+pickCols+` FROM login_picks WHERE provider_id = ? AND subject = ?`,
			providerID, subject))
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNoSuchPick
		}
		return err
	})
	return p, err
}

// DeletePick removes a pick; an unknown one is not an error.
func (db *DB) DeletePick(providerID, subject string) error {
	_, err := db.execCount(`DELETE FROM login_picks WHERE provider_id = ? AND subject = ?`, providerID, subject)
	return err
}

// PickClaim is a claim ClaimPickMessage made: the time it stamped and the
// send it replaced (nil for a pick never sent word).
type PickClaim struct {
	At       time.Time
	Previous *time.Time
}

// ClaimPickMessage claims sending the picked person word of their pick,
// stamping messaged_at with now, and answers the claim and whether this
// call made it. With olderThan nil only a pick never sent word is claimed
// (a first send); otherwise also one last sent word before olderThan (a
// resend). Of two claims at once one wins, so word goes once. An unknown
// pick claims nothing; a pick marked left is refused ErrPickLeft, read in
// the claim's transaction.
func (db *DB) ClaimPickMessage(providerID, subject string, olderThan *time.Time, now time.Time) (c PickClaim, claimed bool, err error) {
	err = db.write(func(tx *sql.Tx) error {
		var prev, left sql.NullInt64
		err := tx.QueryRow(`SELECT messaged_at, left_at FROM login_picks WHERE provider_id = ? AND subject = ?`,
			providerID, subject).Scan(&prev, &left)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		if left.Valid {
			return ErrPickLeft
		}
		if prev.Valid && (olderThan == nil || prev.Int64 >= toNS(*olderThan)) {
			return nil
		}
		if _, err := tx.Exec(`UPDATE login_picks SET messaged_at = ? WHERE provider_id = ? AND subject = ?`,
			toNS(now), providerID, subject); err != nil {
			return err
		}
		c, claimed = PickClaim{At: now, Previous: fromNSPtr(prev)}, true
		return nil
	})
	if err != nil {
		return PickClaim{}, false, err
	}
	return c, claimed, nil
}

// ReleasePickMessage gives back claim c, for word that was not sent:
// messaged_at goes back to the send the claim replaced (unset when there
// was none), and only while it still holds that claim.
func (db *DB) ReleasePickMessage(providerID, subject string, c PickClaim) error {
	_, err := db.execCount(`UPDATE login_picks SET messaged_at = ? WHERE provider_id = ? AND subject = ? AND messaged_at = ?`,
		toNSPtr(c.Previous), providerID, subject, toNS(c.At))
	return err
}
