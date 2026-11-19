package metadb

import (
	"database/sql"
	"errors"
	"time"
)

// ErrNoSuchPick names a person no pick of the provider holds.
var ErrNoSuchPick = errors.New("this person is not picked")

// Pick is a person an administrator gave access through a company login
// before they have an account: their first sign-in creates it
// (CreateBoundAccount with the pick's subject as PickKey) with QuotaBytes.
type Pick struct {
	ProviderID, Subject, DisplayName, Email, PickedBy string
	QuotaBytes                                        int64
	PickedAt                                          time.Time
	MessagedAt                                        *time.Time // when the person was sent word of it; nil = not yet
}

// PutPick stores the pick, replacing one for the same person. The provider
// must exist (ErrNoSuchProvider).
func (db *DB) PutPick(p Pick) error {
	return db.write(func(tx *sql.Tx) error {
		if err := providerExists(tx, p.ProviderID); err != nil {
			return err
		}
		_, err := tx.Exec(`INSERT OR REPLACE INTO login_picks(provider_id, subject, display_name, email, quota_bytes,
			picked_by, picked_at, messaged_at) VALUES(?, ?, ?, ?, ?, ?, ?, ?)`,
			p.ProviderID, p.Subject, nullIfEmpty(p.DisplayName), nullIfEmpty(p.Email), p.QuotaBytes,
			p.PickedBy, toNS(p.PickedAt), toNSPtr(p.MessagedAt))
		return err
	})
}

const pickCols = `provider_id, subject, display_name, email, quota_bytes, picked_by, picked_at, messaged_at`

func scanPick(row interface{ Scan(...any) error }) (Pick, error) {
	var p Pick
	var name, email sql.NullString
	var picked int64
	var messaged sql.NullInt64
	if err := row.Scan(&p.ProviderID, &p.Subject, &name, &email, &p.QuotaBytes, &p.PickedBy, &picked, &messaged); err != nil {
		return p, err
	}
	p.DisplayName, p.Email = name.String, email.String
	p.PickedAt, p.MessagedAt = fromNS(picked), fromNSPtr(messaged)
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

// MarkPickMessaged records that the picked person was sent word at now; an
// unknown pick is not an error.
func (db *DB) MarkPickMessaged(providerID, subject string, now time.Time) error {
	_, err := db.execCount(`UPDATE login_picks SET messaged_at = ? WHERE provider_id = ? AND subject = ?`,
		toNS(now), providerID, subject)
	return err
}
