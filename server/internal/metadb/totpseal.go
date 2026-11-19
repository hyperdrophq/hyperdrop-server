package metadb

import (
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"log"
	"strings"

	"hyperdrop/server/internal/volsecret"
)

// A second factor's TOTP secret is stored only sealed: users.totp_secret
// holds sealedTOTPPrefix and the base64 of a volsecret seal under a key of
// its own, with the username as associated data, so a sealed secret copied
// onto another account's row does not open there. Usernames cannot change,
// so the binding never needs a re-seal. The key comes from <data>/secret,
// which is not in the database or its backups.
//
// The serving open seals every plaintext secret it finds (sealPlainTOTP),
// in the transaction that checks the schema, and then rewrites the file so
// no page keeps the plaintext. The stamp does not move: a server built
// before the seal opens and serves the volume, reads a sealed secret as a
// base32 secret that does not decode, and so refuses every TOTP code of an
// account with a second factor rather than skipping it. Recovery codes are
// keyed with the volume secret (twofactor.go), so such a server refuses
// them too; the operator's reset2fa clears the factor.

// totpInfo separates this key from every other use of the volume secret.
const totpInfo = "hyperdrop-totp-secret-v1"

// sealedTOTPPrefix leads every sealed secret. Its ':' is outside the
// base32 alphabet, so no sealed value is ever a secret a code is computed
// from, and a plaintext secret never starts with it.
const sealedTOTPPrefix = "sealed:"

// ErrNoVolumeKey is a second-factor or company-login seal or open on a
// database opened as is: OpenAsIs never reads the volume secret, and the
// operator subcommands that use it never need those secrets.
var ErrNoVolumeKey = errors.New("metadb: the database was opened without the volume key")

// volumeKeys reads the volume secret, creating it on a fresh volume, and
// derives the second factor's two keys, the TOTP seal's and the recovery
// codes' HMAC key, and the company-login seal's.
func volumeKeys(dataDir string) (*volsecret.Key, []byte, *volsecret.Key, error) {
	secret, err := volsecret.LoadOrCreate(dataDir)
	if err != nil {
		return nil, nil, nil, err
	}
	k, err := volsecret.NewKey(secret, totpInfo)
	if err != nil {
		return nil, nil, nil, err
	}
	recovery, err := volsecret.Subkey(secret, recoveryCodeInfo)
	if err != nil {
		return nil, nil, nil, err
	}
	login, err := volsecret.NewKey(secret, loginInfo)
	if err != nil {
		return nil, nil, nil, err
	}
	return &k, recovery, &login, nil
}

func sealTOTP(key *volsecret.Key, name, secret string) (string, error) {
	if key == nil {
		return "", ErrNoVolumeKey
	}
	sealed, err := key.Seal([]byte(secret), []byte(name))
	if err != nil {
		return "", err
	}
	return sealedTOTPPrefix + base64.RawStdEncoding.EncodeToString(sealed), nil
}

// openTOTP answers the secret stored sealed for name, or
// volsecret.ErrUnreadable for a value that is not one (a plaintext secret,
// another account's, another volume's, damage).
func openTOTP(key *volsecret.Key, name, stored string) (string, error) {
	if key == nil {
		return "", ErrNoVolumeKey
	}
	b64, ok := strings.CutPrefix(stored, sealedTOTPPrefix)
	if !ok {
		return "", volsecret.ErrUnreadable
	}
	sealed, err := base64.RawStdEncoding.DecodeString(b64)
	if err != nil {
		return "", volsecret.ErrUnreadable
	}
	plain, err := key.Open(sealed, []byte(name))
	if err != nil {
		return "", err
	}
	return string(plain), nil
}

// openStoredTOTP is openTOTP for u's stored secret, logging a value that
// does not open: the account then matches no TOTP code until its factor is
// reset or enrolled again.
func (db *DB) openStoredTOTP(u *User) (string, bool, error) {
	secret, err := openTOTP(db.totpKey, u.Username, u.TOTPStored)
	if errors.Is(err, volsecret.ErrUnreadable) {
		log.Printf("database: the second-factor secret of %s does not open under this volume's key", u.Username)
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return secret, true, nil
}

// sealPlainTOTP seals, inside the caller's transaction, every secret a row
// holds in plaintext, and answers how many it sealed. A sealed row is left
// alone, so it is a no-op on every later open.
func sealPlainTOTP(tx *sql.Tx, key *volsecret.Key) (int, error) {
	rows, err := tx.Query(`SELECT username, totp_secret FROM users
		WHERE totp_secret IS NOT NULL AND totp_secret <> '' AND substr(totp_secret, 1, ?) <> ?`,
		len(sealedTOTPPrefix), sealedTOTPPrefix)
	if err != nil {
		return 0, err
	}
	type plain struct{ name, secret string }
	var found []plain
	err = eachRow(rows, func() error {
		var p plain
		if err := rows.Scan(&p.name, &p.secret); err != nil {
			return err
		}
		found = append(found, p)
		return nil
	})
	if err != nil {
		return 0, err
	}
	for _, p := range found {
		sealed, err := sealTOTP(key, p.name, p.secret)
		if err != nil {
			return 0, err
		}
		if _, err := tx.Exec(`UPDATE users SET totp_secret = ? WHERE username = ?`, sealed, p.name); err != nil {
			return 0, fmt.Errorf("seal the second factor of %s: %w", p.name, err)
		}
	}
	return len(found), nil
}

// scrubFreedPages rewrites the database file (VACUUM) and empties the WAL,
// so the pages that held a plaintext secret before sealPlainTOTP replaced
// it, or a plain recovery-code hash before rekeyRecoveryCodes keyed it,
// keep no copy. A failure is logged and the open goes on: the rows hold
// only sealed secrets either way.
func (db *DB) scrubFreedPages() {
	if _, err := db.w.Exec(`VACUUM`); err != nil {
		log.Printf("database: rewriting the file after sealing second-factor secrets: %v", err)
		return
	}
	var busy, logFrames, checkpointed int
	if err := db.w.QueryRow(`PRAGMA wal_checkpoint(TRUNCATE)`).Scan(&busy, &logFrames, &checkpointed); err != nil || busy != 0 {
		log.Printf("database: emptying the WAL after sealing second-factor secrets: busy=%d %v", busy, err)
	}
}
