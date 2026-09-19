package metadb

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"strings"
	"time"

	"hyperdrop/server/internal/totp"
)

// NormalizeRecoveryCode strips spaces and dashes and upper-cases, so a code
// typed with or without its dash matches.
func NormalizeRecoveryCode(code string) string {
	return strings.ToUpper(strings.NewReplacer(" ", "", "-", "").Replace(strings.TrimSpace(code)))
}

func recoveryHash(code string) string {
	sum := sha256.Sum256([]byte(NormalizeRecoveryCode(code)))
	return hex.EncodeToString(sum[:])
}

// checkSecondFactor accepts a TOTP code (advancing the spent step) or one
// unused recovery code (spending it). With 2FA off it accepts anything.
func checkSecondFactor(tx *sql.Tx, u *User, code string, now time.Time) error {
	if !u.TwoFactorEnabled() {
		return nil
	}
	if code == "" {
		return ErrTOTPRequired
	}
	if step, ok := totp.Verify(u.TOTPSecret, code, now, u.TOTPLastStep); ok {
		u.TOTPLastStep = step
		_, err := tx.Exec(`UPDATE users SET totp_last_step = ? WHERE username = ?`, step, u.Username)
		return err
	}
	res, err := tx.Exec(`DELETE FROM recovery_codes WHERE username = ? AND sha256 = ?`, u.Username, recoveryHash(code))
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 1 {
		u.RecoveryCodesLeft--
		return nil
	}
	return ErrTOTPInvalid
}
