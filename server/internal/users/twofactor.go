package users

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"time"

	"hyperdrop/server/internal/totp"
)

var (
	// ErrTOTPRequired means the password was right and a code is owed. It
	// necessarily reveals that the password was correct, as every 2FA prompt
	// anywhere does.
	ErrTOTPRequired = errors.New("two-factor code required")
	ErrTOTPInvalid  = errors.New("invalid two-factor code")
	// ErrTOTPNotPending guards confirm against being called with no
	// enrollment in flight.
	ErrTOTPNotPending = errors.New("no two-factor enrollment in progress")
	ErrTOTPOff        = errors.New("two-factor authentication is not enabled")
	ErrTOTPAlreadyOn  = errors.New("two-factor authentication is already enabled")
)

// TwoFactor is the account's TOTP second factor.
type TwoFactor struct {
	// Secret is the base32 shared secret (RFC 6238).
	Secret string `json:"secret"`
	// ConfirmedAt is zero while enrollment is started but unfinished, which
	// reads as OFF everywhere. That is what makes an abandoned enrollment
	// harmless rather than a half-locked account.
	ConfirmedAt time.Time `json:"confirmedAt"`
	// LastStep is the newest time step already spent. Verification refuses
	// anything at or below it, so a code cannot be replayed inside its own
	// 30 s window.
	LastStep int64 `json:"lastStep"`
	// RecoveryCodes holds SHA-256 of each unused code, the same storage rule
	// device tokens follow: the raw values exist once, in the response that
	// created them. A fast hash is right here because the codes are
	// high-entropy random, unlike a password.
	RecoveryCodes []string `json:"recoveryCodes,omitempty"`
}

// TwoFactorEnabled reports a CONFIRMED second factor.
func (u User) TwoFactorEnabled() bool {
	return u.TwoFactor != nil && !u.TwoFactor.ConfirmedAt.IsZero()
}

// RecoveryCodesLeft reports how many one-time codes remain unspent.
func (u User) RecoveryCodesLeft() int {
	if u.TwoFactor == nil {
		return 0
	}
	return len(u.TwoFactor.RecoveryCodes)
}

const (
	// recoveryCodeCount is the number handed out at enrollment.
	recoveryCodeCount = 10
	// recoveryCodeLen is 10 characters over a 32-symbol alphabet, so about
	// 50 bits: far past guessing, and the per-IP login lockout bounds the
	// attempt rate anyway.
	recoveryCodeLen = 10
	// recoveryAlphabet is uppercase with no lookalikes (no I, O, 0, 1),
	// because these get written down and read back by hand.
	recoveryAlphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
)

// GenerateRecoveryCode returns one code in its display form, "XXXXX-XXXXX".
func GenerateRecoveryCode() string {
	b := make([]byte, recoveryCodeLen)
	if _, err := rand.Read(b); err != nil {
		panic(err) // crypto/rand failure is unrecoverable
	}
	out := make([]byte, 0, recoveryCodeLen+1)
	for i, v := range b {
		if i == recoveryCodeLen/2 {
			out = append(out, '-')
		}
		out = append(out, recoveryAlphabet[int(v)%len(recoveryAlphabet)])
	}
	return string(out)
}

// NormalizeRecoveryCode strips the formatting a person types around a code,
// so the dash is a reading aid rather than part of the secret.
func NormalizeRecoveryCode(code string) string {
	return strings.ToUpper(strings.NewReplacer(" ", "", "-", "").Replace(strings.TrimSpace(code)))
}

// recoveryHash is the storage form of a recovery code.
func recoveryHash(code string) string {
	sum := sha256.Sum256([]byte(NormalizeRecoveryCode(code)))
	return hex.EncodeToString(sum[:])
}

func newRecoveryCodes() (raw []string, hashed []string) {
	raw = make([]string, recoveryCodeCount)
	hashed = make([]string, recoveryCodeCount)
	for i := range raw {
		raw[i] = GenerateRecoveryCode()
		hashed[i] = recoveryHash(raw[i])
	}
	return raw, hashed
}

// StartTOTP mints a PENDING secret. Nothing is enabled until ConfirmTOTP, and
// starting again simply replaces the pending secret, so an enrollment
// abandoned halfway costs nothing.
//
// Refusing to restart while a CONFIRMED factor exists is deliberate: the way
// to change authenticators is to disable and re-enrol, which proves
// possession of the old one first.
//
// It returns the bare secret and builds no otpauth:// URI, that being the API
// layer's job: the label carries the server's domain, which the users package
// has no business knowing.
func (m *Manager) StartTOTP(name string) (secret string, err error) {
	secret, err = totp.GenerateSecret()
	if err != nil {
		return "", err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	u, err := m.read(name)
	if err != nil {
		return "", err
	}
	if u.TwoFactorEnabled() {
		return "", ErrTOTPAlreadyOn
	}
	u.TwoFactor = &TwoFactor{Secret: secret}
	if err := m.write(u); err != nil {
		return "", err
	}
	return secret, nil
}

// ConfirmTOTP finishes enrollment and returns the raw recovery codes, the
// only time they exist outside the caller.
func (m *Manager) ConfirmTOTP(name, code string, now time.Time) ([]string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	u, err := m.read(name)
	if err != nil {
		return nil, err
	}
	if u.TwoFactor == nil || u.TwoFactorEnabled() {
		return nil, ErrTOTPNotPending
	}
	step, ok := totp.Verify(u.TwoFactor.Secret, code, now, u.TwoFactor.LastStep)
	if !ok {
		return nil, ErrTOTPInvalid
	}
	raw, hashed := newRecoveryCodes()
	u.TwoFactor.ConfirmedAt = now.UTC().Truncate(time.Second)
	u.TwoFactor.LastStep = step
	u.TwoFactor.RecoveryCodes = hashed
	if err := m.write(u); err != nil {
		return nil, err
	}
	return raw, nil
}

// DisableTOTP clears the factor and its recovery codes. Callers gate it on
// the current password plus a valid code; the ADMIN reset route is the one
// path that does not, and it may not target the caller.
func (m *Manager) DisableTOTP(name string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	u, err := m.read(name)
	if err != nil {
		return err
	}
	if u.TwoFactor == nil {
		return nil // already off; idempotent so a reset is never an error
	}
	u.TwoFactor = nil
	return m.write(u)
}

// ResetRecoveryCodes issues a fresh set and invalidates every old one.
func (m *Manager) ResetRecoveryCodes(name string) ([]string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	u, err := m.read(name)
	if err != nil {
		return nil, err
	}
	if !u.TwoFactorEnabled() {
		return nil, ErrTOTPOff
	}
	raw, hashed := newRecoveryCodes()
	u.TwoFactor.RecoveryCodes = hashed
	if err := m.write(u); err != nil {
		return nil, err
	}
	return raw, nil
}

// checkSecondFactorLocked verifies code against u's factor and MUTATES u to
// record the spend (a bumped LastStep, or a consumed recovery code). The
// caller holds m.mu and must write u.
//
// It exists as a locked helper rather than a public method because every
// consumer needs the check and its spend to land in ONE critical section:
// split in two, two concurrent logins both pass the check before either
// writes, and one recovery code is spent twice.
func checkSecondFactorLocked(u *User, code string, now time.Time) error {
	if !u.TwoFactorEnabled() {
		return nil
	}
	if code == "" {
		return ErrTOTPRequired
	}
	if step, ok := totp.Verify(u.TwoFactor.Secret, code, now, u.TwoFactor.LastStep); ok {
		u.TwoFactor.LastStep = step
		return nil
	}
	want := recoveryHash(code)
	for i, h := range u.TwoFactor.RecoveryCodes {
		if h == want {
			u.TwoFactor.RecoveryCodes = append(
				u.TwoFactor.RecoveryCodes[:i:i], u.TwoFactor.RecoveryCodes[i+1:]...)
			return nil
		}
	}
	return ErrTOTPInvalid
}

// VerifySecondFactor checks a TOTP or recovery code and persists the spend.
// For operations OTHER than login, which folds the same check into its own
// guarded mint.
func (m *Manager) VerifySecondFactor(name, code string, now time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	u, err := m.read(name)
	if err != nil {
		return err
	}
	if !u.TwoFactorEnabled() {
		return nil
	}
	if err := checkSecondFactorLocked(&u, code, now); err != nil {
		return err
	}
	return m.write(u)
}
