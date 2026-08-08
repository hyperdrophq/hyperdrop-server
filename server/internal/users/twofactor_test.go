package users

import (
	"errors"
	"sync"
	"testing"
	"time"

	"hyperdrop/server/internal/totp"
)

// enrol takes a fresh user all the way through enrollment and returns the
// secret and the recovery codes.
func enrol(t *testing.T, m *Manager, name string) (secret string, codes []string) {
	t.Helper()
	secret, err := m.StartTOTP(name)
	if err != nil {
		t.Fatal(err)
	}
	code, err := totp.Code(secret, totp.StepAt(time.Now()))
	if err != nil {
		t.Fatal(err)
	}
	codes, err = m.ConfirmTOTP(name, code, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	return secret, codes
}

func newUser(t *testing.T, name string) (*Manager, User) {
	t.Helper()
	m, err := Load(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.Create(name, name+"-pw", RoleUser, Settings{}); err != nil {
		t.Fatal(err)
	}
	u, err := m.Authenticate(name, name+"-pw")
	if err != nil {
		t.Fatal(err)
	}
	return m, u
}

// The check and its spend have to land in ONE critical section. Split in two,
// both callers pass the check before either writes, and a single recovery
// code mints two device tokens.
func TestTwoConcurrentLoginsCannotSpendOneRecoveryCode(t *testing.T) {
	m, u := newUser(t, "alice")
	_, codes := enrol(t, m, "alice")

	const racers = 8
	var (
		wg      sync.WaitGroup
		mu      sync.Mutex
		granted int
	)
	start := make(chan struct{})
	for range racers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			if _, err := m.MintTokenIfPasswordIs("alice", "race", u.PasswordHash, codes[0], time.Now()); err == nil {
				mu.Lock()
				granted++
				mu.Unlock()
			}
		}()
	}
	close(start)
	wg.Wait()
	if granted != 1 {
		t.Fatalf("%d of %d concurrent logins spent one recovery code, want exactly 1", granted, racers)
	}
	after, err := m.Get("alice")
	if err != nil {
		t.Fatal(err)
	}
	if left := after.RecoveryCodesLeft(); left != len(codes)-1 {
		t.Fatalf("codes left = %d, want %d", left, len(codes)-1)
	}
}

// The same argument for the TOTP step: two logins inside one 30 s window
// cannot both use the same code.
func TestTwoConcurrentLoginsCannotSpendOneTOTPCode(t *testing.T) {
	m, u := newUser(t, "alice")
	secret, _ := enrol(t, m, "alice")
	// The step the enrollment spent is behind us; use the next one.
	code, err := totp.Code(secret, totp.StepAt(time.Now())+1)
	if err != nil {
		t.Fatal(err)
	}

	const racers = 8
	var (
		wg      sync.WaitGroup
		mu      sync.Mutex
		granted int
	)
	start := make(chan struct{})
	for range racers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			if _, err := m.MintTokenIfPasswordIs("alice", "race", u.PasswordHash, code, time.Now()); err == nil {
				mu.Lock()
				granted++
				mu.Unlock()
			}
		}()
	}
	close(start)
	wg.Wait()
	if granted != 1 {
		t.Fatalf("%d of %d concurrent logins used one code, want exactly 1", granted, racers)
	}
}

func TestAnAccountWithoutTwoFactorNeedsNoCode(t *testing.T) {
	m, u := newUser(t, "alice")
	if _, err := m.MintTokenIfPasswordIs("alice", "laptop", u.PasswordHash, "", time.Now()); err != nil {
		t.Fatalf("login without 2FA = %v, want success", err)
	}
}

func TestAConfirmedFactorDemandsACode(t *testing.T) {
	m, u := newUser(t, "alice")
	enrol(t, m, "alice")
	_, err := m.MintTokenIfPasswordIs("alice", "laptop", u.PasswordHash, "", time.Now())
	if !errors.Is(err, ErrTOTPRequired) {
		t.Fatalf("no code = %v, want ErrTOTPRequired", err)
	}
	_, err = m.MintTokenIfPasswordIs("alice", "laptop", u.PasswordHash, "000000", time.Now())
	if !errors.Is(err, ErrTOTPInvalid) {
		t.Fatalf("wrong code = %v, want ErrTOTPInvalid", err)
	}
}

// A password change revokes tokens; it must NOT quietly turn the second
// factor off, which would leave the account weaker than before the change.
func TestChangingThePasswordKeepsTheSecondFactor(t *testing.T) {
	m, _ := newUser(t, "alice")
	enrol(t, m, "alice")
	if err := m.SetPassword("alice", "new-pass"); err != nil {
		t.Fatal(err)
	}
	u, err := m.Get("alice")
	if err != nil {
		t.Fatal(err)
	}
	if !u.TwoFactorEnabled() {
		t.Fatal("the second factor was lost with the password change")
	}
}

// Enrolling again while one is confirmed would silently invalidate the
// authenticator the user still has, with no proof they hold it.
func TestEnrollingAgainWhileEnabledIsRefused(t *testing.T) {
	m, _ := newUser(t, "alice")
	enrol(t, m, "alice")
	if _, err := m.StartTOTP("alice"); !errors.Is(err, ErrTOTPAlreadyOn) {
		t.Fatalf("second enrollment = %v, want ErrTOTPAlreadyOn", err)
	}
}

// An admin reset lands on accounts that may have no factor at all, so it must
// not report failure for doing nothing.
func TestDisableIsIdempotent(t *testing.T) {
	m, _ := newUser(t, "alice")
	if err := m.DisableTOTP("alice"); err != nil {
		t.Fatalf("disable with nothing enabled = %v, want nil", err)
	}
	enrol(t, m, "alice")
	if err := m.DisableTOTP("alice"); err != nil {
		t.Fatal(err)
	}
	if err := m.DisableTOTP("alice"); err != nil {
		t.Fatalf("second disable = %v, want nil", err)
	}
	u, err := m.Get("alice")
	if err != nil {
		t.Fatal(err)
	}
	if u.TwoFactorEnabled() || u.TwoFactor != nil {
		t.Fatal("disable left state behind")
	}
}

// The stored form is a hash, never the code: a leaked user file must not hand
// over a working set of recovery codes.
func TestRecoveryCodesAreStoredHashedOnly(t *testing.T) {
	m, _ := newUser(t, "alice")
	_, codes := enrol(t, m, "alice")
	u, err := m.Get("alice")
	if err != nil {
		t.Fatal(err)
	}
	for _, raw := range codes {
		for _, stored := range u.TwoFactor.RecoveryCodes {
			if stored == raw || stored == NormalizeRecoveryCode(raw) {
				t.Fatalf("recovery code %q is stored in the clear", raw)
			}
		}
	}
	if len(u.TwoFactor.RecoveryCodes) != len(codes) {
		t.Fatalf("stored %d hashes for %d codes", len(u.TwoFactor.RecoveryCodes), len(codes))
	}
}
