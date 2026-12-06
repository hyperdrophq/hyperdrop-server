package apibase

import (
	"errors"
	"fmt"
)

var (
	ErrRedirectRefused = errors.New("the server redirected a request that cannot be safely followed")
	ErrUnauthorized    = errors.New("the server rejected the token — re-run setup or set the server up in the app")
	ErrQuotaExceeded   = errors.New("not enough storage on the server (disk reserve)")
	// ErrInvalidBaseURL wraps New's rejection of an unparseable base URL so
	// callers can tell a bad URL apart from an unconfigured client.
	ErrInvalidBaseURL = errors.New("invalid base URL")
	// ErrNeedsHTTPS wraps New's refusal of a plain http base URL whose host
	// is not this machine: a password, a token or a file would cross the
	// network unencrypted.
	ErrNeedsHTTPS = errors.New("use the server's https:// address; plain http is refused")
	// ErrBadCredentials: login refused the username/password combination.
	ErrBadCredentials = errors.New("invalid username or password")
	// ErrLockedOut: too many failed logins from this address.
	ErrLockedOut = errors.New("too many failed logins from your address — try again later")
	// ErrTOTPRequired: the password was right and the account has a second
	// factor. Distinct from ErrBadCredentials because the caller's response is
	// completely different: ask for a code and retry, rather than report a
	// failed login.
	ErrTOTPRequired = errors.New("this account needs an authenticator code")
	// ErrTOTPInvalid: the code was wrong, already used, or not a recovery code.
	ErrTOTPInvalid = errors.New("that authenticator code is wrong or already used")
)

// HTTPError is an answer outside 2xx: its status, and the server's words
// and code when it sent them.
type HTTPError struct {
	Status  int
	Message string
	// Code is the server's machine-readable error code when it sent one
	// (e.g. "quota", "rate-limited"). The CLI forwards it verbatim and the
	// app turns it into a sentence (ServerErrorText). Go branches only on the
	// few codes that map to a sentinel (TOTPErr) or a named predicate.
	Code       string
	RetryAfter int64
	// Body is the raw response body, for the few refusals that carry more
	// than a code and a sentence.
	Body []byte
	// Genuine marks a response that carried a hyperdrop JSON error body.
	// A 4xx WITHOUT one likely came from something else answering in the
	// server's place (captive portal, wrong box after a network switch) and
	// is treated as transient rather than a server verdict.
	Genuine bool
	// sentinel is the classic error this one ALSO is, so a coded response can
	// keep its code without breaking the errors.Is checks written against the
	// bare sentinel. A 401 keeps its code this way, so "totp-required" stays
	// distinguishable from a rejected token, though the caller's response to
	// the two is completely different.
	sentinel error
}

func (e *HTTPError) Error() string {
	if e.Message != "" {
		return fmt.Sprintf("server error (%d): %s", e.Status, e.Message)
	}
	return fmt.Sprintf("server error (%d)", e.Status)
}

func (e *HTTPError) Unwrap() error { return e.sentinel }

// BadServerAnswerError: an answer named something no honest server mints (an
// id, slug, file key or path the server's own rules refuse). The whole call
// fails so no app reads the name.
type BadServerAnswerError struct {
	Field string
	Value string
}

func (e *BadServerAnswerError) Error() string {
	return fmt.Sprintf("the server answered with a bad %s (%q)", e.Field, e.Value)
}

// Code is the machine-readable code of the refusal.
func (e *BadServerAnswerError) Code() string { return "bad-server-answer" }
