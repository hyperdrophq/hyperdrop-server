package apibase

import (
	"encoding/json"
	"errors"
)

const RoleAdmin = "admin"

// StepUp is the CALLER's own proof of identity. The server requires it on
// every edit that hands out an admin identity (creating an admin, promoting
// an account to admin, setting an admin's password, and clearing an admin's
// second factor) and on adopting a domain. Sent without it, such a request
// is refused 403 step-up-required (IsStepUpRequired), the one answer of
// every route that needs the caller's password, and nothing changes. The
// server's settings changes take it too: its domain, its free name (set,
// replaced or cleared), automatic updates, the web client, desktop sign-in
// and a web bundle's install. A server of contract 1.5 or newer requires it
// on each of them (clearing a free name only when it is the one the server
// serves) and refuses the change without it 403 step-up-required; an older
// server checks it only when it is sent and otherwise applies the change on
// the bearer alone. Either server verifies one that is sent: a wrong
// password is 401 wrong-password, a wrong code ErrTOTPInvalid. An empty
// StepUp sends nothing. The "require two-factor for every account" switch
// takes it too: only a server of contract 1.5 or newer has that switch, and
// it refuses the change without it.
type StepUp struct {
	CurrentPassword string `json:"currentPassword,omitempty"`
	TOTP            string `json:"totp,omitempty"`
}

// Empty reports whether the StepUp carries no password and no code.
func (s StepUp) Empty() bool { return s.CurrentPassword == "" && s.TOTP == "" }

// CodeAlone reports whether the StepUp carries the code and no password, the
// step-up a server of contract 1.12 or newer takes from an account with a
// second factor (StepUpAsksCode) and an older server refuses 403
// step-up-required.
func (s StepUp) CodeAlone() bool { return s.CurrentPassword == "" && s.TOTP != "" }

// What a step-up asks, as a server of contract 1.12 or newer names it in the
// "stepUp" field of its 403 step-up-required and the CLI forwards it on its
// own refusal.
const (
	// StepUpAsksCode is the second-factor code alone (a recovery code too).
	StepUpAsksCode = "code"
	// StepUpAsksPassword is the caller's own password alone: an account with
	// no second factor.
	StepUpAsksPassword = "password"
	// StepUpAsksPasswordAndCode is the password and the code: an account with
	// a second factor on a server older than 1.12, or the changes of what the
	// password and the factor themselves guard.
	StepUpAsksPasswordAndCode = "password-and-code"
)

// StepUpAskOf is the "stepUp" field of a 403 step-up-required refusal err
// carries, "" when it carries none (a server older than 1.12, or another
// refusal).
func StepUpAskOf(err error) string {
	var he *HTTPError
	if !errors.As(err, &he) || he.Code != "step-up-required" || len(he.Body) == 0 {
		return ""
	}
	var body struct {
		StepUp string `json:"stepUp"`
	}
	if json.Unmarshal(he.Body, &body) != nil {
		return ""
	}
	switch body.StepUp {
	case StepUpAsksCode, StepUpAsksPassword, StepUpAsksPasswordAndCode:
		return body.StepUp
	}
	return ""
}

// With adds the StepUp's fields to body when it is not empty.
func (s StepUp) With(body map[string]any) map[string]any {
	if s.CurrentPassword != "" {
		body["currentPassword"] = s.CurrentPassword
	}
	if s.TOTP != "" {
		body["totp"] = s.TOTP
	}
	return body
}
