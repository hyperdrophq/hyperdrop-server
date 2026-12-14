// Package accountrule holds the account rules the setup tools and the apps
// share with the server: what a username and a chosen password may be, and
// how a server's word and a company login are named in a sentence, and the
// words of the audit log switch. It does no I/O.
package accountrule

import (
	"fmt"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

	"hyperdrop/core/signinannounce"
)

var usernameRe = regexp.MustCompile(`^[a-z0-9._-]{3,32}$`)

// ValidUsername is the server's account-name rule, 3-32 of lowercase a-z,
// 0-9, dot, dash and underscore.
func ValidUsername(name string) bool { return usernameRe.MatchString(name) }

// UsernameRule words the rule for an error message or a form's field.
const UsernameRule = "a username is 3-32 characters of a-z, 0-9, dot, dash or underscore"

// MinPasswordBytes and MaxPasswordBytes are the server's bounds on a
// password a person chooses (server metadb's, which bcrypt sets at the top).
const (
	MinPasswordBytes = 8
	MaxPasswordBytes = 72
)

// ChosenPasswordRefusal is the server's refusal of a chosen password outside
// its bounds, as its code and a sentence to show as it is, or two empty
// strings for one inside them. Checked before a request is sent, it keeps a form the server would
// refuse from reaching the step-up question first. The server's list of
// common passwords is its own, and stays the server's answer.
func ChosenPasswordRefusal(pw string) (code, sentence string) {
	switch {
	case len(pw) < MinPasswordBytes:
		return "password-too-short", fmt.Sprintf("A password needs at least %d characters.", MinPasswordBytes)
	case len(pw) > MaxPasswordBytes:
		return "password-too-long", fmt.Sprintf("A password can be at most %d bytes long.", MaxPasswordBytes)
	}
	return "", ""
}

// OneLineMax is the most characters OneLine keeps.
const OneLineMax = 60

// OneLine is a server's word (a login's label, id, name or kind) as one line
// of a terminal or a button, so no control or format character a server
// sends reaches the screen: its double quotation marks turned into apostrophes
// (signinannounce.SafeLabel), every control character, format character
// (Unicode Cf: bidirectional controls, zero-width characters), line
// separator and paragraph separator dropped, the spaces around it trimmed, and at most
// OneLineMax characters, a longer one cut on a character and
// ended with an ellipsis.
func OneLine(label string) string {
	label = stripUnsafe(label)
	if utf8.RuneCountInString(label) <= OneLineMax {
		return label
	}
	runes := []rune(label)
	return strings.TrimSpace(string(runes[:OneLineMax-1])) + "…"
}

// stripUnsafe is OneLine's cleaning without its cut: double quotation marks
// turned into apostrophes, control, format, line-separator and
// paragraph-separator characters dropped, the surrounding spaces trimmed.
func stripUnsafe(s string) string {
	return strings.TrimSpace(strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp) {
			return -1
		}
		return r
	}, signinannounce.SafeLabel(s)))
}

// CompanyLoginName names the company login an account signs in with in a
// sentence: "Slack" for a login of kind slack, else the login's own label,
// else "a company login". kind is an open string, so a kind this client
// does not know reads by its label and never as Slack.
func CompanyLoginName(kind, label string) string {
	switch {
	case kind == "slack":
		return "Slack"
	case strings.TrimSpace(label) != "":
		return strings.TrimSpace(label)
	}
	return "a company login"
}

// PasswordlessSentence is what `passwd`, `2fa` and the MCP server's
// change_password answer, code provider-bound, before asking for anything,
// for an account that holds no HyperDrop password: it signs in with login
// (CompanyLoginName). twoFactor adds who looks after its second factor.
func PasswordlessSentence(login string, twoFactor bool) string {
	s := "This account signs in with " + login + " and has no HyperDrop password."
	if twoFactor {
		first, size := utf8.DecodeRuneInString(login)
		s += " " + string(unicode.ToUpper(first)) + login[size:] + " looks after its two-factor."
	}
	return s
}

// The audit log switch's label and the sentence every client confirms
// turning it on with.
const (
	AuditTitle   = "Audit log"
	AuditConfirm = "The audit log records who opens each share, including visitors' IP addresses."
)
