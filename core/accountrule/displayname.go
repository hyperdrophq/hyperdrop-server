package accountrule

import (
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"

	"hyperdrop/core/signinannounce"
)

// DisplayNameMax is the most characters an account's display name holds.
const DisplayNameMax = 120

// ErrDisplayNameTooLong is the refusal of a name over DisplayNameMax.
var ErrDisplayNameTooLong = fmt.Errorf("a name is at most %d characters", DisplayNameMax)

// CleanDisplayName is the account name an administrator typed as it is
// stored: every white space character (unicode.IsSpace: a tab, a line
// break, a no-break or typographic space) becomes an ASCII space, then every
// control or format character and line or paragraph separator left goes
// (signinannounce.Printable), each run of spaces becomes one and the
// surrounding spaces are trimmed. Quotation marks are kept as typed, and
// nothing is cut. An empty name stays empty; one over DisplayNameMax
// characters after cleaning is ErrDisplayNameTooLong.
func CleanDisplayName(name string) (string, error) {
	name = strings.Map(func(r rune) rune {
		if unicode.IsSpace(r) {
			return ' '
		}
		return r
	}, name)
	name = strings.Join(strings.Fields(signinannounce.Printable(name)), " ")
	if utf8.RuneCountInString(name) > DisplayNameMax {
		return "", ErrDisplayNameTooLong
	}
	return name, nil
}
