package accountrule

import (
	"fmt"
	"strings"
	"unicode/utf8"

	"hyperdrop/core/signinannounce"
)

// DisplayNameMax is the most characters an account's display name holds.
const DisplayNameMax = 120

// ErrDisplayNameTooLong is the refusal of a name over DisplayNameMax.
var ErrDisplayNameTooLong = fmt.Errorf("a name is at most %d characters", DisplayNameMax)

// CleanDisplayName is the account name an administrator typed as it is
// stored: no control or format character, no line or paragraph separator
// (signinannounce.Printable) and the surrounding spaces trimmed. Quotation
// marks are kept as typed, and nothing is cut. An empty name stays empty;
// one over DisplayNameMax characters after cleaning is ErrDisplayNameTooLong.
func CleanDisplayName(name string) (string, error) {
	name = strings.TrimSpace(signinannounce.Printable(name))
	if utf8.RuneCountInString(name) > DisplayNameMax {
		return "", ErrDisplayNameTooLong
	}
	return name, nil
}
