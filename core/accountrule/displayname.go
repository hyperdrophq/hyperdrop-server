package accountrule

import (
	"fmt"
	"unicode/utf8"
)

// DisplayNameMax is the most characters an account's display name holds.
const DisplayNameMax = 120

// ErrDisplayNameTooLong is the refusal of a name over DisplayNameMax.
var ErrDisplayNameTooLong = fmt.Errorf("a name is at most 120 characters")

// CleanDisplayName is the account name an administrator typed as it is
// stored: OneLine's cleaning (no control or format character, no line or
// paragraph separator, double quotation marks as apostrophes, the
// surrounding spaces trimmed) without its cut. An empty name stays empty;
// one over DisplayNameMax characters after cleaning is ErrDisplayNameTooLong.
func CleanDisplayName(name string) (string, error) {
	name = stripUnsafe(name)
	if utf8.RuneCountInString(name) > DisplayNameMax {
		return "", ErrDisplayNameTooLong
	}
	return name, nil
}
