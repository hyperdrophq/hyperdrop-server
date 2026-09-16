package api

import (
	"fmt"
	"strings"
	"unicode/utf8"
)

// maxDropNameLen bounds a drop name. It is a FOLDER NAME in the client's
// Finder mount and a title on the public /drop page, so it is not free text.
//
// This duplicates core/dropname.Clean deliberately: core/ and server/ are
// separate Go modules and the server must not trust a client to have
// validated. The two carry the same number and the same three refusals;
// change one and change the other.
const maxDropNameLen = 120

func cleanDropName(name string) (string, error) {
	trimmed := strings.TrimSpace(name)
	if trimmed == "" {
		return "", fmt.Errorf("a drop name cannot be empty")
	}
	if utf8.RuneCountInString(trimmed) > maxDropNameLen {
		return "", fmt.Errorf("a drop name is at most %d characters", maxDropNameLen)
	}
	if strings.ContainsRune(trimmed, '/') {
		return "", fmt.Errorf("a drop name cannot contain /")
	}
	for _, r := range trimmed {
		if r < 0x20 || r == 0x7f {
			return "", fmt.Errorf("a drop name cannot contain control characters")
		}
	}
	return trimmed, nil
}
