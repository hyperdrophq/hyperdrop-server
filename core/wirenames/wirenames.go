// Package wirenames holds the server's rules for the names it puts on the
// wire (share ids, file slugs, file keys, relative paths), spelled so any
// client judges them as the Linux server does. It mirrors server/internal/shareid,
// and testdata/names.json, which both packages test against, keeps the two equal.
//
// A client calls these on every name a server answers with before the name
// reaches a file path: a name the server would never mint is refused.
package wirenames

import (
	"path"
	"strings"
)

const (
	alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

	idLen      = 16
	shortIDLen = 10
	fileKeyLen = 22

	// MaxNameBytes bounds one segment of a relative path.
	MaxNameBytes = 255
	// MaxRelPathBytes bounds a whole relative path.
	MaxRelPathBytes = 4096
)

func inAlphabet(s string) bool {
	for i := 0; i < len(s); i++ {
		if !strings.ContainsRune(alphabet, rune(s[i])) {
			return false
		}
	}
	return true
}

// ValidID reports whether s is a share id: 16 or 10 base58 characters.
func ValidID(s string) bool {
	return (len(s) == idLen || len(s) == shortIDLen) && inAlphabet(s)
}

// MaxTokenBytes bounds a token.
const MaxTokenBytes = 64

// ValidToken reports whether s is one safe token: 1 to 64 bytes of
// [A-Za-z0-9_-], the first not a dash. Ids, slugs and file keys are judged by
// it on the client, so no name an answer carries holds a separator, a dot or
// a wildcard, and none is read as a flag where an app passes it to the CLI.
func ValidToken(s string) bool {
	if len(s) == 0 || len(s) > MaxTokenBytes || s[0] == '-' {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

// ValidFileKey reports whether s is a file key: 22 base58 characters.
func ValidFileKey(s string) bool {
	return len(s) == fileKeyLen && inAlphabet(s)
}

// ValidSlug reports whether s is a lowercase UUID shape, 8-4-4-4-12.
func ValidSlug(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if i == 8 || i == 13 || i == 18 || i == 23 {
			if c != '-' {
				return false
			}
			continue
		}
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

// ValidRelPath reports whether p is a clean, local, slash-separated relative
// path within the size bounds. It uses package path only, so the verdict is
// the same on every operating system: a path is local when it is not
// absolute and has no ".." segment.
func ValidRelPath(p string) bool {
	if p == "" || p == "." || len(p) > MaxRelPathBytes || strings.ContainsAny(p, "\x00\\") {
		return false
	}
	if p[0] == '/' || path.Clean(p) != p {
		return false
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == ".." || len(seg) > MaxNameBytes {
			return false
		}
	}
	return true
}
