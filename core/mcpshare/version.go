package mcpshare

import (
	"errors"
	"regexp"
)

// The arguments of a tool that replaces a whole file or note.
const (
	// BaseSHA256 describes base_sha256, the version a whole replacement was
	// made from.
	BaseSHA256 = "The sha256 of the version you read. The change is refused if the file holds another by then"
	// Overwrite describes overwrite, which replaces with no such check.
	Overwrite = "Instead of base_sha256: replace whatever is there, unread. Only when the user asked for that, since a change someone made meanwhile is lost"
)

var (
	errNoVersion = errors.New("read the file first and send the sha256 you were given as base_sha256, so a change someone made since is not lost. " +
		"If the user wants whatever is there replaced unread, send overwrite:true instead. Nothing was replaced")
	errBothVersions = errors.New("send base_sha256 or overwrite:true, not both. Nothing was replaced")
	errBadVersion   = errors.New("base_sha256 is the sha256 a read answered, 64 lowercase hexadecimal digits. Nothing was replaced")
	sha256Pattern   = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// ErrStale refuses a replacement of a file that is no longer the version it
// was made from.
var ErrStale = errors.New("the file changed since you read it, and nothing was replaced: read it again and make your change to what it holds now")

// ReplacedVersion is the version a whole replacement is held to, by its
// base_sha256 (nil when left out) and overwrite arguments: "" for a call told
// to overwrite. One that says neither is refused, since it would silently
// take back a change its caller never saw, and so is a base that is no hash.
func ReplacedVersion(base *string, overwrite bool) (string, error) {
	switch {
	case base == nil && overwrite:
		return "", nil
	case base == nil:
		return "", errNoVersion
	case overwrite:
		return "", errBothVersions
	case !sha256Pattern.MatchString(*base):
		return "", errBadVersion
	}
	return *base, nil
}
