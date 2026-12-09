package loginnotice

import (
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"strconv"
	"strings"
	"time"
)

// TrustChangesKept is how many trust changes a server remembers.
const TrustChangesKept = 8

// TrustChangeShownFor is how long a trust change stays in the list.
const TrustChangeShownFor = 7 * 24 * time.Hour

// TrustChange is a SAML login's daily metadata read taking up other signing
// certificates or another sign-in address with nobody acting: the login's
// id, whether its certificate set changed (false when only the sign-in
// address did), the TrustDigest of what it holds since, and when.
type TrustChange struct {
	Login        string    `json:"login"`
	Certificates bool      `json:"certificates,omitempty"`
	Digest       string    `json:"digest"`
	At           time.Time `json:"at"`
}

// TrustDigest names a certificate set and sign-in address: 16 hex of a
// SHA-256 over the certificates' fingerprints in sorted order and the
// address, so the same set listed in another order has the same digest.
func TrustDigest(fingerprints []string, ssoURL string) string {
	sum := sha256.Sum256([]byte(strings.Join(slices.Sorted(slices.Values(fingerprints)), "\n") + "\x00" + ssoURL))
	return hex.EncodeToString(sum[:8])
}

// RecordTrustChange appends c to list, drops entries older than
// TrustChangeShownFor and keeps the newest TrustChangesKept, oldest first.
func RecordTrustChange(list []TrustChange, c TrustChange, now time.Time) []TrustChange {
	out := TrustChangesShown(append(append([]TrustChange{}, list...), c), now)
	if len(out) > TrustChangesKept {
		out = out[len(out)-TrustChangesKept:]
	}
	return out
}

// TrustChangesShown is the entries younger than TrustChangeShownFor,
// oldest first.
func TrustChangesShown(list []TrustChange, now time.Time) []TrustChange {
	out := []TrustChange{}
	for _, c := range list {
		if now.Sub(c.At) < TrustChangeShownFor {
			out = append(out, c)
		}
	}
	return out
}

// TrustNotice is the words an administrator is told a trust change in.
type TrustNotice struct {
	Key   string    `json:"key"`
	Title string    `json:"title"`
	Body  string    `json:"body"`
	At    time.Time `json:"at"`
}

// TrustChanged words the trust change c of the login labelled label. Its
// key, trust:<login id>:<digest>:<unix seconds>, is stable per change, so
// each change is told once, and the same set taken up again later is
// another change.
func TrustChanged(c TrustChange, label string) TrustNotice {
	title := label + "'s sign-in certificate changed"
	if !c.Certificates {
		title = label + "'s sign-in address changed"
	}
	return TrustNotice{
		Key:   "trust:" + c.Login + ":" + c.Digest + ":" + strconv.FormatInt(c.At.Unix(), 10),
		Title: title,
		Body:  "HyperDrop took up the change from the provider's metadata. If you didn't expect it, check the login's page in Team Settings.",
		At:    c.At,
	}
}
