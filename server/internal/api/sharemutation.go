package api

import (
	"net/http"

	"golang.org/x/crypto/bcrypt"
)

// The pieces every share-mutating handler needs. createShare, updateShare and
// patchStreamShare each used to carry their own copy, which is how the opens
// rule ended up spelled three times with three different levels of
// completeness.

// linkOpens is the state of the ONE question a share's View link answers: the
// file itself, the file listing, a page in the share, or a gallery. A receive
// link settles it too, its content never being served publicly at all.
//
// Asked of the RESULTING state rather than of what is stored, so one request
// can move a website straight to a gallery.
type linkOpens struct {
	Listing bool
	Entry   bool
	Gallery bool
	// Receive applies at creation only: a share never becomes a receive link
	// afterwards.
	Receive bool
}

// refuse names the pair of answers that cannot both be given, or "" when at
// most one was.
//
// The wording is per PAIR on purpose. "a gallery is not a file listing" tells
// the caller which two of the fields it sent collided; a single "pass one"
// would leave them to work out which.
func (o linkOpens) refuse() string {
	switch {
	case o.Gallery && o.Receive:
		return "a share is a gallery or a receive link, never both"
	case o.Listing && o.Receive:
		return "a receive link has no file listing: its content is never served publicly"
	case o.Entry && o.Receive:
		return "a receive link has no entry page: its content is never served publicly"
	case o.Gallery && o.Entry:
		return "a gallery has no entry page: the gallery is the page"
	case o.Listing && o.Gallery:
		return "a gallery is not a file listing"
	case o.Listing && o.Entry:
		return "a page is not a file listing"
	}
	return ""
}

// refuseOpens writes the 400 and reports whether the handler should stop.
func refuseOpens(w http.ResponseWriter, o linkOpens) bool {
	if msg := o.refuse(); msg != "" {
		writeError(w, http.StatusBadRequest, msg)
		return true
	}
	return false
}

// hashPassword bcrypts a share password, writing the 500 itself. An empty
// password hashes to "" rather than to a hash of nothing: "" is what every
// caller stores to mean "no password".
func hashPassword(w http.ResponseWriter, password string) (string, bool) {
	if password == "" {
		return "", true
	}
	b, err := bcrypt.GenerateFromPassword([]byte(password), bcryptHashCost)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "hashing password")
		return "", false
	}
	return string(b), true
}
