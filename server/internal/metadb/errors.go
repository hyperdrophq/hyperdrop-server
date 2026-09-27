package metadb

import (
	"errors"
	"fmt"
	"time"
)

// Sentinels. The API maps them to HTTP status codes.
var (
	ErrNotFound           = errors.New("share not found")
	ErrBadRequest         = errors.New("bad request")
	ErrQuota              = errors.New("storage quota exceeded")
	ErrInboxFull          = errors.New("inbox is full")
	ErrConflict           = errors.New("conflict")
	ErrSchemaTooNew       = errors.New("data schema is newer than this server: deploy the current server version")
	ErrSchemaTooOld       = errors.New("data schema predates this server and has no upgrade step: install onto a fresh data directory")
	ErrOldVolume          = errors.New("this data directory was written by an older major version of the server: stop the service, move the directory aside and install this version into a fresh one")
	ErrUserNotFound       = errors.New("user not found")
	ErrExists             = errors.New("user already exists")
	ErrBadName            = errors.New("invalid username: use 3-32 of a-z, 0-9, dot, dash, underscore")
	ErrBadCredentials     = errors.New("invalid username or password")
	ErrInactive           = errors.New("account is disabled or expired")
	ErrTOTPRequired       = errors.New("two-factor code required")
	ErrTOTPInvalid        = errors.New("invalid two-factor code")
	ErrTOTPNotPending     = errors.New("no two-factor enrollment in progress")
	ErrTOTPOff            = errors.New("two-factor authentication is not enabled")
	ErrTOTPAlreadyOn      = errors.New("two-factor authentication is already enabled")
	ErrTooManyFolders     = fmt.Errorf("%w: too many folders", ErrBadRequest)
	ErrFolderNotEmpty     = errors.New("folder not empty")
	ErrIntoItself         = fmt.Errorf("%w: a folder cannot move into itself", ErrBadRequest)
	ErrPathTaken          = fmt.Errorf("%w: path taken", ErrBadRequest)
	ErrMovePending        = fmt.Errorf("%w: file still uploading", ErrBadRequest)
	ErrNotASource         = errors.New("not one of this share's sources")
	ErrLinkedFilterTooBig = errors.New("the linked filter would hold too many paths")
	ErrTextShare          = errors.New("a text share is one text file: it opens as that file and holds nothing else")
)

// notFound is ErrNotFound naming what is missing, so the message a route
// relays says which: "file a/b.txt not found".
func notFound(what string) error { return &namedError{msg: what + " not found", is: ErrNotFound} }

// pathTaken is ErrPathTaken naming the path that is taken.
func pathTaken(p string) error {
	return &namedError{msg: "a file or folder already stands at " + p, is: ErrPathTaken}
}

// namedError is a sentinel with a message of its own: errors.Is sees the
// sentinel, and Error reads as a sentence about the one path.
type namedError struct {
	msg string
	is  error
}

func (e *namedError) Error() string { return e.msg }
func (e *namedError) Unwrap() error { return e.is }

const (
	SchemaVersion       = 7
	RoleAdmin           = "admin"
	RoleUser            = "user"
	DefaultAdminName    = "admin"
	MaxFolders          = 1000
	MaxFilterPaths      = 20000
	ChangesRetention    = 30 * 24 * time.Hour
	lastUsedGranularity = time.Hour
)

// MaxVisitorsPerShare bounds the visitors rows one share accumulates; past it a
// new token writes nothing. A variable so a test can lower it.
var MaxVisitorsPerShare = 100000
