package metadb

import (
	"errors"
	"fmt"
	"time"
)

// Sentinels. The API maps them to HTTP status codes.
var (
	ErrNotFound           = errors.New("drop not found")
	ErrBadRequest         = errors.New("bad request")
	ErrQuota              = errors.New("storage quota exceeded")
	ErrDropTooBig         = errors.New("drop exceeds the per-drop size limit")
	ErrCatchFull          = errors.New("catch is full")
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
	ErrNotASource         = errors.New("not one of this drop's sources")
	ErrLinkedFilterTooBig = errors.New("the linked filter would hold too many paths")
	ErrTextDrop           = errors.New("a text drop is one text file: it opens as that file and holds nothing else")
)

const (
	SchemaVersion       = 5
	RoleAdmin           = "admin"
	RoleUser            = "user"
	DefaultAdminName    = "admin"
	MaxFolders          = 1000
	MaxFilterPaths      = 20000
	ChangesRetention    = 30 * 24 * time.Hour
	lastUsedGranularity = time.Hour
)

// MaxVisitorsPerDrop bounds the visitors rows one drop accumulates; past it a
// new token writes nothing. A variable so a test can lower it.
var MaxVisitorsPerDrop = 100000
