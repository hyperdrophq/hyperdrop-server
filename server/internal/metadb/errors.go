package metadb

import (
	"errors"
	"fmt"
	"time"

	"modernc.org/sqlite"
)

// Sentinels. The API maps them to HTTP status codes.
var (
	ErrNotFound           = errors.New("share not found")
	ErrBadRequest         = errors.New("bad request")
	ErrQuota              = errors.New("storage quota exceeded")
	ErrInboxFull          = errors.New("inbox is full")
	ErrConflict           = errors.New("conflict")
	ErrSchemaTooNew       = errors.New("data schema is newer than this server: deploy the current server version")
	ErrSchemaUnknown      = errors.New("data directory holds a database this server did not create: install onto a fresh data directory")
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
	ErrInbox              = errors.New("a Receive Inbox holds no direct file links")
	ErrStepUpRequired     = errors.New("the account is an administrator: the edit needs the caller's own password and code")
)

// ErrAgentsOff is an AI app's connection minted or confirmed while the
// administrator's AI apps switch is off.
var ErrAgentsOff = errors.New("AI apps are turned off on this server")

// ErrSignInOff is a sign-in, token or session mint refused because an
// administrator turned this account's sign-in off.
var ErrSignInOff = errors.New("sign-in is off for this account")

// The refusals of a company login's identities. ErrNoSuchIdentity is a
// subject or an account no identity names; ErrIdentityTaken is a subject
// already bound to an account, or an account already bound to another subject
// of the provider; ErrNoAccess is an account created from a pick that is gone.
var (
	ErrNoSuchIdentity = errors.New("no account is bound to this company login identity")
	ErrIdentityTaken  = errors.New("this company login identity is already bound")
	ErrNoAccess       = errors.New("this person has no access to this server")
)

// ErrNotAssigned is a sign-in refused because the login's directory, pushed
// to the server and active, holds no row for the person that is active and
// in the OK state (pushedAssignedTx). It is an ErrNoAccess.
var ErrNotAssigned = fmt.Errorf("%w: the company's directory does not assign this person", ErrNoAccess)

// ErrSharingPaused is a grant added or widened while sharing with people is
// paused.
var ErrSharingPaused = errors.New("sharing with people is paused")

// The refusals of group management. ErrGroupExists is a name another group
// holds, compared case-folded; ErrBuiltinGroup is a rename, a delete or a
// member's removal of the built-in Everyone group.
var (
	ErrGroupExists  = errors.New("a group with this name already exists")
	ErrBuiltinGroup = errors.New("the Everyone group cannot be renamed, deleted or left")
)

// ErrNotAllowed is an action on a share the caller views but holds no right
// for: a switch they lack, a grant wider than their own, a grant someone
// else added. ErrGrantInbox is a grant asked on a Receive Inbox.
var (
	ErrNotAllowed       = errors.New("not allowed")
	ErrGrantInbox error = &namedError{msg: "A Receive Inbox can't be shared with people.", is: ErrNotAllowed}
)

// ErrEditWithoutAdd is a change of a grant that would leave it Edit without
// Add, which no grant holds.
var ErrEditWithoutAdd error = &namedError{msg: "Edit includes Add.", is: ErrBadRequest}

// ErrDeviceLinkInvalid is a device link that is unknown, expired, burned,
// spent, or claimed a second time: one answer, so a guess learns nothing.
// ErrDeviceLinkWrongNumber is the approval that burned its link.
var (
	ErrDeviceLinkInvalid     = errors.New("this sign-in code is not valid any more")
	ErrDeviceLinkWrongNumber = errors.New("that is not the number the phone shows")
)

// The refusals of a computer's sign-in by phone (MintDesktopSignIn).
// ErrAdminRefused is an administrator's account, which never signs in that
// way; ErrSignInLimit is an approving device that already approved
// DesktopSignInsPerDay sign-ins in the last DesktopSignInWindow;
// ErrTooManyDevices is an account already holding MaxTokensPerAccount
// tokens, since that mint never signs another device out to make room.
var (
	ErrAdminRefused   = errors.New("an administrator's account cannot be signed in by phone")
	ErrSignInLimit    = errors.New("this device has signed in as many computers as it may today")
	ErrTooManyDevices = errors.New("this account is signed in on as many devices as it may be")
)

// notFound is ErrNotFound naming what is missing, so the message a route
// relays says which: "file a/b.txt not found".
func notFound(what string) error { return &namedError{msg: what + " not found", is: ErrNotFound} }

// PathTaken is ErrPathTaken naming the path that is taken, for a caller
// that decides the refusal before the write.
func PathTaken(p string) error { return pathTaken(p) }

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
	SchemaVersion       = 1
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

// sqliteCode answers the extended result code SQLite failed err with, or 0
// when err did not come from SQLite. The primary code is its low byte.
func sqliteCode(err error) int {
	var e *sqlite.Error
	if errors.As(err, &e) {
		return e.Code()
	}
	return 0
}

// InboxMaxFiles bounds the files a Receive Inbox holds, whatever its own
// maxFiles: a zero-byte file passes every byte bound, and strangers must not
// grow one share's rows without limit. It is the manifest's file cap. A
// variable so a test can lower it.
var InboxMaxFiles = 10000

// InboxFileCap is the file count an inbox with the given maxFiles accepts:
// its own cap when it set one below InboxMaxFiles, InboxMaxFiles otherwise.
func InboxFileCap(maxFiles int) int {
	if maxFiles <= 0 || maxFiles > InboxMaxFiles {
		return InboxMaxFiles
	}
	return maxFiles
}
