// Package auditlog is the server's audit log: who signed in, who changed
// what, and who opened or downloaded which file, kept in <data>/audit.db, a
// SQLite file of its own. An entry is appended and never edited or deleted
// singly; entries leave only by age (Store.Prune). An entry's detail is one
// of this package's structs, so nothing a request carries is stored
// wholesale.
package auditlog

import (
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"hyperdrop/server/internal/shareid"
)

// FileName is the audit log's file in the data directory.
const FileName = "audit.db"

// AgentMax is the most bytes of a User-Agent an entry keeps.
const AgentMax = 200

// GroupSyncedNamesMax is the most group names a GroupSynced detail keeps.
const GroupSyncedNamesMax = 50

// VisitsCountedSharesMax is the most shares a VisitsCounted detail names,
// the most a /48 writes entries for in an hour (6,000 first and 2,000 new
// shares past them); the reads of the others are kept as Unlisted.
const VisitsCountedSharesMax = 8_000

// Who an entry names (Entry.ActorKind).
const (
	KindUser      = "user"      // an account, by name
	KindVisitor   = "visitor"   // someone with a public link, by address and visitor hash
	KindOperator  = "operator"  // a command run on the box
	KindSystem    = "system"    // the server itself
	KindDirectory = "directory" // the company login's directory
)

// How the actor was known (Entry.Via).
const (
	ViaToken      = "token"       // a device's bearer token
	ViaWebSession = "web-session" // the web client's session cookie
	ViaAIApp      = "ai-app"      // an AI app's connection at the MCP endpoint
	ViaTicket     = "ticket"      // a web-issued download ticket
	ViaGrant      = "grant"       // a named person's access cookie
	ViaLink       = "link"        // a public link
	ViaFileLink   = "file-link"   // a file link
	ViaInbox      = "inbox"       // a Receive Inbox's upload page
	ViaSetupLink  = "setup-link"  // the company login's paste link
	ViaSCIM       = "scim"        // the company login's SCIM endpoint
	ViaCLI        = "cli"         // an operator command on the box
)

// Sign-in and account security.
const (
	ActSignIn           = "sign-in"
	ActSignInRefused    = "sign-in-refused"
	ActStepUpRefused    = "step-up-refused"
	ActSignOut          = "sign-out"
	ActDeviceRevoked    = "device-revoked"
	ActPasswordChanged  = "password-changed"
	ActPasswordReset    = "password-reset"
	ActTwoFactorOn      = "two-factor-on"
	ActTwoFactorOff     = "two-factor-off"
	ActTwoFactorReset   = "two-factor-reset"
	ActRecoveryCodeUsed = "recovery-code-used"
	ActElevation        = "elevation"
	// ActTwoFactorReplaced is an account's own authenticator replaced by a
	// new one, the factor staying on throughout.
	ActTwoFactorReplaced = "two-factor-replaced"
	// ActRecoveryCodesRenewed is an account's own recovery codes issued
	// afresh, every earlier one void.
	ActRecoveryCodesRenewed = "recovery-codes-renewed"
	// ActAuditGap is the writer's record of a time it was not recording:
	// entries dropped, flushes failed, or the server not running.
	ActAuditGap = "audit-gap"
)

// Administration.
const (
	ActUserCreated        = "user-created"
	ActUserEdited         = "user-edited"
	ActUserDeleted        = "user-deleted"
	ActRoleChanged        = "role-changed"
	ActSignInOff          = "sign-in-off"
	ActSignInOn           = "sign-in-on"
	ActGroupCreated       = "group-created"
	ActGroupRenamed       = "group-renamed"
	ActGroupDeleted       = "group-deleted"
	ActGroupMemberAdded   = "group-member-added"
	ActGroupMemberRemoved = "group-member-removed"
	ActGroupFollows       = "group-follows"
	ActLoginCreated       = "login-created"
	// ActLoginCredentials is credentials pasted into a login's pending slot,
	// by an admin or through the paste link (Via ViaSetupLink).
	ActLoginCredentials   = "login-credentials"
	ActLoginEnabled       = "login-enabled"
	ActLoginDisabled      = "login-disabled"
	ActLoginDeleted       = "login-deleted"
	ActLoginSetting       = "login-setting"
	ActIdentityLinked     = "identity-linked"
	ActIdentityUnlinked   = "identity-unlinked"
	ActSettingChanged     = "setting-changed"
	ActSharingPaused      = "sharing-paused"
	ActSharingResumed     = "sharing-resumed"
	ActDomainChanged      = "domain-changed"
	ActServerUpdated      = "server-updated"
	ActSourceRootsChanged = "source-roots-changed"
	ActAuditOn            = "audit-on"
	ActAuditOff           = "audit-off"
	ActAuditRetention     = "audit-retention"
	ActAuditExported      = "audit-exported"
	// ActLoginCredentialsAdopted is proven credentials going live after the
	// test sign-in.
	ActLoginCredentialsAdopted = "login-credentials-adopted"
	// ActLoginCredentialsDiscarded is pending credentials discarded, or the
	// live ones cleared.
	ActLoginCredentialsDiscarded = "login-credentials-discarded"
	// ActLoginTested is a test sign-in; Result is its refusal code when it
	// failed.
	ActLoginTested = "login-tested"
	// ActLoginSetupLink is a paste link minted. The link is never recorded.
	ActLoginSetupLink    = "login-setup-link"
	ActLoginPickAdded    = "login-pick-added"
	ActLoginPickRemoved  = "login-pick-removed"
	ActLoginPickMessaged = "login-pick-messaged"
	// ActLoginUnlocked and ActLoginLocked are the operator storing and
	// forgetting the unlock code.
	ActLoginUnlocked = "login-unlocked"
	ActLoginLocked   = "login-locked"
	// ActSCIMTokenMinted and ActSCIMTokenRevoked are a company login's SCIM
	// token minted (replacing any) and revoked, by an administrator or by
	// the login's credentials being cleared. Neither the token, its hash
	// nor its prefix is ever recorded.
	ActSCIMTokenMinted  = "scim-token-minted"
	ActSCIMTokenRevoked = "scim-token-revoked"
	// ActCompanySignOutAll is the operator signing out every company
	// account.
	ActCompanySignOutAll = "company-sign-out-all"
)

// The company login's directory.
const (
	ActMemberLeft         = "member-left"
	ActMemberReturned     = "member-returned"
	ActAccountProvisioned = "account-provisioned"
	ActGroupSynced        = "group-synced"
)

// Shares.
const (
	ActShareCreated    = "share-created"
	ActShareDeleted    = "share-deleted"
	ActShareRenamed    = "share-renamed"
	ActLinksOn         = "links-on"
	ActLinksOff        = "links-off"
	ActPasswordSet     = "password-set"
	ActPasswordCleared = "password-cleared"
	ActExpirySet       = "expiry-set"
	ActOpensChanged    = "opens-changed"
	ActFileAdded       = "file-added"
	ActFileReplaced    = "file-replaced"
	ActFileRemoved     = "file-removed"
	ActFileMoved       = "file-moved"
	ActOwnerChanged    = "owner-changed"
	ActGrantAdded      = "grant-added"
	ActGrantChanged    = "grant-changed"
	ActGrantRemoved    = "grant-removed"
	ActFileLinkMinted  = "file-link-minted"
	ActFileLinkRevoked = "file-link-revoked"
	ActInboxCreated    = "inbox-created"
	ActInboxClosed     = "inbox-closed"
	ActInboxReopened   = "inbox-reopened"
	ActShareDuplicated = "share-duplicated"
	ActSourceAdded     = "source-added"
	ActSourceRemoved   = "source-removed"
	// ActLinkedHidden and ActLinkedShown are an entry of a linked share's
	// source hidden from the share, or shown again; Detail names the path.
	ActLinkedHidden = "linked-hidden"
	ActLinkedShown  = "linked-shown"
)

// Access: bytes of a share that left the server, and a share's password
// form.
const (
	ActShareOpened    = "share-opened"
	ActFileViewed     = "file-viewed"
	ActFileDownloaded = "file-downloaded"
	ActZipDownloaded  = "zip-downloaded"
	ActPasswordPassed = "password-passed"
	ActPasswordWrong  = "password-wrong"
	ActInboxUpload    = "inbox-upload"
	ActLiveRelayed    = "live-relayed"
	// ActVisitsCounted is the visitors' reads one address made past its
	// hourly cap, counted rather than written one by one (VisitsCounted).
	ActVisitsCounted = "visits-counted"
)

// The action groups, as Filter.Group names them.
const (
	GroupSecurity  = "security"
	GroupAdmin     = "admin"
	GroupDirectory = "directory"
	GroupShare     = "share"
	GroupAccess    = "access"
)

// groupActions is every action, by its group.
var groupActions = map[string][]string{
	GroupSecurity: {
		ActSignIn, ActSignInRefused, ActStepUpRefused, ActSignOut, ActDeviceRevoked,
		ActPasswordChanged, ActPasswordReset, ActTwoFactorOn, ActTwoFactorOff, ActTwoFactorReset,
		ActRecoveryCodeUsed, ActElevation, ActTwoFactorReplaced, ActRecoveryCodesRenewed, ActAuditGap,
	},
	GroupAdmin: {
		ActUserCreated, ActUserEdited, ActUserDeleted, ActRoleChanged, ActSignInOff, ActSignInOn,
		ActGroupCreated, ActGroupRenamed, ActGroupDeleted, ActGroupMemberAdded, ActGroupMemberRemoved,
		ActGroupFollows, ActLoginCreated, ActLoginCredentials, ActLoginEnabled, ActLoginDisabled,
		ActLoginDeleted, ActLoginSetting, ActIdentityLinked, ActIdentityUnlinked, ActSettingChanged,
		ActSharingPaused, ActSharingResumed, ActDomainChanged, ActServerUpdated, ActSourceRootsChanged,
		ActAuditOn, ActAuditOff, ActAuditRetention, ActAuditExported,
		ActLoginCredentialsAdopted, ActLoginCredentialsDiscarded, ActLoginTested, ActLoginSetupLink,
		ActLoginPickAdded, ActLoginPickRemoved, ActLoginPickMessaged, ActLoginUnlocked, ActLoginLocked,
		ActCompanySignOutAll, ActSCIMTokenMinted, ActSCIMTokenRevoked,
	},
	GroupDirectory: {ActMemberLeft, ActMemberReturned, ActAccountProvisioned, ActGroupSynced},
	GroupShare: {
		ActShareCreated, ActShareDeleted, ActShareRenamed, ActLinksOn, ActLinksOff, ActPasswordSet,
		ActPasswordCleared, ActExpirySet, ActOpensChanged, ActFileAdded, ActFileReplaced, ActFileRemoved,
		ActFileMoved, ActOwnerChanged, ActGrantAdded, ActGrantChanged, ActGrantRemoved,
		ActFileLinkMinted, ActFileLinkRevoked, ActInboxCreated, ActInboxClosed, ActInboxReopened,
		ActShareDuplicated, ActSourceAdded, ActSourceRemoved, ActLinkedHidden, ActLinkedShown,
	},
	GroupAccess: {
		ActShareOpened, ActFileViewed, ActFileDownloaded, ActZipDownloaded, ActPasswordPassed,
		ActPasswordWrong, ActInboxUpload, ActLiveRelayed, ActVisitsCounted,
	},
}

var groupOf = func() map[string]string {
	m := map[string]string{}
	for g, acts := range groupActions {
		for _, a := range acts {
			m[a] = g
		}
	}
	return m
}()

// Group answers the group action belongs to: "security", "admin",
// "directory", "share" or "access"; "" for an action this package does not
// declare.
func Group(action string) string { return groupOf[action] }

// Access reports whether action is an access entry: bytes of a share that
// left the server, or its password form.
func Access(action string) bool { return Group(action) == GroupAccess }

// outside reports whether e is one the Outside filter selects: a share's
// links going on, or anything a visitor reached.
func outside(e *Entry) bool {
	switch e.Action {
	case ActLinksOn, ActFileLinkMinted:
		return true
	case ActShareCreated:
		return detailLinks(e.Detail)
	}
	return e.ActorKind == KindVisitor && Access(e.Action)
}

func detailLinks(d Detail) bool {
	switch m := d.(type) {
	case ShareMade:
		return m.Links
	case *ShareMade:
		return m != nil && m.Links
	}
	return false
}

// Entry is one thing that happened. Names are copies as they were then, since
// the share, file or account may be gone when the entry is read. Its JSON
// carries every field, in this order, under these keys; a nil Detail is null.
type Entry struct {
	Seq       int64     `json:"seq"`       // the entry's number, increasing; assigned by Append
	At        time.Time `json:"at"`        // when; Append stamps the current time on a zero At
	ActorKind string    `json:"actorKind"` // one of the Kind constants
	Actor     string    `json:"actor"`     // the account name for KindUser; empty otherwise
	Address   string    `json:"address"`   // the request's IP address; empty for KindSystem
	Agent     string    `json:"agent"`     // the User-Agent or X-HyperDrop-Client, through CleanAgent
	Visitor   string    `json:"visitor"`   // a public request's visitor hash prefix
	Via       string    `json:"via"`       // one of the Via constants, or ""
	Action    string    `json:"action"`    // one of the Act constants
	Result    string    `json:"result"`    // "ok", or a refusal's code; "" is stored as "ok"
	ShareID   string    `json:"shareId"`
	ShareName string    `json:"shareName"`
	FilePath  string    `json:"filePath"`
	FileSlug  string    `json:"fileSlug"`
	Target    string    `json:"target"` // the other account, group, device or login the action was about
	Detail    Detail    `json:"detail"` // nil: none
}

// CleanAgent answers s, a User-Agent an outsider chose, as an entry keeps it:
// control and formatting characters and the line and paragraph separators
// (U+2028, U+2029) removed, each byte of invalid UTF-8 as
// U+FFFD, cut to at most AgentMax bytes on a rune boundary.
func CleanAgent(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); {
		// An invalid byte decodes as utf8.RuneError, U+FFFD, and is kept as
		// that rune.
		r, size := utf8.DecodeRuneInString(s[i:])
		i += size
		if unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp) {
			continue
		}
		if b.Len()+utf8.RuneLen(r) > AgentMax {
			break
		}
		b.WriteRune(r)
	}
	return b.String()
}

// Detail is what an entry records beyond its fields. Only this package's
// structs implement it, so an entry never carries a request body, a header or
// a credential copied wholesale. Each is stored as its JSON.
type Detail interface{ auditDetail() }

// SignedIn is a sign-in: Method is password, provider, phone, approved, code
// or invite; Device is the device's label.
type SignedIn struct {
	Method string `json:"method"`
	Device string `json:"device"`
}

// Refused is a refusal: Code is the error code, and for no-access Reason is
// not-picked, suspended, signed-off, not-a-member or admin-needs-password.
type Refused struct {
	Code   string `json:"code"`
	Reason string `json:"reason,omitempty"`
}

// SettingChanged is one field of the server's settings. A field whose value
// is itself secret records that it changed and leaves Old and New empty.
type SettingChanged struct {
	Field string `json:"field"`
	Old   string `json:"old"`
	New   string `json:"new"`
}

// FieldChanged is one changed field of an account, group or login.
type FieldChanged struct {
	Field string `json:"field"`
	Old   string `json:"old"`
	New   string `json:"new"`
}

// GrantChanged is a share granted to a person or a group: Kind is person or
// group, Level the access, Others whether they may share it on.
type GrantChanged struct {
	Kind   string `json:"kind"`
	Level  string `json:"level"`
	Others bool   `json:"others"`
}

// ShareMade is a new share: its kind, and whether its links are on.
type ShareMade struct {
	Kind  string `json:"kind"`
	Links bool   `json:"links"`
}

// Zipped is a zip download: how many files it held.
type Zipped struct {
	Files int `json:"files"`
}

// Uploaded is an anonymous upload into a Receive Inbox: its name and size.
type Uploaded struct {
	Name  string `json:"name"`
	Bytes int64  `json:"bytes"`
}

// MemberChange is a directory member leaving or returning: By names what
// found it (the recheck, Slack events, the daily sync or SCIM).
type MemberChange struct {
	By string `json:"by"`
}

// GroupSynced is a directory group synced: the counts added and removed,
// and up to GroupSyncedNamesMax of the names.
type GroupSynced struct {
	Added   int      `json:"added"`
	Removed int      `json:"removed"`
	Names   []string `json:"names"`
}

// SignedOut is how many accounts were signed out: a login turned off or its
// credentials cleared, or the operator's sign-out of every company account.
type SignedOut struct {
	N int `json:"n"`
}

// Messaged is how many picks were messaged when a login was turned on.
type Messaged struct {
	N int `json:"n"`
}

// VisitsCounted is the visitors' reads one address, or one IPv6 /48, made
// past its hourly caps within one summary's span: how many, the first and
// the last, the address, /64 or /48 they were counted under, how many of
// each action, the reads of each share named (by id), how many reads were
// of shares not named, and how many shares those were when known.
type VisitsCounted struct {
	Visits         int            `json:"visits"`
	From           time.Time      `json:"from"`
	To             time.Time      `json:"to"`
	Address        string         `json:"address"`
	Actions        map[string]int `json:"actions"`
	Shares         map[string]int `json:"shares"`
	Unlisted       int            `json:"unlisted,omitempty"`
	UnlistedShares int            `json:"unlistedShares,omitempty"`
}

// Exported is an export of the log: its format, the names of the filters
// it ran with, and of their values only those that hold no free text.
type Exported struct {
	Format string `json:"format"`
	// Filters names each filter the export ran with, in Filter's order:
	// after, actor, address, share, action, kind, from, to, outside.
	Filters []string  `json:"filters,omitempty"`
	After   int64     `json:"after,omitempty"`
	Share   string    `json:"share,omitempty"`  // a share id the file names
	Action  string    `json:"action,omitempty"` // a declared action
	Kind    string    `json:"kind,omitempty"`   // a declared action group
	From    time.Time `json:"from,omitzero"`
	To      time.Time `json:"to,omitzero"`
}

// ExportOf is the detail of an export of f in format. The actor, the
// address, a share name and an undeclared action are named and never kept;
// the share filter's value is kept only when it is in a share id's shape and
// sharedID reports the file names it.
func ExportOf(f Filter, format string, sharedID func(id string) bool) Exported {
	d := Exported{Format: format, After: f.After, From: f.From, To: f.To}
	for _, c := range []struct {
		name string
		used bool
	}{
		{"after", f.After > 0}, {"actor", f.Actor != ""}, {"address", f.Address != ""},
		{"share", f.Share != ""}, {"action", f.Action != ""}, {"kind", f.Group != ""},
		{"from", !f.From.IsZero()}, {"to", !f.To.IsZero()}, {"outside", f.Outside},
	} {
		if c.used {
			d.Filters = append(d.Filters, c.name)
		}
	}
	if shareid.ValidID(f.Share) && sharedID != nil && sharedID(f.Share) {
		d.Share = f.Share
	}
	if Group(f.Action) != "" {
		d.Action = f.Action
	}
	if _, ok := groupActions[f.Group]; ok {
		d.Kind = f.Group
	}
	return d
}

// Gap is a time the log was not recording: how many entries were dropped,
// the time range, and why.
type Gap struct {
	Dropped int       `json:"dropped"`
	From    time.Time `json:"from"`
	To      time.Time `json:"to"`
	Why     string    `json:"why"`
}

// Retention is the log's retention, in days, and, for a lowered one that
// waits to take effect, when it does (absent when it takes effect at once).
type Retention struct {
	Days      int        `json:"days"`
	EraseFrom *time.Time `json:"eraseFrom,omitempty"`
}

func (SignedIn) auditDetail()       {}
func (Refused) auditDetail()        {}
func (SettingChanged) auditDetail() {}
func (FieldChanged) auditDetail()   {}
func (GrantChanged) auditDetail()   {}
func (ShareMade) auditDetail()      {}
func (Zipped) auditDetail()         {}
func (Uploaded) auditDetail()       {}
func (MemberChange) auditDetail()   {}
func (GroupSynced) auditDetail()    {}
func (SignedOut) auditDetail()      {}
func (Messaged) auditDetail()       {}
func (Exported) auditDetail()       {}
func (Gap) auditDetail()            {}
func (Retention) auditDetail()      {}
func (VisitsCounted) auditDetail()  {}
func (Unknown) auditDetail()        {}

// Unknown is a stored detail of a kind this build does not know, as a newer
// server may have written it. It marshals back to the stored JSON, and only a
// read makes one.
type Unknown struct{ raw []byte }

// MarshalJSON answers the stored JSON.
func (u Unknown) MarshalJSON() ([]byte, error) {
	if len(u.raw) == 0 {
		return []byte("null"), nil
	}
	return u.raw, nil
}

// detailKinds names each detail struct as the detail_kind column stores it.
var detailKinds = map[string]func() Detail{
	"signed-in":       func() Detail { return &SignedIn{} },
	"refused":         func() Detail { return &Refused{} },
	"setting-changed": func() Detail { return &SettingChanged{} },
	"field-changed":   func() Detail { return &FieldChanged{} },
	"grant-changed":   func() Detail { return &GrantChanged{} },
	"share-made":      func() Detail { return &ShareMade{} },
	"zipped":          func() Detail { return &Zipped{} },
	"uploaded":        func() Detail { return &Uploaded{} },
	"member-change":   func() Detail { return &MemberChange{} },
	"group-synced":    func() Detail { return &GroupSynced{} },
	"signed-out":      func() Detail { return &SignedOut{} },
	"messaged":        func() Detail { return &Messaged{} },
	"exported":        func() Detail { return &Exported{} },
	"gap":             func() Detail { return &Gap{} },
	"retention":       func() Detail { return &Retention{} },
	"visits-counted":  func() Detail { return &VisitsCounted{} },
}

// detailKind answers d's stored kind and d as a value, a pointer to a struct
// read through; ok is false for nil, a nil pointer or an Unknown.
func detailKind(d Detail) (kind string, v Detail, ok bool) {
	switch x := d.(type) {
	case SignedIn:
		return "signed-in", x, true
	case *SignedIn:
		if x != nil {
			return "signed-in", *x, true
		}
	case Refused:
		return "refused", x, true
	case *Refused:
		if x != nil {
			return "refused", *x, true
		}
	case SettingChanged:
		return "setting-changed", x, true
	case *SettingChanged:
		if x != nil {
			return "setting-changed", *x, true
		}
	case FieldChanged:
		return "field-changed", x, true
	case *FieldChanged:
		if x != nil {
			return "field-changed", *x, true
		}
	case GrantChanged:
		return "grant-changed", x, true
	case *GrantChanged:
		if x != nil {
			return "grant-changed", *x, true
		}
	case ShareMade:
		return "share-made", x, true
	case *ShareMade:
		if x != nil {
			return "share-made", *x, true
		}
	case Zipped:
		return "zipped", x, true
	case *Zipped:
		if x != nil {
			return "zipped", *x, true
		}
	case Uploaded:
		return "uploaded", x, true
	case *Uploaded:
		if x != nil {
			return "uploaded", *x, true
		}
	case MemberChange:
		return "member-change", x, true
	case *MemberChange:
		if x != nil {
			return "member-change", *x, true
		}
	case GroupSynced:
		if len(x.Names) > GroupSyncedNamesMax {
			x.Names = x.Names[:GroupSyncedNamesMax]
		}
		return "group-synced", x, true
	case *GroupSynced:
		if x != nil {
			return detailKind(*x)
		}
	case SignedOut:
		return "signed-out", x, true
	case *SignedOut:
		if x != nil {
			return "signed-out", *x, true
		}
	case Messaged:
		return "messaged", x, true
	case *Messaged:
		if x != nil {
			return "messaged", *x, true
		}
	case Exported:
		return "exported", x, true
	case *Exported:
		if x != nil {
			return "exported", *x, true
		}
	case Gap:
		return "gap", x, true
	case *Gap:
		if x != nil {
			return "gap", *x, true
		}
	case Retention:
		return "retention", x, true
	case *Retention:
		if x != nil {
			return "retention", *x, true
		}
	case VisitsCounted:
		if len(x.Shares) > VisitsCountedSharesMax {
			ids := make([]string, 0, len(x.Shares))
			for id := range x.Shares {
				ids = append(ids, id)
			}
			sort.Strings(ids)
			kept := make(map[string]int, VisitsCountedSharesMax)
			for i, id := range ids {
				if i < VisitsCountedSharesMax {
					kept[id] = x.Shares[id]
				} else {
					x.Unlisted += x.Shares[id]
					x.UnlistedShares++
				}
			}
			x.Shares = kept
		}
		return "visits-counted", x, true
	case *VisitsCounted:
		if x != nil {
			return detailKind(*x)
		}
	}
	return "", nil, false
}
