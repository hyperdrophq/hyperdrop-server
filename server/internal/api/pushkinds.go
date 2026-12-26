package api

import "hyperdrop/core/inboxannounce"

// The notification kinds the server pushes, named as every client names them
// (NotificationKind on the Mac, the push payload's kind on the phone).
const (
	pushKindInboxReceived = "inboxReceived"
	pushKindAccessRevoked = "accessRevoked"
	pushKindDomain        = "domain"
	pushKindServerUpdate  = "serverUpdate"
	// pushKindShareAdded is a share given to the account: shared with it,
	// or made its own (pushshareadded.go). A device can mute it.
	pushKindShareAdded = "shareAdded"
	// pushKindDomainChanged is the server's address changing, told to every
	// account (pushdomainchange.go), an admin in the alarm's words: never
	// muted and never left to a computer.
	pushKindDomainChanged = "domainChanged"
	// pushKindLoginFailing is a company login whose directory has not
	// answered for a day, and pushKindLoginAddress one whose provider's app
	// owes the server's new redirect address, each told to every admin
	// (pushlogin.go): never muted and never left to a computer.
	pushKindLoginFailing = "loginChecksFailing"
	pushKindLoginAddress = "loginNeedsAddress"
	// pushKindLoginTrust is a SAML login's daily metadata read taking up
	// other signing certificates or another sign-in address, told to every
	// admin (pushlogintrust.go): never muted and never left to a computer.
	pushKindLoginTrust = "loginTrustChanged"
	// pushKindAuditFailing is the audit log having stopped recording, told
	// to every admin (pushaudit.go): never muted (a device mutes only
	// metadb.PushKinds) and never left to a computer.
	pushKindAuditFailing = "auditFailing"
	// pushKindAuditRetention is an administrator lowering the audit log's
	// retention, told to every other admin while it waits to take effect
	// (pushaudit.go): never muted and never left to a computer.
	pushKindAuditRetention = "auditRetention"
	// pushKindDeviceSignedIn is a computer a phone signed in
	// (pushsignin.go): sent to every other registered device of the
	// account whatever any computer's activity, and never muted.
	pushKindDeviceSignedIn = "deviceSignedIn"
)

// desktopIdleLimit is how recently a computer of the account must have seen
// its owner for the server to leave the announcing to it.
const desktopIdleLimit = inboxannounce.ActiveIdleLimit
