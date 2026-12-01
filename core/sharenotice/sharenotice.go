// Package sharenotice words the notice that tells a person a share was
// given to them: shared with them, or made theirs. It is pure: no I/O, no
// clock, no platform. The server's shareAdded push words each notice from
// this package, so every client that tells the same event says the same
// thing about it.
//
// A notice names the person who acted only when the one told sees them; the
// caller decides that and passes an empty actor otherwise, which words the
// notice without a name.
package sharenotice

import "hyperdrop/core/signinannounce"

// The kinds of a notice: Added tells a person a share is now shared with
// them, Owner that they were made its owner.
const (
	Added = "added"
	Owner = "owner"
)

// Body is the notice's sentence for kind about the share named share, by
// actor (a display name, else a username; "" when the person told may not
// be told who acted): `Anna shared “Q3 report” with you` and `Anna made you
// the owner of “Q3 report”`, or without a name `“Q3 report” was shared with
// you` and `You are now the owner of “Q3 report”`. A kind it does not know
// reads as Added. A quotation mark in either name is shown as an apostrophe.
func Body(kind, actor, share string) string {
	// Both are other people's words: neither may close the quotation and
	// go on in the notice's own voice, nor carry a control or format
	// character into the notification.
	actor = signinannounce.SafeLabel(signinannounce.Printable(actor))
	quoted := "“" + signinannounce.SafeLabel(signinannounce.Printable(share)) + "”"
	switch {
	case kind == Owner && actor != "":
		return actor + " made you the owner of " + quoted
	case kind == Owner:
		return "You are now the owner of " + quoted
	case actor != "":
		return actor + " shared " + quoted + " with you"
	default:
		return quoted + " was shared with you"
	}
}
