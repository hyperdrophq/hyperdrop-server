// Package loginnotice decides when a server tells its administrators about a
// company login and in what words: its directory checks failing for a day,
// the provider's app owing the server's new redirect address, and a SAML
// login's daily metadata read taking up other certificates or another
// sign-in address (trust.go). It is
// pure: no I/O, no clock, no platform. The server's push words each notice
// from this package, so every client that shows the same condition says the
// same thing about it. A login is always named by its label, never by its
// provider's name.
package loginnotice

import (
	"strconv"
	"time"
)

// FailingAfter is how long a company login's directory goes without
// answering before the administrators are told.
const FailingAfter = 24 * time.Hour

// Notice is one thing to tell the administrators. Key is stable per event,
// so each event is told once.
type Notice struct {
	Key   string `json:"key"`
	Title string `json:"title"`
	Body  string `json:"body"`
}

// FailingDue reports whether a login whose directory has not answered since
// since is due its notice at now.
func FailingDue(since, now time.Time) bool { return !now.Before(since.Add(FailingAfter)) }

// ChecksFailing words the company login id, labelled label, whose directory
// has not answered since since. The key carries since, so an outage that
// ends and starts again is a new notice.
func ChecksFailing(id, label string, since time.Time) Notice {
	return Notice{
		Key:   "failing:" + id + ":" + strconv.FormatInt(since.UnixNano(), 10),
		Title: label + " checks are failing",
		Body: "For a day this server has not been able to ask " + label + " who still belongs to your company, " +
			"so someone who left keeps their sign-ins until it answers again. Open Team Settings of HyperDrop on the web to see what to fix.",
	}
}

// NeedsAddress words the company login id, labelled label, whose app at the
// provider must be given the server's new redirect address redirectURL
// before anyone can sign in with it again. The key carries the address.
func NeedsAddress(id, label, redirectURL string) Notice {
	return Notice{
		Key:   "address:" + id + ":" + redirectURL,
		Title: label + " sign-in needs the new address",
		Body: "This server's address changed, so sign-in with " + label + " is hidden until its app is given the new address " +
			redirectURL + ". Open Team Settings of HyperDrop on the web for the steps.",
	}
}
