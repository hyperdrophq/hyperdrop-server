// Package login names what a company login provider does for the server: it signs a person in
// through the provider's own page (Provider) and answers whether that person still belongs to the
// company (Roster). Each kind of provider lives in a package of its own beside this one.
package login

import (
	"context"
	"errors"
	"net/url"
)

// Start is one sign-in in flight as the server stored it when it sent the browser away: the state
// and nonce the provider must hand back, the PKCE verifier (empty for a kind that does not use
// PKCE), the redirect URL registered with the provider, and the tenants whose members may sign in.
type Start struct {
	State, Nonce, PKCEVerifier, RedirectURL string
	Tenants                                 []string
}

// Identity is a person as the provider proved them: the provider's stable id for the person
// (Subject), the tenant they signed in through, and the email and name it reports.
type Identity struct {
	Subject, Tenant, Email, DisplayName string
}

// Result is how a sign-in at the provider ended. The zero value is none of them, so a Result left
// unset never reads as ResultOK.
type Result int

const (
	// ResultOK: the provider proved the person, in one of the start's tenants.
	ResultOK Result = iota + 1
	// ResultDenied: the person cancelled at the provider.
	ResultDenied
	// ResultBadProof: the answer does not prove a sign-in of this start (state, code, nonce,
	// signature, issuer, audience, expiry or tenant wrong).
	ResultBadProof
	// ResultUnknown: the provider could not be reached or answered something unreadable.
	ResultUnknown
)

func (r Result) String() string {
	switch r {
	case ResultOK:
		return "ok"
	case ResultDenied:
		return "denied"
	case ResultBadProof:
		return "bad-proof"
	case ResultUnknown:
		return "unknown"
	}
	return "none"
}

// Status is what the provider's directory says about a person now.
type Status string

const (
	StatusMember      Status = "member"
	StatusGuest       Status = "guest"
	StatusDeactivated Status = "deactivated"
	StatusNotInTenant Status = "not_in_tenant"
	// StatusUnknown: the directory could not be reached or answered something unreadable. It is
	// never a membership.
	StatusUnknown Status = "unknown"
)

// ErrNotFound comes with StatusDeactivated when the directory does not find the person at all,
// rather than finding them deactivated. A directory read with a credential of another tenant finds
// nobody, so a caller that weighs many answers together can tell that apart from people who left.
var ErrNotFound = errors.New("login: the directory does not find the person")

// Member is one person a directory lists as a member of a tenant.
type Member struct {
	Subject, DisplayName, RealName, Email, Tenant string
}

// Provider signs a person in through the provider's page.
type Provider interface {
	// Begin answers the provider's address the browser is sent to for the start s.
	Begin(s Start) (authURL string)
	// Finish reads what the provider sent the browser back to the redirect URL with, for the
	// start s, and answers the person it proves.
	Finish(ctx context.Context, s Start, callback url.Values) (Identity, Result)
}

// Roster reads the provider's directory.
type Roster interface {
	// Check answers what the directory says about idn now; StatusUnknown comes with the error
	// that kept it from answering, and StatusDeactivated with ErrNotFound when the directory
	// does not find idn at all.
	Check(ctx context.Context, idn Identity) (Status, error)
	// List answers one page of a tenant's members from cursor ("" for the first) and the cursor
	// of the next page ("" after the last).
	List(ctx context.Context, tenant, cursor string) ([]Member, string, error)
}
