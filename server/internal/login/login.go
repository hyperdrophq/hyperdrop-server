// Package login names what a company login provider does for the server: it signs a person in
// through the provider's own page (Provider) and answers whether that person still belongs to the
// company (Roster). A provider may also read its whole directory for a daily sync (Directory) and
// its user groups (UserGroups). Each kind of provider lives in a package of its own beside this
// one.
package login

import (
	"context"
	"errors"
	"net/url"
	"strconv"
	"strings"
	"time"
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
	// signature, issuer, audience or expiry wrong).
	ResultBadProof
	// ResultUnknown: the provider could not be reached or answered something unreadable.
	ResultUnknown
	// ResultOtherTenant: the provider proved the person, in a tenant the start does not admit:
	// someone who chose another workspace at the provider's page. It is no forgery.
	ResultOtherTenant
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
	case ResultOtherTenant:
		return "other-tenant"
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

// ErrNotAssigned comes with StatusNotInTenant when a directory the company
// writes to the server holds no row for the person: nobody assigned them to
// the login, which is how such a directory admits people.
var ErrNotAssigned = errors.New("login: the directory does not assign this person to the login")

// Pushed marks a Roster the company's directory writes to the server: nothing asks it in the
// background, since every change already arrived as a request.
type Pushed interface{ Pushed() }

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

// Seen is one person a directory sweep read, with the status the membership rule Check applies
// gives them. StatusUnknown is a person the directory listed in a shape the rule cannot judge.
type Seen struct {
	Subject string
	Status  Status
}

// TenantCount is what a sweep read of one tenant: the pages it read, the people they listed, the
// members among them, and whether it read the tenant's last page. A tenant that lists nobody is
// read completely with Listed 0: the provider reports it, and whoever acts on the sweep judges
// whether a listing that small is believable.
type TenantCount struct {
	Tenant                 string
	Pages, Listed, Members int
	Complete               bool
}

// SweepResult is what a directory sweep read across the provider's tenants. Only a complete
// listing judges anyone: a person read as a non-member in one tenant may be a member in a page
// or tenant an unfinished sweep never reached.
//
// Incomplete is nil only when every page of every tenant was read. People is then each person
// once: a member in any tenant is a member, otherwise the first status the sweep read for them
// that is not StatusUnknown, otherwise StatusUnknown. When Incomplete is set it is why the sweep
// stopped (a *RateLimited, the context's error, ErrNoTenants, or the provider's failure), and
// People is nil. Tenants always holds one count per tenant the sweep started, in the order it
// read them, so what was read and where it stopped can be shown.
type SweepResult struct {
	People     []Seen
	Tenants    []TenantCount
	Incomplete error
}

// Complete reports whether the sweep read every page of every tenant.
func (r SweepResult) Complete() bool { return r.Incomplete == nil }

// Members counts the people the sweep read as members.
func (r SweepResult) Members() int {
	n := 0
	for _, p := range r.People {
		if p.Status == StatusMember {
			n++
		}
	}
	return n
}

// ErrNoTenants is a sweep's Incomplete when the provider admits no tenant, and a UserGroups
// answer when it is asked about none: there is no listing whose absence of a person or group
// would mean anything.
var ErrNoTenants = errors.New("login: the login admits no tenant")

// ErrForeignCredentials is a provider's credentials installed somewhere other than the tenants
// the provider admits: what they do not find says nothing about who left.
var ErrForeignCredentials = errors.New("login: the credentials belong to another workspace")

// Homed is a Roster that can tell where its own credentials are installed.
type Homed interface {
	// Home answers nil when the roster's credentials are installed in the tenants the provider
	// admits, ErrForeignCredentials when they are installed elsewhere, and otherwise the error
	// that kept the provider from answering.
	Home(ctx context.Context) error
}

// Messenger sends a person a message from the company's login, in the provider's own messages.
type Messenger interface {
	// Message sends text to the person the provider knows as subject.
	Message(ctx context.Context, subject, text string) error
}

// People reads one person from a provider's directory.
type People interface {
	// Person answers who the directory says subject is, with the status the membership rule
	// gives them: StatusUnknown comes with the error that kept it from answering, and
	// StatusDeactivated with ErrNotFound when the directory does not find subject at all.
	Person(ctx context.Context, subject string) (Member, Status, error)
}

// ErrUnreachable is a provider that cannot be built because it cannot be reached: a caller
// answers it as the provider being unavailable, and nothing built from it is kept.
var ErrUnreachable = errors.New("login: the provider cannot be reached")

// Directory reads a provider's whole directory at once, for a daily sync.
type Directory interface {
	// Sweep reads every page of every tenant the provider admits, keeping to the provider's
	// rate limits: it spaces its calls, waits out a rate limit the provider names when the wait
	// is short, and stops waiting when ctx ends.
	Sweep(ctx context.Context) SweepResult
}

// UserGroup is one user group a provider's directory holds: its id, the tenant it was listed in
// (the first of the tenants asked that lists it), its handle and name, and how many people it
// holds.
type UserGroup struct {
	ID, Tenant, Handle, Name string
	Members                  int
}

// ExternalID is how the server names g for good: "<tenant>/<id>".
func (g UserGroup) ExternalID() string { return g.Tenant + "/" + g.ID }

// Label is how g is shown: "@<handle>".
func (g UserGroup) Label() string { return "@" + g.Handle }

// SplitUserGroupID answers the tenant and id of the external id "<tenant>/<id>", with false for
// anything else.
func SplitUserGroupID(externalID string) (tenant, id string, ok bool) {
	tenant, id, ok = strings.Cut(externalID, "/")
	if !ok || tenant == "" || id == "" || strings.Contains(id, "/") {
		return "", "", false
	}
	return tenant, id, true
}

// The refusals a UserGroups call answers, each wrapped with the provider's own error code.
var (
	// ErrGroupsPlan: the tenant's plan has no user groups.
	ErrGroupsPlan = errors.New("this plan has no user groups")
	// ErrGroupsScope: the provider's app may not read user groups; it was installed without the
	// permission and must be installed again.
	ErrGroupsScope = errors.New("the app may not read user groups")
	// ErrGroupGone: the user group asked about no longer exists in that tenant.
	ErrGroupGone = errors.New("the user group no longer exists")
)

// UserGroups reads a provider's user groups.
type UserGroups interface {
	// UserGroups answers the enabled user groups of tenants, each once, sorted by handle; no
	// tenant at all is ErrNoTenants.
	UserGroups(ctx context.Context, tenants []string) ([]UserGroup, error)
	// UserGroupMembers answers the subjects of the people in the user group id of tenant.
	UserGroupMembers(ctx context.Context, tenant, id string) ([]string, error)
}

// RateLimited is a provider's answer that it takes no more calls for now: RetryAfter is how long
// it asks the caller to wait.
type RateLimited struct {
	RetryAfter time.Duration
}

func (e *RateLimited) Error() string {
	return "login: the provider limits the rate; retry after " + strconv.FormatInt(int64(e.RetryAfter/time.Second), 10) + " s"
}

// pacedKey marks a context as a background sync's.
type pacedKey struct{}

// Paced answers ctx marked as a background sync's: a UserGroups call under it keeps the pace a
// Sweep keeps and waits out a short rate limit, rather than answering a *RateLimited at once.
// The membership Check a sign-in makes ignores the mark.
func Paced(ctx context.Context) context.Context { return context.WithValue(ctx, pacedKey{}, true) }

// IsPaced reports whether ctx carries Paced's mark.
func IsPaced(ctx context.Context) bool { v, _ := ctx.Value(pacedKey{}).(bool); return v }

// Clock is the time a provider's paced calls read and wait on.
type Clock interface {
	Now() time.Time
	// Sleep waits d, or until ctx ends and then answers ctx's error.
	Sleep(ctx context.Context, d time.Duration) error
}

// SystemClock is the real time.
var SystemClock Clock = systemClock{}

type systemClock struct{}

func (systemClock) Now() time.Time { return time.Now() }

func (systemClock) Sleep(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
