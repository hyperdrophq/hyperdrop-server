package api

import (
	"context"
	"errors"
	"strings"

	companylogin "hyperdrop/server/internal/login"
	"hyperdrop/server/internal/metadb"
)

// The roster of a login whose company directory pushes its people to the
// server (SCIM): the rows the directory wrote are the answer, read in place
// of the provider's own API. A person is a member while their row is
// active and in SCIMStateOK; a row in conflict admits nobody; a person with
// no row was never assigned to the login. Nothing in the background asks
// it (companylogin.Pushed): every change arrived as a request.

// scimRosterPage is how many people one List page holds.
const scimRosterPage = 100

// scimRoster answers who belongs to the login providerID from its pushed
// rows; tenant is the tenant its members are listed in. read, when set, is
// called before each read of the rows.
type scimRoster struct {
	db         *metadb.DB
	providerID string
	tenant     string
	read       func()
}

// newSCIMRoster answers the roster of the login providerID's pushed rows in
// db, its members listed in tenant.
func newSCIMRoster(db *metadb.DB, providerID, tenant string) *scimRoster {
	return &scimRoster{db: db, providerID: providerID, tenant: tenant}
}

// Pushed marks the roster as one the company's directory writes.
func (s *scimRoster) Pushed() {}

// Check answers what the pushed row for idn's subject says: StatusMember
// for an active row in SCIMStateOK, StatusDeactivated for an inactive one,
// StatusNotInTenant for a row in conflict, StatusNotInTenant with
// companylogin.ErrNotAssigned when there is no row, and StatusUnknown with
// the error for a store that did not answer.
func (s *scimRoster) Check(_ context.Context, idn companylogin.Identity) (companylogin.Status, error) {
	_, status, err := s.person(idn.Subject)
	return status, err
}

// Person is Check for subject, with the person as the row describes them.
func (s *scimRoster) Person(_ context.Context, subject string) (companylogin.Member, companylogin.Status, error) {
	return s.person(subject)
}

func (s *scimRoster) person(subject string) (companylogin.Member, companylogin.Status, error) {
	s.reading()
	u, err := s.db.SCIMBySubject(s.providerID, subject)
	switch {
	case errors.Is(err, metadb.ErrNoSuchSCIM):
		return companylogin.Member{}, companylogin.StatusNotInTenant, companylogin.ErrNotAssigned
	case err != nil:
		return companylogin.Member{}, companylogin.StatusUnknown, err
	}
	m := s.member(u)
	switch {
	case u.State == metadb.SCIMStateConflict:
		return m, companylogin.StatusNotInTenant, nil
	case !u.Active:
		return m, companylogin.StatusDeactivated, nil
	case u.State != metadb.SCIMStateOK:
		return m, companylogin.StatusNotInTenant, nil
	}
	return m, companylogin.StatusMember, nil
}

// List answers one page of the active rows in SCIMStateOK, scimRosterPage
// long, by folded userName from cursor ("" the first page), and the cursor
// of the next page ("" after the last). Every member is listed in the
// roster's own tenant, whichever tenant is asked.
func (s *scimRoster) List(_ context.Context, _, cursor string) ([]companylogin.Member, string, error) {
	s.reading()
	rows, next, err := s.db.SCIMPeople(s.providerID, "member", cursor, scimRosterPage)
	if err != nil {
		return nil, "", err
	}
	out := make([]companylogin.Member, 0, len(rows))
	for _, u := range rows {
		out = append(out, s.member(u))
	}
	return out, next, nil
}

// member is the row u as a directory's member: shown by its displayName
// (its userName when it has none), its real name the formatted name or the
// given and family names.
func (s *scimRoster) member(u metadb.SCIMUser) companylogin.Member {
	shown := u.DisplayName
	if shown == "" {
		shown = u.UserName
	}
	full := u.Formatted
	if full == "" {
		full = strings.TrimSpace(u.GivenName + " " + u.FamilyName)
	}
	return companylogin.Member{Subject: u.Subject, DisplayName: shown, RealName: full, Email: u.Email, Tenant: s.tenant}
}

func (s *scimRoster) reading() {
	if s.read != nil {
		s.read()
	}
}

// scimRoster answers the roster of the login providerID's pushed rows,
// its members listed in tenant, reading through the registry's hook.
func (r *loginRegistry) scimRoster(providerID, tenant string) *scimRoster {
	s := newSCIMRoster(r.db, providerID, tenant)
	s.read = r.scimRead
	return s
}
