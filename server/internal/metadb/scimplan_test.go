package metadb

import (
	"regexp"
	"testing"
)

// walksTheLogin is a plan step that reads scim_users by its login alone:
// every row the login holds, up to 250,000.
var walksTheLogin = regexp.MustCompile(`(?m)^SEARCH (s|scim_users) USING PRIMARY KEY \(provider_id=\?\)$`)

// Every read of a pushed user by subject or externalId goes through that
// column's index, never through every row of the login: the sign-in mint's
// gate, the activation preview's two reads, the lookup by subject and the
// provider's externalId filter. SQLite's planner, holding no statistics,
// otherwise walks the primary key whenever the read needs a column the
// index does not hold.
func TestSCIMLookupsUseTheirIndexes(t *testing.T) {
	t.Parallel()
	db := openTest(t)
	externalWhere, _, err := scimWhere(SCIMFilter{Attr: "externalId", Value: "x"}, "userName", "user_name_fold")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name, query, index string
		args               []any
	}{
		{"the mint's gate", scimAssignedSQL, "scim_users_subject", []any{"p", "s", DirectoryActive}},
		{"the administrator pushed", scimAdminPushedSQL, "scim_users_subject", []any{"p", "boss"}},
		{"the sign-out list", scimSignOutSQL, "scim_users_subject", []any{"p", 1, RoleAdmin, ProviderPasswordMarker, SignInMethodProvider}},
		{"the lookup by subject", scimBySubjectSQL, "scim_users_subject", []any{"p", "s"}},
		{"the externalId filter", scimUsersPageSQL("externalId", externalWhere), "scim_users_external", []any{"p", "x", 10, 0}},
	} {
		plan := planOf(t, db, c.query, c.args...)
		if walksTheLogin.MatchString(plan) || !regexp.MustCompile(`USING (COVERING )?INDEX `+c.index+` `).MatchString(plan) {
			t.Errorf("%s reads scim_users as\n%s\nwant through %s", c.name, plan, c.index)
		}
	}
}
