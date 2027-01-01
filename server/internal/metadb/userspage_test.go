package metadb

import (
	"errors"
	"maps"
	"slices"
	"strings"
	"testing"
)

// pagedServer is a volume of twelve accounts, three of them bound to a
// company login that names them.
func pagedServer(t *testing.T) *DB {
	t.Helper()
	db := openTest(t)
	if _, _, err := db.CreateUser("root", "pw-root", RoleAdmin, Settings{}); err != nil {
		t.Fatal(err)
	}
	seedUsers(t, db, "zoe", "al.smith", "bo-2", "bo_1", "bo.3", "carol", "dave", "smithers", "edd", "fay", "gus")
	execRaw(t, db, `INSERT INTO login_providers(id, kind, label, issuer, default_quota_bytes, created_at)
		VALUES('p1', 'slack', 'Acme', 'https://example.test', 0, 1), ('p2', 'okta', 'Acme', 'https://example.test', 0, 1)`)
	execRaw(t, db, `INSERT INTO user_identities(provider_id, subject, username, display_name, bound_at) VALUES
		('p1', 's1', 'carol', 'Carol SMITH', 1), ('p1', 's2', 'dave', 'Émile Dupont', 1),
		('p2', 's3', 'dave', 'Dave Smithson', 2), ('p1', 's4', 'edd', NULL, 1)`)
	return db
}

func pageNames(p UsersPage) []string {
	out := make([]string, len(p.Users))
	for i, u := range p.Users {
		out[i] = u.Username
	}
	return out
}

func mustUsersPage(t *testing.T, db *DB, q UsersQuery) UsersPage {
	t.Helper()
	p, err := db.UsersPage(q)
	if err != nil {
		t.Fatalf("UsersPage(%+v): %v", q, err)
	}
	return p
}

// walkUsers reads every page of q and answers the usernames in the order
// the pages gave them.
func walkUsers(t *testing.T, db *DB, q UsersQuery, total int) []string {
	t.Helper()
	var all []string
	for range 100 {
		p := mustUsersPage(t, db, q)
		if p.Total != total {
			t.Fatalf("page after %q: total = %d, want %d", q.After, p.Total, total)
		}
		if q.Limit > 0 && len(p.Users) > q.Limit {
			t.Fatalf("page after %q holds %d accounts, over the limit %d", q.After, len(p.Users), q.Limit)
		}
		all = append(all, pageNames(p)...)
		if p.Next == "" {
			return all
		}
		q.After = p.Next
	}
	t.Fatal("the walk did not end")
	return nil
}

func TestAWalkOfTheUsersPagesIsTheUsersList(t *testing.T) {
	db := pagedServer(t)
	full, err := db.Users()
	if err != nil {
		t.Fatal(err)
	}
	want := make([]string, len(full))
	for i, u := range full {
		want[i] = u.Username
	}
	for _, limit := range []int{1, 5, 6, 12, 13, 0} {
		if got := walkUsers(t, db, UsersQuery{Limit: limit}, len(want)); !slices.Equal(got, want) {
			t.Fatalf("limit %d: the walk = %q, want %q", limit, got, want)
		}
	}
	// A page's rows are Users' rows, tokens, roots and all.
	if _, err := db.MintToken("carol", "laptop"); err != nil {
		t.Fatal(err)
	}
	roots := []string{"media"}
	if _, err := db.UpdateUser("carol", Settings{SourceRoots: &roots}); err != nil {
		t.Fatal(err)
	}
	p := mustUsersPage(t, db, UsersQuery{After: "bo_1", Limit: 1})
	carol, err := db.User("carol")
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Users) != 1 || p.Users[0].Username != "carol" || len(p.Users[0].Tokens) != 1 ||
		!slices.Equal(p.Users[0].SourceRoots, roots) || p.Users[0].CreatedAt != carol.CreatedAt {
		t.Fatalf("the page's row = %+v, want %+v", p.Users, carol)
	}
	// The cursor names a place, not a row: the account it named can be gone.
	if err := db.DeleteUser("bo_1"); err != nil {
		t.Fatal(err)
	}
	if got := pageNames(mustUsersPage(t, db, UsersQuery{After: "bo_1", Limit: 2})); !slices.Equal(got, []string{"carol", "dave"}) {
		t.Fatalf("after a deleted account: %q", got)
	}
}

func TestAUsersSearchMatchesPartOfAUsernameOrALoginName(t *testing.T) {
	db := pagedServer(t)
	for q, want := range map[string][]string{
		"smith":     {"al.smith", "carol", "dave", "smithers"}, // two usernames, two login names
		"  SMITH ":  {"al.smith", "carol", "dave", "smithers"},
		"bo":        {"bo-2", "bo.3", "bo_1"},
		"émile":     {"dave"}, // an identity that is not the account's first, folded past ASCII
		"ÉMILE DUP": {"dave"},
		"o":         {"bo-2", "bo.3", "bo_1", "carol", "dave", "root", "zoe"},
		"nobody":    nil,
		"%":         nil, // a search is text, never a pattern
		"_":         {"bo_1"},
		"":          {"al.smith", "bo-2", "bo.3", "bo_1", "carol", "dave", "edd", "fay", "gus", "root", "smithers", "zoe"},
		" ":         {"al.smith", "bo-2", "bo.3", "bo_1", "carol", "dave", "edd", "fay", "gus", "root", "smithers", "zoe"},
	} {
		for _, limit := range []int{1, 2, 3, 0} {
			if got := walkUsers(t, db, UsersQuery{Q: q, Limit: limit}, len(want)); !slices.Equal(got, want) {
				t.Fatalf("search %q, limit %d = %q, want %q", q, limit, got, want)
			}
		}
	}
}

func TestAUsersPageRefusesWhatIsNoCursorAndNoSearch(t *testing.T) {
	db := pagedServer(t)
	for _, q := range []UsersQuery{
		{After: "No Such Cursor"}, {After: "a"}, {After: "al.smith\x00"},
		{Q: strings.Repeat("é", UsersQueryMax+1)},
	} {
		if _, err := db.UsersPage(q); !errors.Is(err, ErrBadRequest) {
			t.Fatalf("UsersPage(%+v): err = %v, want ErrBadRequest", q, err)
		}
	}
	if _, err := db.UsersPage(UsersQuery{Q: strings.Repeat("é", UsersQueryMax)}); err != nil {
		t.Fatalf("a search of %d characters: %v", UsersQueryMax, err)
	}
	// A limit past the maximum is the maximum.
	if p := mustUsersPage(t, db, UsersQuery{Limit: MaxUsersLimit + 1}); len(p.Users) != 12 || p.Next != "" {
		t.Fatalf("limit over the maximum: %d accounts, next %q", len(p.Users), p.Next)
	}
}

func queryPlan(t *testing.T, db *DB, query string, args ...any) []string {
	t.Helper()
	rows, err := db.r.Query(`EXPLAIN QUERY PLAN `+query, args...)
	if err != nil {
		t.Fatal(err)
	}
	var plan []string
	if err := eachRow(rows, func() error {
		var id, parent, unused int
		var detail string
		if err := rows.Scan(&id, &parent, &unused, &detail); err != nil {
			return err
		}
		plan = append(plan, detail)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return plan
}

func TestTheUsersPageReadsFromItsIndexes(t *testing.T) {
	db := pagedServer(t)
	for _, c := range []struct {
		name, query string
		args        []any
		want        []string
	}{
		{"a page", usersAfter, []any{"bo_1", 51}, []string{"SEARCH users USING PRIMARY KEY (username>?)"}},
		{"a search", usersMatching, []any{"smith", "", 51}, []string{
			"CO-ROUTINE c", "MATERIALIZE m", "MERGE (UNION)", "LEFT", "SCAN users", "RIGHT",
			"SCAN user_identities USING COVERING INDEX user_identities_name",
			"SCAN m", "MATERIALIZE p", "SCAN m", "USE TEMP B-TREE FOR ORDER BY", "SCAN c", "SCAN p LEFT-JOIN"}},
		{"the client versions", clientVersions, nil, []string{
			"CO-ROUTINE v", "SETUP", "SEARCH tokens USING COVERING INDEX tokens_client", "RECURSIVE STEP", "SCAN v",
			"CORRELATED SCALAR SUBQUERY 2", "SEARCH tokens USING COVERING INDEX tokens_client (client_version>?)", "SCAN v"}},
		{"the accounts on a client", accountsOnClients, []any{`["1.12.0"]`}, []string{
			"USE TEMP B-TREE FOR count(DISTINCT)", "SEARCH tokens USING COVERING INDEX tokens_client (client_version=?)",
			"LIST SUBQUERY 1", "SCAN json_each VIRTUAL TABLE INDEX 1:"}},
		{"a page's groups", groupIDsOf, []any{`["carol"]`}, []string{
			"SEARCH group_members USING COVERING INDEX group_members_user (username=?)",
			"LIST SUBQUERY 1", "SCAN json_each VIRTUAL TABLE INDEX 1:"}},
	} {
		if plan := queryPlan(t, db, c.query, c.args...); !slices.Equal(plan, c.want) {
			t.Errorf("the plan of %s = %q, want %q", c.name, plan, c.want)
		}
	}
	// The summary is one pass over the accounts with an index probe per
	// account; either index on an identity's username answers the probe.
	plan := queryPlan(t, db, usersSummary, RoleAdmin, ProviderPasswordMarker)
	if len(plan) != 3 || plan[0] != "SCAN u" || plan[1] != "CORRELATED SCALAR SUBQUERY 1" ||
		!strings.HasPrefix(plan[2], "SEARCH i USING COVERING INDEX user_identities_") || !strings.HasSuffix(plan[2], "(username=?)") {
		t.Errorf("the plan of the summary = %q", plan)
	}
}

func TestTheUsersSummaryCountsWhoOwesASecondFactor(t *testing.T) {
	db := pagedServer(t)
	// carol signs in with her company login alone; edd holds the marker
	// without being an administrator's exception; fay holds the marker and
	// no login; gus is an administrator bound to a login, holding no
	// password; zoe has a confirmed second factor and bo-2 an unfinished one.
	execRaw(t, db, `UPDATE users SET password_hash = ? WHERE username IN ('carol', 'edd', 'fay', 'gus')`, ProviderPasswordMarker)
	execRaw(t, db, `INSERT INTO user_identities(provider_id, subject, username, bound_at) VALUES('p1', 's9', 'gus', 1)`)
	execRaw(t, db, `UPDATE users SET role = 'admin' WHERE username = 'gus'`)
	execRaw(t, db, `UPDATE users SET totp_secret = 'sealed', totp_confirmed_at = 1 WHERE username = 'zoe'`)
	execRaw(t, db, `UPDATE users SET totp_secret = 'sealed' WHERE username = 'bo-2'`)
	execRaw(t, db, `UPDATE users SET totp_secret = '', totp_confirmed_at = 1 WHERE username = 'bo.3'`)

	got, err := db.UsersSummary()
	if err != nil {
		t.Fatal(err)
	}
	all, err := db.Users()
	if err != nil {
		t.Fatal(err)
	}
	ids, err := db.AccountIdentities()
	if err != nil {
		t.Fatal(err)
	}
	var want UsersSummary
	for _, u := range all {
		want.Accounts++
		if u.IsAdmin() {
			want.Admins++
		}
		vouched := u.SlackOnly() && len(ids[u.Username]) > 0 && !u.IsAdmin()
		if !u.TwoFactorEnabled() && !vouched {
			want.WithoutTwoFactor++
		}
	}
	if got != want {
		t.Fatalf("UsersSummary = %+v, want %+v", got, want)
	}
	// Twelve accounts; carol and edd are vouched for and zoe has a factor.
	if want != (UsersSummary{Accounts: 12, Admins: 2, WithoutTwoFactor: 9}) {
		t.Fatalf("the accounts as counted here = %+v", want)
	}
}

func TestAccountsOnClientsCountsEachAccountOnce(t *testing.T) {
	db := pagedServer(t)
	count := func(versions ...string) int {
		t.Helper()
		n, err := db.AccountsOnClients(func(v string) bool { return slices.Contains(versions, v) })
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	if n := count("1.12.0"); n != 0 {
		t.Fatalf("no token reported a client: %d", n)
	}
	token := func(id, user, version string) {
		execRaw(t, db, `INSERT INTO tokens(id, username, sha256, created_at, client_version) VALUES(?, ?, ?, 1, ?)`,
			id, user, "hash-"+id, version)
	}
	token("t1", "carol", "1.12.0")
	token("t2", "carol", "1.12.0")
	token("t3", "carol", "1.9.0")
	token("t4", "dave", "1.13.1")
	token("t5", "edd", "1.9.0")
	token("t6", "fay", "")
	var asked []string
	if _, err := db.AccountsOnClients(func(v string) bool { asked = append(asked, v); return false }); err != nil {
		t.Fatal(err)
	}
	if want := []string{"1.12.0", "1.13.1", "1.9.0"}; !slices.Equal(asked, want) {
		t.Fatalf("the versions asked about = %q, want each once: %q", asked, want)
	}
	for want, versions := range map[int][]string{0: {"2.0.0"}, 1: {"1.12.0"}, 2: {"1.12.0", "1.13.1"}, 3: {"1.12.0", "1.13.1", "1.9.0"}} {
		if n := count(versions...); n != want {
			t.Fatalf("accounts on %q = %d, want %d", versions, n, want)
		}
	}
}

func TestGroupIDsOfIsGroupIDsByAccountForThoseAccounts(t *testing.T) {
	db := pagedServer(t)
	mustGroup(t, db, "Design", "carol", "dave")
	mustGroup(t, db, "Sales", "carol")
	all, err := db.GroupIDsByAccount()
	if err != nil {
		t.Fatal(err)
	}
	names := []string{"carol", "edd", "nobody-here"}
	got, err := db.GroupIDsOf(names)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string][]string{}
	for _, n := range names {
		if ids, ok := all[n]; ok {
			want[n] = ids
		}
	}
	if len(want["carol"]) != 3 || !maps.EqualFunc(got, want, slices.Equal[[]string]) {
		t.Fatalf("GroupIDsOf = %v, want %v", got, want)
	}
	if got, err := db.GroupIDsOf(nil); err != nil || len(got) != 0 {
		t.Fatalf("GroupIDsOf of nobody = %v, %v", got, err)
	}
}

func TestTheAccountsListFindsAnAdminSetNameByAnyPart(t *testing.T) {
	db := pagedServer(t)
	execRaw(t, db, `UPDATE users SET display_name = 'Anna Petrova' WHERE username = 'fay'`)
	if got := pageNames(mustUsersPage(t, db, UsersQuery{Q: "ETRO"})); !slices.Equal(got, []string{"fay"}) {
		t.Fatalf("a search for etro = %v, want [fay]", got)
	}
}
