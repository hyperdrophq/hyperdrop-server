package api

import (
	"encoding/json"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"

	"hyperdrop/core/compatwindow"
	"hyperdrop/server/internal/metadb"
)

// usersAnswer is GET /api/users as either form answers it, each row kept as
// the bytes the server wrote.
type usersAnswer struct {
	Users      []json.RawMessage `json:"users"`
	NextCursor string            `json:"nextCursor"`
	Total      *int              `json:"total"`
	Summary    *usersSummaryOut  `json:"summary"`
}

func (p *peopleFix) users(t *testing.T, query string) usersAnswer {
	t.Helper()
	rec := p.do(t, "GET", "/api/users"+query, "admin", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/users%s = %d %s", query, rec.Code, rec.Body)
	}
	var out usersAnswer
	unmarshal(t, rec, &out)
	return out
}

func rowNames(t *testing.T, rows []json.RawMessage) []string {
	t.Helper()
	out := make([]string, len(rows))
	for i, r := range rows {
		var u struct{ Username string }
		if err := json.Unmarshal(r, &u); err != nil {
			t.Fatal(err)
		}
		out[i] = u.Username
	}
	return out
}

// walkUsersRoute reads every page of the accounts with the query and
// answers the rows in the order the pages gave them.
func (p *peopleFix) walkUsersRoute(t *testing.T, query url.Values) (rows []json.RawMessage, last usersAnswer) {
	t.Helper()
	for range 100 {
		last = p.users(t, "?"+query.Encode())
		if last.Total == nil || last.Summary == nil {
			t.Fatalf("a page answers its total and summary: %+v", last)
		}
		rows = append(rows, last.Users...)
		if last.NextCursor == "" {
			return rows, last
		}
		query.Set("after", last.NextCursor)
	}
	t.Fatal("the walk did not end")
	return nil, usersAnswer{}
}

func TestAWalkOfTheUsersRouteIsTheWholeListRowForRow(t *testing.T) {
	p := newPeopleFix(t)
	doReq(t, p.f.h, "PUT", "/api/shares/"+p.share+"/files/a.txt", p.tok["alice"], "1234")
	doReqWithBearerAndHeader(t, p.f.h, "GET", "/api/me", p.tok["dave"], "X-HyperDrop-Client", "2.0.0 macos")

	whole := p.do(t, "GET", "/api/users", "admin", "")
	var keys map[string]json.RawMessage
	unmarshal(t, whole, &keys)
	if len(keys) != 1 || keys["users"] == nil {
		t.Fatalf("the whole list answers users alone: %s", whole.Body)
	}
	full := p.users(t, "")
	if got, want := rowNames(t, full.Users), []string{"admin", "alice", "bob", "carol", "dave", "erin"}; !slices.Equal(got, want) {
		t.Fatalf("the whole list = %q, want %q", got, want)
	}
	for _, limit := range []string{"1", "4", "6", "7", "", "0", "x"} {
		query := url.Values{"limit": {limit}}
		rows, last := p.walkUsersRoute(t, query)
		if len(rows) != len(full.Users) {
			t.Fatalf("limit %q: %d rows, want %d", limit, len(rows), len(full.Users))
		}
		for i := range rows {
			if string(rows[i]) != string(full.Users[i]) {
				t.Fatalf("limit %q, row %d = %s, the whole list's is %s", limit, i, rows[i], full.Users[i])
			}
		}
		if *last.Total != 6 || last.Summary.Accounts != 6 || last.Summary.Admins != 1 {
			t.Fatalf("limit %q: total %d, summary %+v", limit, *last.Total, *last.Summary)
		}
	}
	// A row carries the page's own extras: the login, the groups, the usage
	// and the newest app.
	for name, want := range map[string]string{
		"bob": `"displayName":"Bob Jones"`, "carol": `"` + p.ops.ID + `"`,
		"alice": `"usedBytes":4`, "dave": `"latestClient":{"version":"2.0.0","platform":"macos"`,
	} {
		row := p.users(t, "?limit=1&q="+name).Users
		if len(row) != 1 || !strings.Contains(string(row[0]), want) {
			t.Fatalf("the row of %s = %s, want it to hold %s", name, row, want)
		}
	}
	if p := p.users(t, "?limit=4"); len(p.Users) != 4 || p.NextCursor == "" {
		t.Fatalf("a first page of four: %d rows, next %q", len(p.Users), p.NextCursor)
	}
}

func TestTheUsersRouteSearchesUsernamesAndLoginNames(t *testing.T) {
	p := newPeopleFix(t)
	for q, want := range map[string][]string{
		"a":         {"admin", "alice", "carol", "dave"}, // carol by her username and by "Anna Smith"
		"SMITH":     {"carol"},
		" bob jo ":  {"bob"},
		"ar":        {"carol"},
		"zz":        nil,
		"":          {"admin", "alice", "bob", "carol", "dave", "erin"},
		"anna@exam": nil, // an identity's e-mail is not searched
	} {
		for _, limit := range []string{"1", "3", ""} {
			rows, last := p.walkUsersRoute(t, url.Values{"q": {q}, "limit": {limit}})
			if got := rowNames(t, rows); !slices.Equal(got, want) || *last.Total != len(want) {
				t.Fatalf("q %q, limit %q = %q total %d, want %q", q, limit, got, *last.Total, want)
			}
			if last.Summary.Accounts != 6 {
				t.Fatalf("q %q: the summary counts the whole server, got %+v", q, *last.Summary)
			}
			if last.Users == nil {
				t.Fatalf("q %q: an empty page answers an empty list, not null", q)
			}
		}
	}
	// q alone, and after alone, ask for a page too.
	if got := p.users(t, "?q=smith"); got.Total == nil || *got.Total != 1 {
		t.Fatalf("q alone: %+v", got)
	}
	if got := p.users(t, "?after=carol"); got.Total == nil || !slices.Equal(rowNames(t, got.Users), []string{"dave", "erin"}) {
		t.Fatalf("after alone: %+v", got)
	}
}

func TestTheUsersRouteRefusesABadCursorAndALongSearch(t *testing.T) {
	p := newPeopleFix(t)
	for _, query := range []string{"?after=No+Cursor", "?limit=2&after=..", "?q=" + strings.Repeat("a", metadb.UsersQueryMax+1)} {
		rec := p.do(t, "GET", "/api/users"+query, "admin", "")
		if rec.Code != http.StatusBadRequest || errCode(t, rec.Body.String()) != "invalid" {
			t.Fatalf("GET /api/users%s = %d %s, want 400 invalid", query, rec.Code, rec.Body)
		}
	}
	// A page is the administrators' alone, as the whole list is.
	for _, query := range []string{"", "?limit=2", "?q=a"} {
		whole, page := p.do(t, "GET", "/api/users", "alice", ""), p.do(t, "GET", "/api/users"+query, "alice", "")
		if page.Code != http.StatusForbidden || page.Code != whole.Code || page.Body.String() != whole.Body.String() {
			t.Fatalf("GET /api/users%s by a user = %d %s, the whole list's refusal is %d %s", query, page.Code, page.Body, whole.Code, whole.Body)
		}
		if rec := doReq(t, p.f.h, "GET", "/api/users"+query, "", ""); rec.Code != http.StatusUnauthorized {
			t.Fatalf("GET /api/users%s without a token = %d", query, rec.Code)
		}
	}
	// A limit over the maximum is the maximum.
	if got := p.users(t, "?limit="+strconv.Itoa(metadb.MaxUsersLimit+1)); len(got.Users) != 6 || got.NextCursor != "" {
		t.Fatalf("limit over the maximum: %d rows, next %q", len(got.Users), got.NextCursor)
	}
}

func TestTheUsersSummaryCountsTheWholeServerOnEveryPage(t *testing.T) {
	p := newPeopleFix(t)
	// This server is 2.0.0: an app of 2.3.0 reaches no server below 2.1 and
	// waits for it, one of 2.2.0 does not. dave's newest app waits, erin's
	// older token does not make her wait, alice's does not.
	for who, client := range map[string]string{"dave": "2.3.0 macos", "alice": "2.2.0 ios"} {
		doReqWithBearerAndHeader(t, p.f.h, "GET", "/api/me", p.tok[who], "X-HyperDrop-Client", client)
	}
	second, err := p.f.db.MintToken("dave", "phone")
	if err != nil {
		t.Fatal(err)
	}
	doReqWithBearerAndHeader(t, p.f.h, "GET", "/api/me", second, "X-HyperDrop-Client", "2.4.1 ios")
	if got := p.f.hd.clientWaits("2.3.0"); !got || p.f.hd.clientWaits("2.2.0") || p.f.hd.clientWaits("1.0.0") || p.f.hd.clientWaits("") {
		t.Fatalf("which apps wait for a 2.0.0 server: 2.3.0 %v, want it alone", got)
	}

	// The whole list, counted by the rule the apps count it by.
	var whole struct {
		Users []struct {
			Username         string
			Role             string
			TwoFactorEnabled bool
			Passwordless     bool
			Identities       []json.RawMessage
			LatestClient     *struct{ Version string }
		}
	}
	unmarshal(t, p.do(t, "GET", "/api/users", "admin", ""), &whole)
	var want usersSummaryOut
	for _, u := range whole.Users {
		want.Accounts++
		if u.Role == metadb.RoleAdmin {
			want.Admins++
		}
		if !u.TwoFactorEnabled && !(u.Passwordless && len(u.Identities) > 0 && u.Role != metadb.RoleAdmin) {
			want.WithoutTwoFactor++
		}
		if u.LatestClient != nil && compatwindow.Compatible(u.LatestClient.Version, "2.0.0") == compatwindow.ServerOutdated {
			want.Waiting++
		}
	}
	if want.Waiting != 1 || want.Accounts != 6 || want.WithoutTwoFactor == 0 {
		t.Fatalf("the whole list as counted here = %+v", want)
	}
	for _, query := range []string{"?limit=1", "?limit=2&after=carol", "?q=zz", "?q=bob&limit=1"} {
		if got := p.users(t, query); got.Summary == nil || *got.Summary != want {
			t.Fatalf("GET /api/users%s: summary = %+v, want %+v", query, got.Summary, want)
		}
	}
}
