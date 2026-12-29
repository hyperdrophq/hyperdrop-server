package scim

import (
	"net/url"
	"strings"
	"testing"
)

func TestParseFilter(t *testing.T) {
	t.Parallel()
	accepted := []struct {
		s    string
		r    Resource
		want Filter
	}{
		{`userName eq "ann@example.com"`, Users, Filter{"userName", "ann@example.com"}},
		{`externalId eq "00ujl29u0le5T6Aj10h7"`, Users, Filter{"externalId", "00ujl29u0le5T6Aj10h7"}},
		{`id eq "4b1c1a2e-1111-4222-8333-444455556666"`, Users, Filter{"id", "4b1c1a2e-1111-4222-8333-444455556666"}},
		{`displayName eq "Sales"`, Groups, Filter{"displayName", "Sales"}},
		{`externalId eq "g1"`, Groups, Filter{"externalId", "g1"}},
		{`id eq "x"`, Groups, Filter{"id", "x"}},

		{`USERNAME EQ "a"`, Users, Filter{"userName", "a"}},
		{`userName Eq "a"`, Users, Filter{"userName", "a"}},
		{`  userName   eq    "a"  `, Users, Filter{"userName", "a"}},
		{`userName eq "a \"quoted\" \\ é"`, Users, Filter{"userName", `a "quoted" \ é`}},
		{`userName eq ""`, Users, Filter{"userName", ""}},
		{`urn:ietf:params:scim:schemas:core:2.0:User:userName eq "a"`, Users, Filter{"userName", "a"}},
		{``, Users, Filter{}},
		{`   `, Groups, Filter{}},
	}
	for _, c := range accepted {
		got, err := ParseFilter(c.s, c.r)
		if err != nil || got != c.want {
			t.Errorf("ParseFilter(%q) = %+v, %v; want %+v", c.s, got, err, c.want)
		}
	}

	refused := []struct {
		s string
		r Resource
	}{
		{`userName eq "a" and active eq true`, Users},
		{`userName co "a"`, Users},
		{`userName sw "a"`, Users},
		{`emails.value eq "a"`, Users},
		{`emails[type eq "work"].value eq "a"`, Users},
		{`displayName eq "x"`, Users},
		{`userName eq "x"`, Groups},
		{`members eq "x"`, Groups},
		{`userName eq a`, Users},
		{`userName eq "a`, Users},
		{`userName eq "a\"`, Users},
		{`userName eq "a\x"`, Users},
		{`userNameeq "a"`, Users},
		{`userName eq"a"`, Users},
		{`userName`, Users},
		{`userName eq`, Users},
		{`eq "a"`, Users},
		{`(userName eq "a")`, Users},
		{`not userName eq "a"`, Users},
		{`userName pr`, Users},
		{`userName eq "a` + "\n" + `"`, Users},
		{`userName eq "` + strings.Repeat("a", MaxFilter) + `"`, Users},
		{`userName eq "a"`, Resource(0)},
	}
	for _, c := range refused {
		_, err := ParseFilter(c.s, c.r)
		wantError(t, err, 400, "invalidFilter")
	}

	// The refusal names where the filter went wrong.
	_, err := ParseFilter(`userName co "a"`, Users)
	if e, ok := err.(*Error); !ok || !strings.Contains(e.Detail, "byte 9") {
		t.Errorf("the refusal does not name the position: %v", err)
	}

	limit := `userName eq "` + strings.Repeat("a", MaxFilter-len(`userName eq ""`)) + `"`
	if f, err := ParseFilter(limit, Users); err != nil || len(f.Value) != MaxFilter-len(`userName eq ""`) {
		t.Errorf("a filter of MaxFilter bytes: %v", err)
	}
}

func TestParsePage(t *testing.T) {
	t.Parallel()
	cases := []struct {
		q    string
		want Page
	}{
		{``, Page{1, DefaultCount}},
		{`count=500`, Page{1, MaxCount}},
		{`count=200`, Page{1, 200}},
		{`count=-1`, Page{1, 0}},
		{`count=0`, Page{1, 0}},
		{`count=7&startIndex=3`, Page{3, 7}},
		{`startIndex=0`, Page{1, DefaultCount}},
		{`startIndex=-5`, Page{1, DefaultCount}},
		{`startindex=4&COUNT=2`, Page{4, 2}},
		{`count=&startIndex=`, Page{1, DefaultCount}},
		{`count=99999999999999999999999`, Page{1, MaxCount}},
		{`count=-99999999999999999999999`, Page{1, 0}},
		{`startIndex=250001`, Page{MaxStartIndex, DefaultCount}},
		{`startIndex=250002`, Page{MaxStartIndex, DefaultCount}},
		{`startIndex=9223372036854775807`, Page{MaxStartIndex, DefaultCount}},
		{`startIndex=99999999999999999999999`, Page{MaxStartIndex, DefaultCount}},
		{`startIndex=-99999999999999999999999`, Page{1, DefaultCount}},
		{`startIndex=250000&count=5`, Page{250000, 5}},
	}
	for _, c := range cases {
		q, _ := url.ParseQuery(c.q)
		got, err := ParsePage(q)
		if err != nil || got != c.want {
			t.Errorf("ParsePage(%q) = %+v, %v; want %+v", c.q, got, err, c.want)
		}
	}
	for _, bad := range []string{`count=x`, `startIndex=1.5`, `startIndex=x`, `count=+`, `count=- 1`, `count=1e3`} {
		q, _ := url.ParseQuery(bad)
		_, err := ParsePage(q)
		wantError(t, err, 400, "invalidValue")
	}
}

func TestExcludes(t *testing.T) {
	t.Parallel()
	for q, want := range map[string]bool{
		`excludedAttributes=members`:                                             true,
		`excludedAttributes=MEMBERS`:                                             true,
		`excludedattributes=members`:                                             true,
		`excludedAttributes=meta,%20members`:                                     true,
		`excludedAttributes=urn:ietf:params:scim:schemas:core:2.0:Group:members`: true,
		`excludedAttributes=meta`:                                                false,
		`excludedAttributes=membersx`:                                            false,
		`attributes=members`:                                                     false,
		``:                                                                       false,
	} {
		v, _ := url.ParseQuery(q)
		if got := Excludes(v, "members"); got != want {
			t.Errorf("Excludes(%q) = %v", q, got)
		}
	}
}
