package scim

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

// patchUser decodes body and applies it to a copy of u.
func patchUser(t *testing.T, u User, body string) (User, error) {
	t.Helper()
	ops, err := DecodePatch([]byte(body))
	if err != nil {
		return u, err
	}
	err = ApplyUserPatch(&u, ops)
	return u, err
}

func patchGroup(t *testing.T, g Group, body string) (Group, error) {
	t.Helper()
	ops, err := DecodePatch([]byte(body))
	if err != nil {
		return g, err
	}
	g.Members = slices.Clone(g.Members)
	err = ApplyGroupPatch(&g, ops)
	return g, err
}

func patchOf(ops string) string {
	return `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[` + ops + `]}`
}

func baseUser() User {
	return User{UserName: "ann@example.com", DisplayName: "Ann", GivenName: "Ann", FamilyName: "Lee",
		ExternalID: "e-ann", Email: "ann@example.com", Active: boolPtr(true)}
}

func TestPatchShapes(t *testing.T) {
	t.Parallel()

	disables := map[string]string{
		"Entra without aadOptscim062020": patchOf(`{"op":"Replace","path":"active","value":"False"}`),
		"Entra with aadOptscim062020":    patchOf(`{"op":"replace","path":"active","value":false}`),
		"Okta's path-less replace":       patchOf(`{"op":"replace","value":{"active":false}}`),
		"upper-case op and path":         patchOf(`{"OP":"REPLACE","PATH":"ACTIVE","VALUE":"FALSE"}`),
		"lower-case operations key":      `{"operations":[{"op":"Add","path":"active","value":false}]}`,
	}
	for name, body := range disables {
		u, err := patchUser(t, baseUser(), body)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if u.Active == nil || *u.Active {
			t.Fatalf("%s: active is %v", name, deref(u.Active))
		}
		if u.UserName != "ann@example.com" || u.Email != "ann@example.com" {
			t.Fatalf("%s: touched more than active: %+v", name, u)
		}
	}

	u, err := patchUser(t, User{UserName: "a", Active: boolPtr(false)}, patchOf(`{"op":"Replace","path":"active","value":"True"}`))
	if err != nil || u.Active == nil || !*u.Active {
		t.Fatalf("enable: %+v %v", u, err)
	}

	t.Run("the work email", func(t *testing.T) {
		u, err := patchUser(t, baseUser(), patchOf(`{"op":"replace","path":"emails[type eq \"work\"].value","value":"new@example.com"}`))
		if err != nil || u.Email != "new@example.com" {
			t.Fatalf("%+v %v", u, err)
		}
		u, err = patchUser(t, baseUser(), patchOf(`{"op":"Add","path":"EMAILS[TYPE EQ \"Work\"].VALUE","value":"b@example.com"}`))
		if err != nil || u.Email != "b@example.com" {
			t.Fatalf("any case: %+v %v", u, err)
		}
		u, err = patchUser(t, baseUser(), patchOf(`{"op":"replace","path":"emails","value":[{"value":"x@example.com","type":"work"},{"value":"p@example.com","primary":true}]}`))
		if err != nil || u.Email != "p@example.com" {
			t.Fatalf("emails replaced: %+v %v", u, err)
		}
		u, err = patchUser(t, baseUser(), patchOf(`{"op":"remove","path":"emails[type eq \"work\"].value"}`))
		if err != nil || u.Email != "" {
			t.Fatalf("removed: %+v %v", u, err)
		}
		u, err = patchUser(t, baseUser(), patchOf(`{"op":"replace","path":"emails[type eq \"home\"].value","value":"h@example.com"}`))
		if err != nil || u.Email != "ann@example.com" {
			t.Fatalf("a home email is not kept: %+v %v", u, err)
		}
	})

	t.Run("the other paths", func(t *testing.T) {
		u, err := patchUser(t, baseUser(), patchOf(`
			{"op":"replace","path":"userName","value":"ann2@example.com"},
			{"op":"replace","path":"displayName","value":"Ann Two"},
			{"op":"replace","path":"externalId","value":"e2"},
			{"op":"replace","path":"name.givenName","value":"Anne"},
			{"op":"add","path":"name.formatted","value":"Anne Lee"},
			{"op":"remove","path":"name.familyName"}`))
		if err != nil {
			t.Fatal(err)
		}
		sameUser(t, u, User{UserName: "ann2@example.com", DisplayName: "Ann Two", ExternalID: "e2", GivenName: "Anne",
			Formatted: "Anne Lee", Email: "ann@example.com", Active: boolPtr(true)})

		u, err = patchUser(t, baseUser(), patchOf(`{"op":"replace","path":"urn:ietf:params:scim:schemas:core:2.0:User:displayName","value":"Full"}`))
		if err != nil || u.DisplayName != "Full" {
			t.Fatalf("a path under the core schema: %+v %v", u, err)
		}
		u, err = patchUser(t, baseUser(), patchOf(`{"op":"replace","path":"name","value":{"givenName":"G","FAMILYNAME":"F"}}`))
		if err != nil || u.GivenName != "G" || u.FamilyName != "F" {
			t.Fatalf("name as an object: %+v %v", u, err)
		}
	})

	t.Run("an unknown path is skipped", func(t *testing.T) {
		for _, op := range []string{
			`{"op":"replace","path":"title","value":"Boss"}`,
			`{"op":"add","path":"urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:employeeNumber","value":"7"}`,
			`{"op":"replace","path":"phoneNumbers[type eq \"work\"].value","value":"1"}`,
			`{"op":"remove","path":"roles"}`,
			`{"op":"replace","path":"emails[type eq].value","value":"x"}`,
			`{"op":"replace","path":"name.middleName","value":"M"}`,
		} {
			u, err := patchUser(t, baseUser(), patchOf(op))
			if err != nil {
				t.Fatalf("%s: %v", op, err)
			}
			sameUser(t, u, baseUser())
		}
	})

	t.Run("removing a required attribute", func(t *testing.T) {
		for _, path := range []string{"userName", "active", "USERNAME"} {
			_, err := patchUser(t, baseUser(), patchOf(`{"op":"remove","path":"`+path+`"}`))
			wantError(t, err, 400, "mutability")
		}
		u, err := patchUser(t, baseUser(), patchOf(`{"op":"remove","path":"displayName"}`))
		if err != nil || u.DisplayName != "" {
			t.Fatalf("removing a user's displayName clears it: %+v %v", u, err)
		}
	})

	t.Run("refusals", func(t *testing.T) {
		_, err := patchUser(t, baseUser(), patchOf(`{"op":"move","path":"userName","value":"x"}`))
		wantError(t, err, 400, "invalidSyntax")
		_, err = patchUser(t, baseUser(), patchOf(`{"path":"userName","value":"x"}`))
		wantError(t, err, 400, "invalidSyntax")
		_, err = patchUser(t, baseUser(), `{"Operations":"x"}`)
		wantError(t, err, 400, "invalidSyntax")
		_, err = patchUser(t, baseUser(), `[]`)
		wantError(t, err, 400, "invalidSyntax")

		ops := strings.TrimSuffix(strings.Repeat(`{"op":"replace","path":"title","value":"x"},`, MaxOps+1), ",")
		_, err = patchUser(t, baseUser(), patchOf(ops))
		wantError(t, err, 400, "invalidValue")
		ops = strings.TrimSuffix(strings.Repeat(`{"op":"replace","path":"title","value":"x"},`, MaxOps), ",")
		if _, err = patchUser(t, baseUser(), patchOf(ops)); err != nil {
			t.Fatalf("MaxOps operations: %v", err)
		}

		for _, op := range []string{
			`{"op":"replace","path":"userName","value":""}`,
			`{"op":"replace","path":"userName","value":null}`,
			`{"op":"replace","path":"userName","value":5}`,
			`{"op":"replace","path":"displayName","value":"` + strings.Repeat("x", MaxString+1) + `"}`,
			`{"op":"replace","path":"displayName","value":"a\u202eb"}`,
			`{"op":"replace","path":"userName","value":"a\u2066b"}`,
			`{"op":"replace","path":"active","value":"yes"}`,
			`{"op":"replace","path":"active","value":null}`,
			`{"op":"replace","value":"not an object"}`,
		} {
			_, err := patchUser(t, baseUser(), patchOf(op))
			wantError(t, err, 400, "invalidValue")
		}
		_, err = patchUser(t, baseUser(), patchOf(`{"op":"remove"}`))
		wantError(t, err, 400, "noTarget")
	})

	t.Run("a refused patch changes nothing", func(t *testing.T) {
		u := baseUser()
		ops, err := DecodePatch([]byte(patchOf(`{"op":"replace","path":"displayName","value":"Changed"},{"op":"remove","path":"userName"}`)))
		if err != nil {
			t.Fatal(err)
		}
		if err := ApplyUserPatch(&u, ops); err == nil {
			t.Fatal("accepted")
		}
		sameUser(t, u, baseUser())
	})

	t.Run("a bad externalId is held back and the rest applies", func(t *testing.T) {
		for _, op := range []string{
			`{"op":"replace","path":"externalId","value":"a\tb"}`,
			`{"op":"replace","path":"externalId","value":5}`,
			`{"op":"replace","path":"externalId","value":"` + strings.Repeat("x", MaxString+1) + `"}`,
			`{"op":"replace","value":{"externalId":"e\ufeff"}}`,
		} {
			u, err := patchUser(t, baseUser(), patchOf(op+`,{"op":"replace","path":"active","value":false}`))
			if err != nil || u.ExternalID != "e-ann" || u.Sent.Has(AttrExternalID) || u.Active == nil || *u.Active || u.BadExternalID == nil {
				t.Fatalf("%s: %+v, %v; want the externalId held back and the disable applied", op, u, err)
			}
			wantError(t, u.BadExternalID, 400, "invalidValue")
		}
	})
}

func TestPathlessReplaceWithDottedKeys(t *testing.T) {
	t.Parallel()
	// Entra with aadOptscim062020: one path-less replace of several
	// attributes, beside the work email by its own path.
	u, err := patchUser(t, baseUser(), patchOf(`
		{"op":"replace","value":{
			"displayName":"Ann Lee-Smith",
			"name.givenName":"Annie",
			"name.familyName":"Lee-Smith",
			"urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:employeeNumber":"0042"}},
		{"op":"replace","path":"emails[type eq \"work\"].value","value":"annie@example.com"}`))
	if err != nil {
		t.Fatal(err)
	}
	sameUser(t, u, User{UserName: "ann@example.com", DisplayName: "Ann Lee-Smith", GivenName: "Annie", FamilyName: "Lee-Smith",
		ExternalID: "e-ann", Email: "annie@example.com", Active: boolPtr(true)})

	u, err = patchUser(t, baseUser(), patchOf(`{"op":"Add","value":{"NAME.FAMILYNAME":"X","name":{"formatted":"F"},"id":"ignored","emails":[{"value":"o@example.com"}]}}`))
	if err != nil || u.FamilyName != "X" || u.Formatted != "F" || u.Email != "o@example.com" {
		t.Fatalf("%+v %v", u, err)
	}
}

func TestGroupPatch(t *testing.T) {
	t.Parallel()
	u1, u2, u3 := newUUIDv4(), newUUIDv4(), newUUIDv4()
	base := Group{DisplayName: "Sales", ExternalID: "g1"}

	g, err := patchGroup(t, base, patchOf(fmt.Sprintf(`{"op":"add","path":"members","value":[{"value":%q},{"value":%q}]}`, u1, u2)))
	if err != nil || !slices.Equal(g.Members, []string{u1, u2}) {
		t.Fatalf("add: %+v %v", g, err)
	}
	g, err = patchGroup(t, g, patchOf(fmt.Sprintf(`{"op":"add","path":"members","value":[{"value":%q}]}`, u2)))
	if err != nil || !slices.Equal(g.Members, []string{u1, u2}) {
		t.Fatalf("add again: %+v %v", g, err)
	}

	two := Group{DisplayName: "Sales", Members: []string{u1, u2}}
	for name, body := range map[string]string{
		"Entra without the flag": patchOf(fmt.Sprintf(`{"op":"Remove","path":"members","value":[{"$ref":null,"value":%q}]}`, u1)),
		"Entra with the flag":    patchOf(fmt.Sprintf(`{"op":"remove","path":"members[value eq \"%s\"]"}`, u1)),
		"Okta":                   patchOf(fmt.Sprintf(`{"op":"remove","path":"members[value eq \"%s\"]"}`, u1)),
		"spaces and case":        patchOf(fmt.Sprintf(`{"op":"REMOVE","path":"Members[ Value  EQ \"%s\" ]"}`, u1)),
	} {
		g, err := patchGroup(t, two, body)
		if err != nil || !slices.Equal(g.Members, []string{u2}) {
			t.Fatalf("%s: %+v %v", name, g, err)
		}
	}

	g, err = patchGroup(t, two, patchOf(`{"op":"replace","path":"members","value":[]}`))
	if err != nil || len(g.Members) != 0 {
		t.Fatalf("replace with []: %+v %v", g, err)
	}
	g, err = patchGroup(t, two, patchOf(fmt.Sprintf(`{"op":"replace","path":"members","value":[{"value":%q},{"value":%q}]}`, u3, u1)))
	if err != nil || !slices.Equal(g.Members, []string{u3, u1}) {
		t.Fatalf("replace: %+v %v", g, err)
	}
	g, err = patchGroup(t, two, patchOf(`{"op":"remove","path":"members"}`))
	if err != nil || len(g.Members) != 0 {
		t.Fatalf("remove all: %+v %v", g, err)
	}
	g, err = patchGroup(t, two, patchOf(`{"op":"add","path":"members","value":[{"value":"x"},{"value":"../x"}]}`))
	if err != nil || !slices.Equal(g.Members, []string{u1, u2}) {
		t.Fatalf("a value that is not an id: %+v %v", g, err)
	}
	g, err = patchGroup(t, two, patchOf(`{"op":"remove","path":"members[value eq \"x\"]"}`))
	if err != nil || !slices.Equal(g.Members, []string{u1, u2}) {
		t.Fatalf("removing a value that is not an id: %+v %v", g, err)
	}

	g, err = patchGroup(t, two, patchOf(`{"op":"replace","path":"displayName","value":"Sales EMEA"}`))
	if err != nil || g.DisplayName != "Sales EMEA" || !slices.Equal(g.Members, []string{u1, u2}) {
		t.Fatalf("rename: %+v %v", g, err)
	}
	g, err = patchGroup(t, two, patchOf(`{"op":"replace","value":{"id":"x","displayName":"Okta's rename"}}`))
	if err != nil || g.DisplayName != "Okta's rename" {
		t.Fatalf("path-less rename: %+v %v", g, err)
	}
	g, err = patchGroup(t, two, patchOf(`{"op":"replace","path":"description","value":"x"}`))
	if err != nil || g.DisplayName != "Sales" {
		t.Fatalf("an unknown path: %+v %v", g, err)
	}
	_, err = patchGroup(t, two, patchOf(`{"op":"remove","path":"displayName"}`))
	wantError(t, err, 400, "mutability")
	_, err = patchGroup(t, two, patchOf(`{"op":"replace","path":"displayName","value":""}`))
	wantError(t, err, 400, "invalidValue")
}

func TestABadOptionalValueIsDropped(t *testing.T) {
	t.Parallel()
	long := strings.Repeat("x", MaxString+1)

	// A disable beside a name too long to keep: the disable applies.
	u, err := patchUser(t, baseUser(), patchOf(`
		{"op":"replace","path":"active","value":false},
		{"op":"replace","path":"name.formatted","value":"`+long+`"}`))
	if err != nil {
		t.Fatal(err)
	}
	want := baseUser()
	want.Active = boolPtr(false)
	sameUser(t, u, want)

	u, err = patchUser(t, User{UserName: "a", Formatted: "Kept", Active: boolPtr(true)}, patchOf(
		`{"op":"replace","value":{"active":false,"name.formatted":"`+long+`"}}`))
	if err != nil || u.Active == nil || *u.Active || u.Formatted != "Kept" {
		t.Fatalf("path-less: %+v %v", u, err)
	}

	for _, op := range []string{
		`{"op":"replace","path":"name.givenName","value":"a\nb"}`,
		`{"op":"replace","path":"name.familyName","value":"L\u202e"}`,
		`{"op":"replace","path":"name.givenName","value":5}`,
		`{"op":"replace","path":"name","value":"x"}`,
		`{"op":"replace","path":"name","value":{"givenName":{"a":1},"familyName":[]}}`,
		`{"op":"replace","path":"emails[type eq \"work\"].value","value":"` + strings.Repeat("x", MaxEmail+1) + `"}`,
		`{"op":"replace","path":"emails[type eq \"work\"].value","value":"a\u0000@x"}`,
		`{"op":"replace","path":"emails","value":[{"value":"bad\u202e@x","type":"work"}]}`,
		`{"op":"replace","path":"emails","value":"x"}`,
		`{"op":"add","path":"emails","value":[]}`,
	} {
		u, err := patchUser(t, baseUser(), patchOf(op+`,{"op":"replace","path":"active","value":"False"}`))
		if err != nil {
			t.Fatalf("%s: %v", op, err)
		}
		want := baseUser()
		want.Active = boolPtr(false)
		sameUser(t, u, want)
	}

	u, err = patchUser(t, baseUser(), patchOf(`{"op":"replace","path":"emails","value":[]}`))
	if err != nil || u.Email != "" {
		t.Fatalf("a replace by an empty list clears the email: %+v %v", u, err)
	}
}

// nested is a JSON value depth objects deep, each holding the next under the
// empty key.
func nested(depth int) string {
	return strings.Repeat(`{"":`, depth) + `1` + strings.Repeat(`}`, depth)
}

// A nested value under name is skipped unread: applying it costs as many
// allocations at depth 9,000 as at depth 10. Not parallel, so no other test
// allocates while AllocsPerRun counts.
func TestANestedNameIsCheap(t *testing.T) {
	cost := func(depth int) float64 {
		bodies := []string{
			patchOf(`{"op":"replace","path":"name","value":` + nested(depth) + `}`),
			patchOf(`{"op":"replace","value":{"name":` + nested(depth) + `}}`),
			patchOf(`{"op":"add","path":"name","value":{"givenName":` + nested(depth) + `}}`),
		}
		var ops [][]Op
		for _, b := range bodies {
			o, err := DecodePatch([]byte(b))
			if err != nil {
				t.Fatalf("depth %d: %v", depth, err)
			}
			ops = append(ops, o)
		}
		return testing.AllocsPerRun(5, func() {
			for _, o := range ops {
				u := baseUser()
				if err := ApplyUserPatch(&u, o); err != nil {
					t.Fatal(err)
				}
			}
		})
	}
	shallow, deep := cost(10), cost(9000)
	if deep > shallow+50 || deep > 500 {
		t.Fatalf("applying a name nested 9,000 deep takes %.0f allocations, %.0f at depth 10", deep, shallow)
	}
}
