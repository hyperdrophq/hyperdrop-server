package scim

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// fuzzRefusal fails t unless err is a 400 *Error.
func fuzzRefusal(t *testing.T, err error) {
	t.Helper()
	var e *Error
	if !errors.As(err, &e) || e.Status != 400 || e.Type == "" {
		t.Fatalf("a refusal that is not a 400 *Error with a scimType: %#v", err)
	}
}

// checkMembers fails t unless every member is a valid id, once.
func checkMembers(t *testing.T, members []string) {
	t.Helper()
	seen := map[string]bool{}
	for _, m := range members {
		if !ValidID(m) || seen[m] {
			t.Fatalf("members %q: %q is not a valid id or is listed twice", members, m)
		}
		seen[m] = true
	}
	if len(members) > MaxMembers {
		t.Fatalf("%d members", len(members))
	}
}

// userAttrs is each string attribute of u with the Attrs bit naming it.
func userAttrs(u *User) []struct {
	a Attrs
	v string
} {
	return []struct {
		a Attrs
		v string
	}{{AttrUserName, u.UserName}, {AttrExternalID, u.ExternalID}, {AttrDisplayName, u.DisplayName},
		{AttrGivenName, u.GivenName}, {AttrFamilyName, u.FamilyName}, {AttrFormatted, u.Formatted}, {AttrEmail, u.Email}}
}

// fuzzCheckSentBody fails t unless a decoded user holds a value only for an
// attribute it marks sent, and marks active exactly when it holds one.
func fuzzCheckSentBody(t *testing.T, u User) {
	t.Helper()
	for _, f := range userAttrs(&u) {
		if f.v != "" && !u.Sent.Has(f.a) {
			t.Fatalf("a decoded user holds %q for an attribute not marked sent (%b)", f.v, u.Sent)
		}
	}
	if (u.Active != nil) != u.Sent.Has(AttrActive) {
		t.Fatalf("a decoded user's active %v against sent %b", u.Active, u.Sent)
	}
}

// fuzzCheckSentPatch fails t unless every attribute a patch changed from
// before to after is marked sent in after.
func fuzzCheckSentPatch(t *testing.T, before, after User) {
	t.Helper()
	was, now := userAttrs(&before), userAttrs(&after)
	for i := range was {
		if was[i].v != now[i].v && !after.Sent.Has(now[i].a) {
			t.Fatalf("a patch changed %q to %q without marking it sent (%b)", was[i].v, now[i].v, after.Sent)
		}
	}
	if *before.Active != *after.Active && !after.Sent.Has(AttrActive) {
		t.Fatal("a patch changed active without marking it sent")
	}
}

// fuzzCheckUser fails t unless u is a user this package may accept.
func fuzzCheckUser(t *testing.T, u User) {
	t.Helper()
	if u.UserName == "" || len(u.UserName) > MaxString || invisible(u.UserName) {
		t.Fatalf("an accepted user's userName is %q", u.UserName)
	}
	if u.DisplayName != "" && invisible(u.DisplayName) {
		t.Fatalf("an accepted user's displayName is %q", u.DisplayName)
	}
	for _, s := range []string{u.ExternalID, u.DisplayName, u.GivenName, u.FamilyName, u.Formatted} {
		if checkString("field", s, MaxString) != nil {
			t.Fatalf("an accepted user holds %q", s)
		}
	}
	if checkString("email", u.Email, MaxEmail) != nil {
		t.Fatalf("an accepted user's email is %q", u.Email)
	}
}

func seedTestdata(f *testing.F) {
	for _, name := range []string{"okta-create-user.json", "entra-create-user.json"} {
		b, err := os.ReadFile(filepath.Join("testdata", name))
		if err != nil {
			f.Fatal(err)
		}
		f.Add(b)
	}
}

func FuzzDecodeUser(f *testing.F) {
	seedTestdata(f)
	for _, s := range []string{
		`{"USERNAME":"a","active":"False","emails":[{"value":"a@x","primary":"true"},{"value":"b@x","primary":true}]}`,
		`{"userName":"a","name":{"givenName":"\u0000"}}`,
		`{"userName":5}`, `[]`, `{"userName":"a","active":null}`,
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, body []byte) {
		u, err := DecodeUser(body)
		if err != nil {
			fuzzRefusal(t, err)
			return
		}
		fuzzCheckUser(t, u)
		fuzzCheckSentBody(t, u)
	})
}

func FuzzDecodeGroup(f *testing.F) {
	for _, s := range []string{
		`{"displayName":"Sales","members":[{"value":"4b1c1a2e-1111-4222-8333-444455556666"},{"value":"x"},{"value":"4b1c1a2e-1111-4222-8333-444455556666"}]}`,
		`{"DISPLAYNAME":"a","members":{"value":"4b1c1a2e-1111-4222-8333-444455556666"}}`,
		`{"displayName":"a","members":null}`, `{"displayName":""}`, `{}`,
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, body []byte) {
		g, err := DecodeGroup(body)
		if err != nil {
			fuzzRefusal(t, err)
			return
		}
		if invisible(g.DisplayName) || checkString("displayName", g.DisplayName, MaxString) != nil || checkString("externalId", g.ExternalID, MaxString) != nil {
			t.Fatalf("an accepted group: %+v", g)
		}
		checkMembers(t, g.Members)
		if (g.ExternalID != "" && !g.Sent.Has(AttrExternalID)) || (len(g.Members) > 0 && !g.Sent.Has(AttrMembers)) {
			t.Fatalf("a decoded group holds a value not marked sent: %+v", g)
		}
	})
}

func FuzzFilter(f *testing.F) {
	for _, s := range []string{
		`userName eq "a"`, `EXTERNALID  Eq  "a\"b"`, `displayName eq "x"`, `id eq "😀"`,
		`userName eq "a" and active eq true`, `members[value eq "x"]`, `userName eq "\`, ``,
	} {
		f.Add(s)
	}
	allowed := map[Resource][]string{Users: {"userName", "externalId", "id"}, Groups: {"displayName", "externalId", "id"}}
	f.Fuzz(func(t *testing.T, s string) {
		for _, r := range []Resource{Users, Groups} {
			got, err := ParseFilter(s, r)
			if err != nil {
				var e *Error
				if !errors.As(err, &e) || e.Status != 400 || e.Type != "invalidFilter" {
					t.Fatalf("ParseFilter(%q) refused with %#v", s, err)
				}
				continue
			}
			if got.Attr == "" && got.Value != "" || got.Attr != "" && !slices.Contains(allowed[r], got.Attr) {
				t.Fatalf("ParseFilter(%q, %d) = %+v", s, r, got)
			}
			if len(s) > MaxFilter {
				t.Fatalf("a filter of %d bytes was accepted", len(s))
			}
		}
	})
}

func FuzzPatch(f *testing.F) {
	for _, s := range []string{
		patchOf(`{"op":"Replace","path":"active","value":"False"}`),
		patchOf(`{"op":"replace","value":{"active":false,"name.givenName":"x","urn:x:employeeNumber":"1"}}`),
		patchOf(`{"op":"replace","path":"emails[type eq \"work\"].value","value":"a@x"}`),
		patchOf(`{"op":"remove","path":"members[value eq \"4b1c1a2e-1111-4222-8333-444455556666\"]"}`),
		patchOf(`{"op":"Remove","path":"members","value":[{"$ref":null,"value":"4b1c1a2e-1111-4222-8333-444455556666"}]}`),
		patchOf(`{"op":"add","path":"members","value":[{"value":"5c2d2b3f-2222-4333-9444-555566667777"},{"value":"x"}]}`),
		patchOf(`{"op":"replace","path":"members","value":{"value":"5c2d2b3f-2222-4333-9444-555566667777"}}`),
		patchOf(`{"op":"remove","path":"userName"}`),
		patchOf(`{"op":"replace","value":{"displayName":"G","members":[]}}`),
		patchOf(`{"op":"add","path":"members","value":[{"value":"5c2d2b3f-2222-4333-9444-555566667777"}]},{"op":"remove","path":"members[value eq \"5c2d2b3f-2222-4333-9444-555566667777\"]"}`),
		patchOf(`{"op":"add","value":{"members":[{"value":"4b1c1a2e-1111-4222-8333-444455556666"}]}},{"op":"add","path":"members","value":"x"}`),
		patchOf(`{"op":"replace","path":"name","value":` + nested(200) + `}`),
		patchOf(`{"op":"replace","value":{"name":` + nested(200) + `,"active":false}}`),
		patchOf(`{"op":"replace","path":"active","value":false},{"op":"replace","path":"name.formatted","value":"\u202e"}`),
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, body []byte) {
		ops, err := DecodePatch(body)
		if err != nil {
			fuzzRefusal(t, err)
			return
		}
		if len(ops) > MaxOps {
			t.Fatalf("%d operations accepted", len(ops))
		}
		u := User{UserName: "ann@example.com", DisplayName: "Ann", Email: "ann@example.com", Active: boolPtr(true)}
		before := u
		if err := ApplyUserPatch(&u, ops); err != nil {
			fuzzRefusal(t, err)
			if u != before {
				t.Fatalf("a refused patch changed the user: %+v", u)
			}
		} else {
			fuzzCheckUser(t, u)
			fuzzCheckSentPatch(t, before, u)
		}

		g := Group{DisplayName: "Sales", ExternalID: "g1", Members: []string{"4b1c1a2e-1111-4222-8333-444455556666", "6d3e3c40-3333-4444-a555-666677778888"}}
		gBefore := Group{DisplayName: g.DisplayName, ExternalID: g.ExternalID, Members: slices.Clone(g.Members)}
		if err := ApplyGroupPatch(&g, ops); err != nil {
			fuzzRefusal(t, err)
			if g.ID != gBefore.ID || g.DisplayName != gBefore.DisplayName || g.ExternalID != gBefore.ExternalID || !slices.Equal(g.Members, gBefore.Members) {
				t.Fatalf("a refused patch changed the group: %+v", g)
			}
		} else if invisible(g.DisplayName) || checkString("displayName", g.DisplayName, MaxString) != nil {
			t.Fatalf("an accepted group patch left %+v", g)
		} else if (g.DisplayName != gBefore.DisplayName && !g.Sent.Has(AttrDisplayName)) ||
			(g.ExternalID != gBefore.ExternalID && !g.Sent.Has(AttrExternalID)) ||
			(!slices.Equal(g.Members, gBefore.Members) && !g.Sent.Has(AttrMembers)) {
			t.Fatalf("an accepted group patch changed an attribute it did not mark sent: %+v", g)
		}
		checkMembers(t, g.Members)
		memberPatchAgrees(t, gBefore.Members, ops)
	})
}
