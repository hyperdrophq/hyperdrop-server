package scim

import (
	"fmt"
	"reflect"
	"slices"
	"testing"
)

// testID is the i-th id of a test group, a valid id.
func testID(i int) string { return fmt.Sprintf("%08x-0000-4000-8000-%012x", i, i) }

// memberPatchAgrees applies ops to a group of the members stored through
// ApplyGroupPatch and, when GroupMemberPatch takes them, through Apply, and
// fails t unless both refuse alike or reach the same members. Apply may ask
// only about the ids the patch names (IDs). It answers whether
// GroupMemberPatch took ops.
func memberPatchAgrees(t *testing.T, stored []string, ops []Op) bool {
	t.Helper()
	g := Group{DisplayName: "Sales", ExternalID: "g1", Members: slices.Clone(stored)}
	fullErr := ApplyGroupPatch(&g, ops)
	p, ok := GroupMemberPatch(ops)
	if !ok {
		return false
	}
	named := map[string]bool{}
	for _, id := range p.IDs() {
		if named[id] {
			t.Fatalf("IDs names %q twice", id)
		}
		named[id] = true
	}
	member := make(map[string]bool, len(stored))
	for _, id := range stored {
		member[id] = true
	}
	add, remove, err := p.Apply(Group{DisplayName: "Sales", ExternalID: "g1"}, len(stored), func(id string) bool {
		if !named[id] {
			t.Fatalf("Apply asked about %q, which the patch does not name", id)
		}
		return member[id]
	})
	if !reflect.DeepEqual(err, fullErr) {
		t.Fatalf("Apply refused %#v, ApplyGroupPatch %#v", err, fullErr)
	}
	if err != nil {
		if add != nil || remove != nil {
			t.Fatalf("a refused Apply answered add %q remove %q", add, remove)
		}
		return true
	}
	for _, id := range add {
		if member[id] {
			t.Fatalf("Apply adds %q, already a member", id)
		}
		member[id] = true
	}
	for _, id := range remove {
		if !member[id] || slices.Contains(add, id) {
			t.Fatalf("Apply removes %q, no member", id)
		}
		delete(member, id)
	}
	want := map[string]bool{}
	for _, id := range g.Members {
		want[id] = true
	}
	if !reflect.DeepEqual(member, want) {
		t.Fatalf("Apply reaches %v, ApplyGroupPatch %v", member, want)
	}
	return true
}

func TestAMemberPatchAgreesWithTheWholeGroup(t *testing.T) {
	t.Parallel()
	a, b, c := testID(1), testID(2), testID(3)
	stored := []string{a, b}
	for _, tc := range []struct {
		name  string
		ops   string
		delta bool
	}{
		{"authentik's add", `{"op":"add","path":"members","value":[{"value":"` + c + `"}]}`, true},
		{"authentik's remove", `{"op":"remove","path":"members[value eq \"` + a + `\"]"}`, true},
		{"Entra's Add", `{"op":"Add","path":"members","value":[{"$ref":null,"value":"` + c + `"}]}`, true},
		{"Entra's Remove", `{"op":"Remove","path":"members","value":[{"value":"` + a + `"}]}`, true},
		{"Okta's remove and add", `{"op":"remove","path":"members[value eq \"` + a + `\"]"},{"op":"add","path":"members","value":[{"value":"` + c + `","display":"cat"}]}`, true},
		{"an add of one object", `{"op":"add","path":"members","value":{"value":"` + c + `"}}`, true},
		{"a path-less add", `{"op":"add","value":{"members":[{"value":"` + c + `"}]}}`, true},
		{"a schema-named path", `{"op":"add","path":"urn:ietf:params:scim:schemas:core:2.0:Group:members","value":[{"value":"` + c + `"}]}`, true},
		{"an add of a member", `{"op":"add","path":"members","value":[{"value":"` + a + `"}]}`, true},
		{"a remove of no member", `{"op":"remove","path":"members","value":[{"value":"` + c + `"}]}`, true},
		{"a filter naming no member", `{"op":"remove","path":"members[value eq \"` + c + `\"]"}`, true},
		{"a filter naming no id", `{"op":"remove","path":"members[value eq \"x\"]"}`, true},
		{"a filter in capitals", `{"op":"remove","path":"MEMBERS[VALUE EQ \"` + a + `\"]"}`, true},
		{"an add then a remove", `{"op":"add","path":"members","value":[{"value":"` + c + `"}]},{"op":"remove","path":"members[value eq \"` + c + `\"]"}`, true},
		{"a remove then an add", `{"op":"remove","path":"members","value":[{"value":"` + a + `"}]},{"op":"add","path":"members","value":[{"value":"` + a + `"}]}`, true},
		{"unusable values", `{"op":"add","path":"members","value":[{"value":"x"},{"value":5},{"value":"` + c + `"},{"value":"` + c + `"}]}`, true},
		{"an empty remove", `{"op":"remove","path":"members","value":[]}`, true},
		{"a value that is no list", `{"op":"add","path":"members","value":"x"}`, true},
		{"a refusal after an add", `{"op":"add","path":"members","value":[{"value":"` + c + `"}]},{"op":"add","path":"members","value":7}`, true},
		{"a path-less remove", `{"op":"remove","value":{"members":[]}}`, true},
		{"a path-less value that is no object", `{"op":"add","value":[1]}`, true},

		{"a replace of members", `{"op":"replace","path":"members","value":[{"value":"` + c + `"}]}`, false},
		{"a remove of every member", `{"op":"remove","path":"members"}`, false},
		{"a remove of null", `{"op":"remove","path":"members","value":null}`, false},
		{"a rename", `{"op":"replace","path":"displayName","value":"Ops"}`, false},
		{"a path-less rename beside members", `{"op":"add","value":{"members":[{"value":"` + c + `"}],"displayName":"Ops"}}`, false},
		{"Okta's path-less replace", `{"op":"replace","value":{"id":"x","displayName":"Sales"}}`, false},
		{"an externalId", `{"op":"add","path":"members","value":[{"value":"` + c + `"}]},{"op":"replace","path":"externalId","value":"g2"}`, false},
		{"a sub-attribute", `{"op":"remove","path":"members.value","value":[{"value":"` + a + `"}]}`, false},
		{"a filtered add", `{"op":"add","path":"members[value eq \"` + c + `\"]"}`, false},
		{"another path", `{"op":"add","path":"owners","value":[{"value":"` + c + `"}]}`, false},
		{"a path that does not parse", `{"op":"add","path":"members[","value":[]}`, false},
	} {
		ops, err := DecodePatch([]byte(patchOf(tc.ops)))
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if got := memberPatchAgrees(t, stored, ops); got != tc.delta {
			t.Errorf("%s: GroupMemberPatch took it: %v, want %v", tc.name, got, tc.delta)
		}
	}
	if _, ok := GroupMemberPatch(nil); ok {
		t.Error("GroupMemberPatch took a patch of no operation")
	}
}

func TestAMemberPatchKeepsTheBound(t *testing.T) {
	t.Parallel()
	full := make([]string, MaxMembers)
	for i := range full {
		full[i] = testID(i)
	}
	inside, outside := full[0], testID(MaxMembers)
	for _, tc := range []struct {
		name    string
		ops     string
		refused bool
	}{
		{"an add past the bound", `{"op":"add","path":"members","value":[{"value":"` + outside + `"}]}`, true},
		{"an add of a member", `{"op":"add","path":"members","value":[{"value":"` + inside + `"}]}`, false},
		{"a remove by a filter, then an add", `{"op":"remove","path":"members[value eq \"` + inside + `\"]"},{"op":"add","path":"members","value":[{"value":"` + outside + `"}]}`, false},
		{"a remove, then an add", `{"op":"remove","path":"members","value":[{"value":"` + inside + `"}]},{"op":"add","path":"members","value":[{"value":"` + outside + `"}]}`, false},
		{"an add, then a remove", `{"op":"add","path":"members","value":[{"value":"` + outside + `"}]},{"op":"remove","path":"members[value eq \"` + inside + `\"]"}`, true},
	} {
		ops, err := DecodePatch([]byte(patchOf(tc.ops)))
		if err != nil {
			t.Fatal(err)
		}
		if !memberPatchAgrees(t, full, ops) {
			t.Fatalf("%s: GroupMemberPatch did not take it", tc.name)
		}
		p, _ := GroupMemberPatch(ops)
		if _, _, err := p.Apply(Group{DisplayName: "Sales"}, len(full), func(id string) bool { return id != outside }); (err != nil) != tc.refused {
			t.Errorf("%s: refused %v, want %v", tc.name, err, tc.refused)
		}
	}
}
