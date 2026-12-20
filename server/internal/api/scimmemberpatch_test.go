package api

import (
	"reflect"
	"slices"
	"sync"
	"testing"
	"time"

	"hyperdrop/server/internal/metadb"
	"hyperdrop/server/internal/scim"
)

// groupWriteStore is the store, recording which write each group update
// took: "members" for SCIMPatchGroupMembers, "whole" for SCIMUpdateGroup.
type groupWriteStore struct {
	scimStore
	mu    sync.Mutex
	taken []string
	asked []bool // whether each member write was asked for the members
}

func (s *groupWriteStore) took(w string) {
	s.mu.Lock()
	s.taken = append(s.taken, w)
	s.mu.Unlock()
}

// last is the write the latest group update took, "" for none.
func (s *groupWriteStore) last() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.taken) == 0 {
		return ""
	}
	return s.taken[len(s.taken)-1]
}

func (s *groupWriteStore) SCIMUpdateGroup(providerID, id string, change func(*metadb.SCIMGroupInput) error, now time.Time, held metadb.SCIMHeld) (metadb.SCIMGroup, metadb.SCIMEffect, error) {
	s.took("whole")
	return s.scimStore.SCIMUpdateGroup(providerID, id, change, now, held)
}

func (s *groupWriteStore) SCIMPatchGroupMembers(providerID, id string, p scim.MemberPatch, members bool, now time.Time, held metadb.SCIMHeld) (metadb.SCIMGroup, metadb.SCIMEffect, error) {
	s.took("members")
	s.mu.Lock()
	s.asked = append(s.asked, members)
	s.mu.Unlock()
	return s.scimStore.SCIMPatchGroupMembers(providerID, id, p, members, now, held)
}

// A PATCH that only adds and removes named members writes those members
// alone, in each vendor's shape; any other group update writes the whole
// group. Both answer the group.
func TestAMemberPatchWritesOnlyItsMembers(t *testing.T) {
	t.Parallel()
	x := newSCIMFix(t)
	store := &groupWriteStore{scimStore: x.hd.scimStore}
	x.hd.scimStore = store
	ann, bob := x.create(t, "ann@example.com", "s-ann"), x.create(t, "bob@example.com", "s-bob")
	created := wantSCIM(t, "create", x.req(t, "POST", "/scim/v2/Groups", groupBody("Design", ann)), 201)
	id, _ := created["id"].(string)
	members := func(g map[string]any) []string {
		out := []string{}
		list, _ := g["members"].([]any)
		for _, m := range list {
			out = append(out, m.(map[string]any)["value"].(string))
		}
		return out
	}
	both := []string{ann, bob}
	slices.Sort(both)
	for _, tc := range []struct {
		name, body string
		write      string
		members    []string
	}{
		{"Authentik's add", patchBody("add", "members", []map[string]string{{"value": bob}}), "members", both},
		{"Authentik's remove", patchBody("remove", `members[value eq "`+bob+`"]`, nil), "members", []string{ann}},
		{"Entra's Add", patchBody("Add", "members", []map[string]any{{"$ref": nil, "value": bob}}), "members", both},
		{"Entra's Remove", patchBody("Remove", "members", []map[string]string{{"value": ann}}), "members", []string{bob}},
		{"a replace of members", patchBody("replace", "members", []map[string]string{{"value": ann}}), "whole", []string{ann}},
		{"a rename", patchBody("replace", "displayName", "Design Team"), "whole", []string{ann}},
	} {
		got := wantSCIM(t, tc.name, x.req(t, "PATCH", "/scim/v2/Groups/"+id, tc.body), 200)
		if w := store.last(); w != tc.write {
			t.Errorf("%s took the %q write, want %q", tc.name, w, tc.write)
		}
		if !slices.Equal(members(got), tc.members) {
			t.Errorf("%s answered members %q, want %q", tc.name, members(got), tc.members)
		}
	}
	wantSCIMError(t, "a refused add", x.req(t, "PATCH", "/scim/v2/Groups/"+id, patchBody("add", "members", "x")), 400, "invalidValue")
	wantSCIMError(t, "an unknown group", x.req(t, "PATCH", "/scim/v2/Groups/"+scimtestID,
		patchBody("add", "members", []map[string]string{{"value": bob}})), 404, "")
}

// A member PATCH under excludedAttributes=members reads no members for its
// answer and answers what a read of the group under it answers, as the
// whole-group write does.
func TestAMemberPatchLeavingOutMembersReadsNone(t *testing.T) {
	t.Parallel()
	x := newSCIMFix(t)
	store := &groupWriteStore{scimStore: x.hd.scimStore}
	x.hd.scimStore = store
	ann, bob := x.create(t, "ann@example.com", "s-ann"), x.create(t, "bob@example.com", "s-bob")
	created := wantSCIM(t, "create", x.req(t, "POST", "/scim/v2/Groups", groupBody("Design", ann)), 201)
	id, _ := created["id"].(string)
	for _, tc := range []struct {
		name, body, write string
	}{
		{"an add", patchBody("add", "members", []map[string]string{{"value": bob}}), "members"},
		{"a rename", patchBody("replace", "displayName", "Design Team"), "whole"},
	} {
		got := wantSCIM(t, tc.name, x.req(t, "PATCH", "/scim/v2/Groups/"+id+"?excludedAttributes=members", tc.body), 200)
		if w := store.last(); w != tc.write {
			t.Errorf("%s took the %q write, want %q", tc.name, w, tc.write)
		}
		if _, ok := got["members"]; ok {
			t.Errorf("%s answered members: %v", tc.name, got)
		}
		read := wantSCIM(t, "read", x.req(t, "GET", "/scim/v2/Groups/"+id+"?excludedAttributes=members", ""), 200)
		if !reflect.DeepEqual(got, read) {
			t.Errorf("%s answered\n %v\na read answers\n %v", tc.name, got, read)
		}
	}
	wantSCIM(t, "a remove answering members", x.req(t, "PATCH", "/scim/v2/Groups/"+id,
		patchBody("remove", `members[value eq "`+bob+`"]`, nil)), 200)
	store.mu.Lock()
	defer store.mu.Unlock()
	if !slices.Equal(store.asked, []bool{false, true}) {
		t.Errorf("the member writes were asked for the members %v, want [false true]", store.asked)
	}
}

// scimtestID is a valid id no row holds.
const scimtestID = "0b1c1a2e-1111-4222-8333-444455556666"
