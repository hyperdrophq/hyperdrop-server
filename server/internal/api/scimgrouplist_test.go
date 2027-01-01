package api

import (
	"errors"
	"fmt"
	"net/http"
	"slices"
	"sync"
	"testing"

	"hyperdrop/server/internal/metadb"
)

// pagedMembersStore is the fixture's store, refusing to read the members of
// a whole page of groups at once and noting the most members one read of a
// single group answered.
type pagedMembersStore struct {
	*countingSCIMStore
	mu   sync.Mutex
	most int
}

func (s *pagedMembersStore) SCIMGroups(providerID string, f metadb.SCIMFilter, start, count int, members bool) ([]metadb.SCIMGroup, int, error) {
	if members {
		return nil, 0, errors.New("a list read every group's members at once")
	}
	return s.countingSCIMStore.SCIMGroups(providerID, f, start, count, members)
}

func (s *pagedMembersStore) SCIMGroup(providerID, id string, members bool) (metadb.SCIMGroup, error) {
	g, err := s.countingSCIMStore.SCIMGroup(providerID, id, members)
	s.mu.Lock()
	s.most = max(s.most, len(g.Members))
	s.mu.Unlock()
	return g, err
}

// A page of groups answers each group's members as Okta's import reads them,
// yet holds the members of one group at a time, never the whole page's: a
// page of 200 groups of 100,000 members each would otherwise be 20 million
// member objects in one answer's memory.
func TestAGroupListHoldsOneGroupsMembersAtATime(t *testing.T) {
	x := newSCIMFix(t)
	var people []string
	for i := range 3 {
		u := wantSCIM(t, "create", x.req(t, http.MethodPost, "/scim/v2/Users",
			userBody(fmt.Sprintf("p%d@example.com", i), fmt.Sprintf("ext-%d", i), "P", true)), http.StatusCreated)
		people = append(people, u["id"].(string))
	}
	want := map[string][]string{"A": people[:1], "B": people, "C": {}}
	for name, members := range want {
		wantSCIM(t, "create "+name, x.req(t, http.MethodPost, "/scim/v2/Groups", groupBody(name, members...)), http.StatusCreated)
	}
	store := &pagedMembersStore{countingSCIMStore: x.store}
	x.hd.scimStore = store

	list := wantSCIM(t, "list", x.req(t, http.MethodGet, "/scim/v2/Groups?startIndex=1&count=100", ""), http.StatusOK)
	if list["totalResults"] != float64(3) || list["itemsPerPage"] != float64(3) || list["startIndex"] != float64(1) {
		t.Fatalf("list counts: %v", list)
	}
	resources, _ := list["Resources"].([]any)
	if len(resources) != 3 {
		t.Fatalf("%d resources, want 3", len(resources))
	}
	for _, res := range resources {
		g := res.(map[string]any)
		name, _ := g["displayName"].(string)
		var got []string
		for _, m := range g["members"].([]any) {
			got = append(got, m.(map[string]any)["value"].(string))
		}
		slices.Sort(got)
		w := slices.Clone(want[name])
		slices.Sort(w)
		if !slices.Equal(got, w) {
			t.Errorf("group %q members %v, want %v", name, got, w)
		}
		if g["id"] == "" || g["meta"] == nil {
			t.Errorf("group %q lacks its id or meta: %v", name, g)
		}
	}
	if store.most != 3 {
		t.Errorf("the largest single read answered %d members, want 3", store.most)
	}

	bare := wantSCIM(t, "list without members", x.req(t, http.MethodGet,
		"/scim/v2/Groups?excludedAttributes=members", ""), http.StatusOK)
	for _, res := range bare["Resources"].([]any) {
		if _, ok := res.(map[string]any)["members"]; ok {
			t.Errorf("members answered though excluded: %v", res)
		}
	}
	page := wantSCIM(t, "second page", x.req(t, http.MethodGet, "/scim/v2/Groups?startIndex=3&count=2", ""), http.StatusOK)
	if page["totalResults"] != float64(3) || page["itemsPerPage"] != float64(1) || page["startIndex"] != float64(3) {
		t.Errorf("second page counts: %v", page)
	}
	empty := wantSCIM(t, "past the end", x.req(t, http.MethodGet, "/scim/v2/Groups?startIndex=9", ""), http.StatusOK)
	if r, _ := empty["Resources"].([]any); len(r) != 0 || empty["itemsPerPage"] != float64(0) {
		t.Errorf("past the end: %v", empty)
	}
}
