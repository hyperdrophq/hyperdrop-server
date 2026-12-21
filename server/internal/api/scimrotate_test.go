package api

import (
	"net/http"
	"testing"
	"time"

	"hyperdrop/server/internal/metadb"
)

// swappingSCIMStore is the fixture's store, replacing the login's token
// with swap once a request has been admitted and its body read (TouchSCIM
// is the last thing scimAuth does before the route runs), while armed.
type swappingSCIMStore struct {
	*countingSCIMStore
	armed bool
	swap  func() error
}

func (s *swappingSCIMStore) TouchSCIM(providerID string, now time.Time) error {
	if err := s.countingSCIMStore.TouchSCIM(providerID, now); err != nil {
		return err
	}
	if !s.armed {
		return nil
	}
	s.armed = false
	return s.swap()
}

// A request admitted under a token writes nothing once that token is
// rotated or revoked before its write commits: every write checks, in its
// own transaction, that the login still holds the token the request carried.
// So a body held open across a rotation cannot sign a person out, add one,
// or change a group after the administrator replaced the token.
func TestAWriteCommitsOnlyUnderTheTokenStillHeld(t *testing.T) {
	x := newSCIMFix(t)
	x.active(t)
	store := &swappingSCIMStore{countingSCIMStore: x.store}
	x.hd.scimStore = store

	ann := wantSCIM(t, "create ann", x.req(t, http.MethodPost, "/scim/v2/Users",
		userBody("ann@example.com", "ext-ann", "Ann", true)), http.StatusCreated)
	annID := ann["id"].(string)
	team := wantSCIM(t, "create team", x.req(t, http.MethodPost, "/scim/v2/Groups",
		groupBody("Team", annID)), http.StatusCreated)
	teamID := team["id"].(string)

	swaps := map[string]func() error{
		"rotated": func() error { return x.db.SetSCIMToken(x.id, scimTokenHash(newSCIMToken(t)), time.Now()) },
		"revoked": func() error { return x.db.RevokeSCIMToken(x.id, time.Now()) },
	}
	writes := []struct{ name, method, path, body string }{
		{"create user", http.MethodPost, "/scim/v2/Users", userBody("bob@example.com", "ext-bob", "Bob", true)},
		{"patch user", http.MethodPatch, "/scim/v2/Users/" + annID, patchBody("replace", "active", false)},
		{"put user", http.MethodPut, "/scim/v2/Users/" + annID, userBody("ann@example.com", "ext-ann", "Ann", false)},
		{"delete user", http.MethodDelete, "/scim/v2/Users/" + annID, ""},
		{"create group", http.MethodPost, "/scim/v2/Groups", groupBody("Other", annID)},
		{"patch group", http.MethodPatch, "/scim/v2/Groups/" + teamID, patchBody("replace", "displayName", "Renamed")},
		{"put group", http.MethodPut, "/scim/v2/Groups/" + teamID, groupBody("Renamed")},
		{"delete group", http.MethodDelete, "/scim/v2/Groups/" + teamID, ""},
	}
	for how, swap := range swaps {
		for _, w := range writes {
			x.token = x.mint(t)
			x.active(t)
			store.swap, store.armed = swap, true
			wantSCIMError(t, how+": "+w.name, x.req(t, w.method, w.path, w.body), http.StatusUnauthorized, "")
			if store.armed {
				t.Fatalf("%s: %s: the token was never swapped", how, w.name)
			}

			u, err := x.db.SCIMUser(x.id, annID)
			if err != nil {
				t.Fatalf("%s: %s: ann: %v", how, w.name, err)
			}
			if !u.Active {
				t.Errorf("%s: %s: ann was deactivated", how, w.name)
			}
			g, err := x.db.SCIMGroup(x.id, teamID, true)
			if err != nil {
				t.Fatalf("%s: %s: team: %v", how, w.name, err)
			}
			if g.DisplayName != "Team" || len(g.Members) != 1 {
				t.Errorf("%s: %s: team became %q with %d members", how, w.name, g.DisplayName, len(g.Members))
			}
			if n := x.users(t); n != 1 {
				t.Errorf("%s: %s: %d users, want 1", how, w.name, n)
			}
			if _, total, err := x.db.SCIMGroups(x.id, metadb.SCIMFilter{}, 1, 0, false); err != nil || total != 1 {
				t.Errorf("%s: %s: %d groups (%v), want 1", how, w.name, total, err)
			}
		}
	}
}
