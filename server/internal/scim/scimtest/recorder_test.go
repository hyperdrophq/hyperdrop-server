package scimtest

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"hyperdrop/server/internal/scim"
)

// recorder is a SCIM service provider held in memory and built on package
// scim's readers: it answers each request from its own users and groups as
// a server would, refuses what package scim refuses (failing the test), and
// records what every write changed and every list returned, so a scene is
// held to the effect it exists to prove.
type recorder struct {
	t     *testing.T
	token string

	mu      sync.Mutex
	scene   string
	turn    turn
	users   map[string]*scim.User
	uorder  []string
	groups  map[string]*scim.Group
	gorder  []string
	changes []change
	lists   []listRead
	auth    []string
}

// turn is the step turn the client is sending.
type turn struct {
	index         int
	step          Step
	person, group string
}

// change is one write: the resource it addressed before and after it (nil
// for none).
type change struct {
	turn
	method                  string
	userBefore, userAfter   *scim.User
	groupBefore, groupAfter *scim.Group
}

// listRead is one list request and the ids it answered.
type listRead struct {
	uri string
	ids []string
}

func newRecorder(t *testing.T) *recorder {
	return &recorder{t: t, token: "hdscim_test", users: map[string]*scim.User{}, groups: map[string]*scim.Group{}}
}

func (rc *recorder) onStep(index int, st Step, person, group string) {
	rc.mu.Lock()
	rc.turn = turn{index: index, step: st, person: person, group: group}
	rc.mu.Unlock()
}

func cloneUser(u *scim.User) *scim.User {
	if u == nil {
		return nil
	}
	c := *u
	if u.Active != nil {
		a := *u.Active
		c.Active = &a
	}
	return &c
}

func cloneGroup(g *scim.Group) *scim.Group {
	if g == nil {
		return nil
	}
	c := *g
	c.Members = slices.Clone(g.Members)
	return &c
}

func activeOf(u *scim.User) bool { return u.Active == nil || *u.Active }

// addUser stores u under a fresh id, as a create does.
func (rc *recorder) addUser(u scim.User) string {
	u.ID = newUUID()
	rc.users[u.ID] = &u
	rc.uorder = append(rc.uorder, u.ID)
	return u.ID
}

// idOf is the id of the stored user with person's userName, "" for none.
func (rc *recorder) idOf(person string) string {
	for _, id := range rc.uorder {
		if strings.EqualFold(rc.users[id].UserName, testPeople[person].UserName) {
			return id
		}
	}
	return ""
}

// groupNamed is the stored group with the display name, nil for none.
func (rc *recorder) groupNamed(name string) *scim.Group {
	for _, id := range rc.gorder {
		if rc.groups[id].DisplayName == name {
			return rc.groups[id]
		}
	}
	return nil
}

func (rc *recorder) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	rc.mu.Lock()
	defer rc.mu.Unlock()
	t := rc.t

	auth := r.Header.Get("Authorization")
	if auth != "Bearer "+rc.token && auth != rc.token {
		t.Errorf("%s: Authorization %q", rc.scene, auth)
		scim.WriteError(w, &scim.Error{Status: 401, Detail: "no token"})
		return
	}
	rc.auth = append(rc.auth, auth)
	if ua := r.Header.Get("User-Agent"); strings.HasPrefix(rc.scene, "okta-") != (ua == oktaAgent) {
		t.Errorf("%s: User-Agent %q", rc.scene, ua)
	}
	if r.Method != rc.turn.step.Method {
		t.Errorf("%s: method %s, the step says %s", rc.scene, r.Method, rc.turn.step.Method)
	}
	if strings.Contains(r.URL.RawQuery, "{{") || strings.Contains(r.URL.Path, "{{") {
		t.Errorf("%s: unresolved placeholder in %s", rc.scene, r.URL)
	}
	body, _ := io.ReadAll(r.Body)
	if len(body) > 0 {
		if ct := r.Header.Get("Content-Type"); ct != "application/scim+json" {
			t.Errorf("%s: Content-Type %q", rc.scene, ct)
		}
		if strings.Contains(string(body), "{{") || !json.Valid(body) {
			t.Errorf("%s: body not resolved JSON: %s", rc.scene, body)
		}
	}

	parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/"), "/")
	if len(parts) == 1 && parts[0] == "ServiceProviderConfig" && r.Method == http.MethodGet {
		rc.lists = append(rc.lists, listRead{uri: r.URL.RequestURI()})
		scim.Write(w, http.StatusOK, scim.ServiceProviderConfig("http://"+r.Host))
		return
	}
	res := scim.Users
	switch parts[0] {
	case "Users":
	case "Groups":
		res = scim.Groups
	default:
		t.Errorf("%s: path %s", rc.scene, r.URL.Path)
		scim.WriteError(w, &scim.Error{Status: 404, Detail: "no such route"})
		return
	}
	switch {
	case len(parts) == 1 && r.Method == http.MethodGet:
		rc.list(w, r, res)
	case len(parts) == 1 && r.Method == http.MethodPost && res == scim.Users:
		rc.createUser(w, body)
	case len(parts) == 1 && r.Method == http.MethodPost:
		rc.createGroup(w, body)
	case len(parts) == 2 && res == scim.Users:
		rc.user(w, r.Method, parts[1], body)
	case len(parts) == 2:
		rc.group(w, r, parts[1], body)
	default:
		t.Errorf("%s: %s %s", rc.scene, r.Method, r.URL.Path)
		scim.WriteError(w, &scim.Error{Status: 404, Detail: "no such route"})
	}
}

// refused fails the test with a refusal package scim made, and answers it.
func (rc *recorder) refused(w http.ResponseWriter, what string, err error, body []byte) {
	rc.t.Errorf("%s step %d: %s: %v\n%s", rc.scene, rc.turn.index, what, err, body)
	e, ok := err.(*scim.Error)
	if !ok {
		e = &scim.Error{Status: 400, Detail: err.Error()}
	}
	scim.WriteError(w, e)
}

func (rc *recorder) list(w http.ResponseWriter, r *http.Request, res scim.Resource) {
	q := r.URL.Query()
	f, err := scim.ParseFilter(q.Get("filter"), res)
	if err != nil {
		rc.refused(w, "filter", err, nil)
		return
	}
	page, err := scim.ParsePage(q)
	if err != nil {
		rc.refused(w, "page", err, nil)
		return
	}
	var all []map[string]any
	var ids []string
	if res == scim.Users {
		for _, id := range rc.uorder {
			u := rc.users[id]
			if f.Attr == "" || f.Attr == "userName" && strings.EqualFold(u.UserName, f.Value) ||
				f.Attr == "externalId" && u.ExternalID == f.Value || f.Attr == "id" && u.ID == f.Value {
				all = append(all, scim.UserJSON(*u, scim.Meta{}))
				ids = append(ids, id)
			}
		}
	} else {
		members := !scim.Excludes(q, "members")
		for _, id := range rc.gorder {
			g := rc.groups[id]
			if f.Attr == "" || f.Attr == "displayName" && g.DisplayName == f.Value ||
				f.Attr == "externalId" && g.ExternalID == f.Value || f.Attr == "id" && g.ID == f.Value {
				all = append(all, scim.GroupJSON(*g, scim.Meta{}, members))
				ids = append(ids, id)
			}
		}
	}
	from := min(page.StartIndex-1, len(all))
	to := min(from+page.Count, len(all))
	rc.lists = append(rc.lists, listRead{uri: r.URL.RequestURI(), ids: ids[from:to]})
	scim.Write(w, http.StatusOK, scim.ListJSON(all[from:to], len(all), page.StartIndex))
}

func (rc *recorder) createUser(w http.ResponseWriter, body []byte) {
	u, err := scim.DecodeUser(body)
	if err != nil {
		rc.refused(w, "user body", err, body)
		return
	}
	for _, other := range rc.users {
		if strings.EqualFold(other.UserName, u.UserName) {
			scim.WriteError(w, &scim.Error{Status: 409, Type: "uniqueness", Detail: "the userName is taken"})
			return
		}
	}
	id := rc.addUser(u)
	rc.changes = append(rc.changes, change{turn: rc.turn, method: http.MethodPost, userAfter: cloneUser(rc.users[id])})
	scim.Write(w, http.StatusCreated, scim.UserJSON(*rc.users[id], scim.Meta{}))
}

// membersKnown fails the test when a group names a member this server did
// not assign, so a member list is written with this server's ids.
func (rc *recorder) membersKnown(g *scim.Group, body []byte) {
	for _, m := range g.Members {
		if rc.users[m] == nil {
			rc.t.Errorf("%s step %d: member %s is no user here\n%s", rc.scene, rc.turn.index, m, body)
		}
	}
	var raw struct {
		Members []json.RawMessage `json:"members"`
	}
	if json.Unmarshal(body, &raw) == nil && len(raw.Members) != len(g.Members) && rc.turn.step.Method != http.MethodPatch {
		rc.t.Errorf("%s step %d: %d members sent, %d kept\n%s", rc.scene, rc.turn.index, len(raw.Members), len(g.Members), body)
	}
}

func (rc *recorder) createGroup(w http.ResponseWriter, body []byte) {
	g, err := scim.DecodeGroup(body)
	if err != nil {
		rc.refused(w, "group body", err, body)
		return
	}
	rc.membersKnown(&g, body)
	g.ID = newUUID()
	rc.groups[g.ID] = &g
	rc.gorder = append(rc.gorder, g.ID)
	rc.changes = append(rc.changes, change{turn: rc.turn, method: http.MethodPost, groupAfter: cloneGroup(&g)})
	scim.Write(w, http.StatusCreated, scim.GroupJSON(g, scim.Meta{}, true))
}

func (rc *recorder) user(w http.ResponseWriter, method, id string, body []byte) {
	if !scim.ValidID(id) {
		rc.t.Errorf("%s step %d: id %q", rc.scene, rc.turn.index, id)
	}
	u := rc.users[id]
	if u == nil {
		scim.WriteError(w, &scim.Error{Status: 404, Detail: "no such user"})
		return
	}
	before := cloneUser(u)
	switch method {
	case http.MethodGet:
		scim.Write(w, http.StatusOK, scim.UserJSON(*u, scim.Meta{}))
		return
	case http.MethodPut:
		sent, err := scim.DecodeUser(body)
		if err != nil {
			rc.refused(w, "user body", err, body)
			return
		}
		// A PUT changes the attributes it carries; one it leaves out keeps
		// its value, as storage keeps it.
		u.Merge(sent)
	case http.MethodPatch:
		ops, err := scim.DecodePatch(body)
		if err != nil {
			rc.refused(w, "patch", err, body)
			return
		}
		next := *cloneUser(u)
		if err := scim.ApplyUserPatch(&next, ops); err != nil {
			rc.refused(w, "user patch", err, body)
			return
		}
		*u = next
	case http.MethodDelete:
		delete(rc.users, id)
		rc.uorder = slices.DeleteFunc(rc.uorder, func(x string) bool { return x == id })
		for _, g := range rc.groups {
			g.Members = slices.DeleteFunc(g.Members, func(x string) bool { return x == id })
		}
		rc.changes = append(rc.changes, change{turn: rc.turn, method: method, userBefore: before})
		w.WriteHeader(http.StatusNoContent)
		return
	}
	rc.changes = append(rc.changes, change{turn: rc.turn, method: method, userBefore: before, userAfter: cloneUser(u)})
	scim.Write(w, http.StatusOK, scim.UserJSON(*u, scim.Meta{}))
}

func (rc *recorder) group(w http.ResponseWriter, r *http.Request, id string, body []byte) {
	if !scim.ValidID(id) {
		rc.t.Errorf("%s step %d: id %q", rc.scene, rc.turn.index, id)
	}
	g := rc.groups[id]
	if g == nil {
		scim.WriteError(w, &scim.Error{Status: 404, Detail: "no such group"})
		return
	}
	before := cloneGroup(g)
	switch r.Method {
	case http.MethodGet:
		scim.Write(w, http.StatusOK, scim.GroupJSON(*g, scim.Meta{}, !scim.Excludes(r.URL.Query(), "members")))
		return
	case http.MethodPut:
		sent, err := scim.DecodeGroup(body)
		if err != nil {
			rc.refused(w, "group body", err, body)
			return
		}
		rc.membersKnown(&sent, body)
		g.Merge(sent)
	case http.MethodPatch:
		ops, err := scim.DecodePatch(body)
		if err != nil {
			rc.refused(w, "patch", err, body)
			return
		}
		next := *cloneGroup(g)
		if err := scim.ApplyGroupPatch(&next, ops); err != nil {
			rc.refused(w, "group patch", err, body)
			return
		}
		rc.membersKnown(&next, body)
		*g = next
	case http.MethodDelete:
		delete(rc.groups, id)
		rc.gorder = slices.DeleteFunc(rc.gorder, func(x string) bool { return x == id })
		rc.changes = append(rc.changes, change{turn: rc.turn, method: r.Method, groupBefore: before})
		w.WriteHeader(http.StatusNoContent)
		return
	}
	rc.changes = append(rc.changes, change{turn: rc.turn, method: r.Method, groupBefore: before, groupAfter: cloneGroup(g)})
	scim.Write(w, http.StatusOK, scim.GroupJSON(*g, scim.Meta{}, true))
}

// effect is what a scene must do to the recorder's state, beyond being
// answered: before sets up the state it acts on (after the prerequisite
// played), step checks every write each listed step's turns make (a listed
// step that writes nothing fails), after checks the end state.
type effect struct {
	before func(rc *recorder)
	step   map[int]func(t *testing.T, rc *recorder, c change)
	after  func(t *testing.T, rc *recorder)
	bare   bool // replayed with the token sent bare
}

func activeBecomes(want bool) func(t *testing.T, rc *recorder, c change) {
	return func(t *testing.T, rc *recorder, c change) {
		if c.userBefore == nil || c.userAfter == nil {
			t.Fatalf("step %d wrote no user", c.index)
		}
		if activeOf(c.userBefore) == want || activeOf(c.userAfter) != want {
			t.Errorf("step %d for %s: active %v → %v, want → %v", c.index, c.person, activeOf(c.userBefore), activeOf(c.userAfter), want)
		}
	}
}

func setAllActive(v bool) func(rc *recorder) {
	return func(rc *recorder) {
		for _, u := range rc.users {
			u.Active = &v
		}
	}
}

// memberMoves checks that the turn's person, and only that person, joined
// (added) or left the group.
func memberMoves(added bool) func(t *testing.T, rc *recorder, c change) {
	return func(t *testing.T, rc *recorder, c change) {
		if c.groupBefore == nil || c.groupAfter == nil {
			t.Fatalf("step %d wrote no group", c.index)
		}
		id := rc.idOf(c.person)
		in := func(g *scim.Group) bool { return slices.Contains(g.Members, id) }
		was, is := in(c.groupBefore), in(c.groupAfter)
		size := len(c.groupBefore.Members) + map[bool]int{true: 1, false: -1}[added]
		if was == added || is != added || len(c.groupAfter.Members) != size {
			t.Errorf("step %d for %s: members %v → %v", c.index, c.person, c.groupBefore.Members, c.groupAfter.Members)
		}
	}
}

func renamedTo(name func(group string) string) func(t *testing.T, rc *recorder, c change) {
	return func(t *testing.T, rc *recorder, c change) {
		if c.groupAfter == nil {
			t.Fatalf("step %d wrote no group", c.index)
		}
		if want := name(testGroups[c.group]); c.groupAfter.DisplayName != want || c.groupBefore.DisplayName == want {
			t.Errorf("step %d: name %q → %q, want %q", c.index, c.groupBefore.DisplayName, c.groupAfter.DisplayName, want)
		}
	}
}

func unchangedGroup(t *testing.T, rc *recorder, c change) {
	if c.groupAfter == nil || c.groupAfter.DisplayName != testGroups[c.group] || !slices.Equal(c.groupBefore.Members, c.groupAfter.Members) {
		t.Errorf("step %d: %+v → %+v", c.index, c.groupBefore, c.groupAfter)
	}
}

func everyone(rc *recorder) []string {
	var ids []string
	for _, n := range sortedKeys(testPeople) {
		ids = append(ids, rc.idOf(n))
	}
	return ids
}

func membersAreEveryone(t *testing.T, rc *recorder, c change) {
	if c.groupAfter == nil || !slices.Equal(c.groupAfter.Members, everyone(rc)) {
		t.Errorf("step %d: members %v, want %v", c.index, c.groupAfter, everyone(rc))
	}
}

func created(t *testing.T, rc *recorder, c change) {
	if c.userAfter == nil && c.groupAfter == nil {
		t.Errorf("step %d created nothing", c.index)
	}
}

func deletedUser(t *testing.T, rc *recorder, c change) {
	if c.userBefore == nil || c.userAfter != nil || rc.users[c.userBefore.ID] != nil {
		t.Errorf("step %d for %s: the user is still kept", c.index, c.person)
	}
}

// pushed checks that every person is stored as the scene sent them.
func pushed(withDisplayName bool) func(t *testing.T, rc *recorder) {
	return func(t *testing.T, rc *recorder) {
		for n, p := range testPeople {
			u := rc.users[rc.idOf(n)]
			if u == nil {
				t.Errorf("%s was not created", n)
				continue
			}
			if u.ExternalID != p.ExternalID || u.Email != p.Email || !activeOf(u) || withDisplayName && u.DisplayName != p.DisplayName {
				t.Errorf("%s stored as %+v", n, u)
			}
		}
	}
}

func listed(uris ...string) func(t *testing.T, rc *recorder) {
	return func(t *testing.T, rc *recorder) {
		var got []string
		for _, l := range rc.lists {
			got = append(got, l.uri)
		}
		if !slices.Equal(got, uris) {
			t.Errorf("lists %q, want %q", got, uris)
		}
	}
}

var effects = map[string]effect{
	"entra-test-connection": {after: func(t *testing.T, rc *recorder) {
		if len(rc.users)+len(rc.groups) != 0 || len(rc.lists) != 2 {
			t.Errorf("%d users, %d groups, %d lists", len(rc.users), len(rc.groups), len(rc.lists))
		}
	}},
	"entra-initial": {
		step: map[int]func(*testing.T, *recorder, change){1: created, 3: created, 4: memberMoves(true)},
		after: func(t *testing.T, rc *recorder) {
			pushed(false)(t, rc)
			g := rc.groupNamed(testGroups["g"])
			if g == nil || !slices.Equal(g.Members, everyone(rc)) {
				t.Errorf("group %+v", g)
			}
		},
	},
	"entra-update": {
		before: func(rc *recorder) {
			for _, u := range rc.users {
				u.DisplayName, u.Email, u.GivenName, u.FamilyName = "old", "old@example.com", "old", "old"
			}
		},
		step: map[int]func(*testing.T, *recorder, change){
			1: func(t *testing.T, rc *recorder, c change) {
				p, u := testPeople[c.person], c.userAfter
				if c.userBefore.DisplayName != "old" || u.DisplayName != p.DisplayName || u.Email != p.Email ||
					u.GivenName != "Kkom" || u.FamilyName != "Unua" || u.ExternalID != p.ExternalID {
					t.Errorf("flagged update for %s: %+v", c.person, u)
				}
			},
			2: func(t *testing.T, rc *recorder, c change) {
				p, u := testPeople[c.person], c.userAfter
				if u.DisplayName != p.DisplayName || u.Email != p.Email || u.GivenName != "Gtfd" ||
					u.FamilyName != "Pkqf" || u.ExternalID != p.ExternalID {
					t.Errorf("unflagged update for %s: %+v", c.person, u)
				}
			},
		},
	},
	"entra-disable":           {step: map[int]func(*testing.T, *recorder, change){1: activeBecomes(false)}},
	"entra-disable-unflagged": {step: map[int]func(*testing.T, *recorder, change){1: activeBecomes(false)}},
	"entra-disable-tutorial":  {step: map[int]func(*testing.T, *recorder, change){1: activeBecomes(false)}},
	"entra-ondemand-disable":  {step: map[int]func(*testing.T, *recorder, change){1: activeBecomes(false)}},
	"entra-enable":            {before: setAllActive(false), step: map[int]func(*testing.T, *recorder, change){1: activeBecomes(true)}},
	"entra-member-remove": {
		before: func(rc *recorder) {
			keep := rc.addUser(scim.User{UserName: "keep@example.com"})
			g := rc.groupNamed(testGroups["g"])
			g.Members = append(g.Members, keep)
		},
		step: map[int]func(*testing.T, *recorder, change){2: memberMoves(false), 3: memberMoves(true), 4: memberMoves(false)},
		after: func(t *testing.T, rc *recorder) {
			if g := rc.groupNamed(testGroups["g"]); g == nil || len(g.Members) != 1 || rc.users[g.Members[0]].UserName != "keep@example.com" {
				t.Errorf("group %+v", g)
			}
		},
	},
	"entra-group-rename": {step: map[int]func(*testing.T, *recorder, change){
		1: renamedTo(func(g string) string { return g + "updatedDisplayName" }),
	}},
	"entra-hard-delete": {
		step: map[int]func(*testing.T, *recorder, change){1: deletedUser},
		after: func(t *testing.T, rc *recorder) {
			if len(rc.users) != 0 {
				t.Errorf("%d users kept", len(rc.users))
			}
		},
	},
	"entra-duplicate-create": {
		step:  map[int]func(*testing.T, *recorder, change){0: created},
		after: func(t *testing.T, rc *recorder) { pushed(false)(t, rc); checkCount(t, len(rc.users), len(testPeople)) },
	},
	"authentik-initial": {
		step: map[int]func(*testing.T, *recorder, change){3: created, 4: created, 5: membersAreEveryone},
		after: func(t *testing.T, rc *recorder) {
			listed("/ServiceProviderConfig", "/Users?count=100&startIndex=1", "/Groups?count=100&startIndex=1")(t, rc)
			pushed(true)(t, rc)
		},
	},
	"authentik-deactivate": {step: map[int]func(*testing.T, *recorder, change){1: activeBecomes(false)}},
	"authentik-reactivate": {before: setAllActive(false), step: map[int]func(*testing.T, *recorder, change){1: activeBecomes(true)}},
	"authentik-delete": {
		step: map[int]func(*testing.T, *recorder, change){1: deletedUser},
		after: func(t *testing.T, rc *recorder) {
			if len(rc.users) != 0 {
				t.Errorf("%d users kept", len(rc.users))
			}
		},
	},
	"authentik-member-remove": {
		step: map[int]func(*testing.T, *recorder, change){2: memberMoves(false)},
		after: func(t *testing.T, rc *recorder) {
			if g := rc.groupNamed(testGroups["g"]); g == nil || len(g.Members) != 0 {
				t.Errorf("group %+v", g)
			}
		},
	},
	"authentik-member-add": {
		before: func(rc *recorder) { rc.groupNamed(testGroups["g"]).Members = nil },
		step:   map[int]func(*testing.T, *recorder, change){2: memberMoves(true)},
		after: func(t *testing.T, rc *recorder) {
			if g := rc.groupNamed(testGroups["g"]); g == nil || len(g.Members) != len(testPeople) {
				t.Errorf("group %+v", g)
			}
		},
	},
	"okta-aiw-settings-save": {after: listed("/Users?startIndex=1&count=2", "/Groups?startIndex=1&count=100")},
	"okta-aiw-initial": {
		step:  map[int]func(*testing.T, *recorder, change){1: created},
		after: pushed(true),
	},
	"okta-aiw-update": {
		before: func(rc *recorder) {
			for _, u := range rc.users {
				u.GivenName, u.Email = "old", "old@example.com"
			}
		},
		step: map[int]func(*testing.T, *recorder, change){2: func(t *testing.T, rc *recorder, c change) {
			if u := c.userAfter; c.userBefore.GivenName != "old" || u.GivenName != "Another" || u.FamilyName != "User" ||
				u.Email != testPeople[c.person].Email || !activeOf(u) {
				t.Errorf("update for %s: %+v", c.person, u)
			}
		}},
	},
	"okta-aiw-deactivate": {step: map[int]func(*testing.T, *recorder, change){1: activeBecomes(false)}},
	"okta-aiw-reactivate": {before: setAllActive(false), step: map[int]func(*testing.T, *recorder, change){1: activeBecomes(true)}},
	"okta-aiw-import": {
		before: func(rc *recorder) {
			for i := range 150 {
				rc.addUser(scim.User{UserName: "user" + strconv.Itoa(i) + "@example.com"})
			}
		},
		after: func(t *testing.T, rc *recorder) {
			listed("/Users?startIndex=1&count=100", "/Users?startIndex=101&count=100")(t, rc)
			var read []string
			for _, l := range rc.lists {
				read = append(read, l.ids...)
			}
			slices.Sort(read)
			want := slices.Clone(rc.uorder)
			slices.Sort(want)
			if !slices.Equal(read, want) {
				t.Errorf("read %d users, want each of %d once", len(read), len(want))
			}
		},
	},
	"okta-aiw-group-push": {
		step: map[int]func(*testing.T, *recorder, change){
			2: func(t *testing.T, rc *recorder, c change) {
				if c.groupAfter == nil || len(c.groupAfter.Members) != 0 || c.groupAfter.DisplayName != testGroups[c.group] {
					t.Errorf("created %+v", c.groupAfter)
				}
			},
			3: membersAreEveryone,
			4: func(t *testing.T, rc *recorder, c change) {
				renamedTo(func(g string) string { return g + " (renamed)" })(t, rc, c)
				membersAreEveryone(t, rc, c)
			},
			5: func(t *testing.T, rc *recorder, c change) {
				if c.groupBefore == nil || c.groupAfter != nil || len(rc.groups) != 0 {
					t.Errorf("the group is still kept")
				}
			},
		},
	},
	"okta-oin-deactivate": {bare: true, step: map[int]func(*testing.T, *recorder, change){1: activeBecomes(false)}},
	"okta-oin-members": {
		step: map[int]func(*testing.T, *recorder, change){
			1: created, 2: memberMoves(true), 3: unchangedGroup, 4: membersAreEveryone, 5: memberMoves(false), 6: unchangedGroup,
		},
		after: func(t *testing.T, rc *recorder) {
			if g := rc.groupNamed(testGroups["g"]); g == nil || len(g.Members) != 0 {
				t.Errorf("group %+v", g)
			}
		},
	},
}

func checkCount(t *testing.T, got, want int) {
	t.Helper()
	if got != want {
		t.Errorf("%d, want %d", got, want)
	}
}

// prerequisite is the scene a vendor has played before the named one: the
// people and groups it acts on exist on the server.
func prerequisite(name string) string {
	switch name {
	case "entra-test-connection", "entra-initial", "entra-duplicate-create",
		"okta-aiw-settings-save", "okta-aiw-initial", "okta-aiw-import", "authentik-initial":
		return ""
	}
	if strings.HasPrefix(name, "entra-") {
		return "entra-initial"
	}
	if strings.HasPrefix(name, "authentik-") {
		return "authentik-initial"
	}
	return "okta-aiw-initial"
}

func TestEveryScenePlaysAgainstARecorder(t *testing.T) {
	t.Parallel()
	names := Names()
	want := sortedKeys(effects)
	if !slices.Equal(names, want) {
		t.Errorf("Names() = %v\nscenes with an effect: %v", names, want)
	}
	for _, name := range names {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ef, ok := effects[name]
			if !ok {
				t.Fatal("no effect stated for the scene")
			}
			s, err := Load(name)
			if err != nil {
				t.Fatal(err)
			}
			if s.Name != name || s.Source == "" || len(s.Steps) == 0 {
				t.Fatalf("%+v", s)
			}
			rc := newRecorder(t)
			srv := httptest.NewServer(rc)
			defer srv.Close()
			c := &Client{Base: srv.URL, Token: rc.token, BareToken: ef.bare, HTTP: srv.Client(), onStep: rc.onStep}

			if pre := prerequisite(name); pre != "" {
				ps, err := Load(pre)
				if err != nil {
					t.Fatal(err)
				}
				rc.scene = pre
				r, err := c.Play(context.Background(), ps, testPeople, testGroups)
				if err != nil || len(r.Failed) > 0 {
					t.Fatalf("%s: %v %+v", pre, err, r.Failed)
				}
			}
			rc.mu.Lock()
			rc.scene, rc.changes, rc.lists, rc.auth = name, nil, nil, nil
			if ef.before != nil {
				ef.before(rc)
			}
			rc.mu.Unlock()

			r, err := c.Play(context.Background(), s, testPeople, testGroups)
			if err != nil {
				t.Fatal(err)
			}
			if len(r.Failed) > 0 {
				t.Fatalf("failed steps: %+v", r.Failed)
			}

			rc.mu.Lock()
			defer rc.mu.Unlock()
			for i, check := range ef.step {
				n := 0
				for _, ch := range rc.changes {
					if ch.index == i {
						check(t, rc, ch)
						n++
					}
				}
				if n == 0 {
					t.Errorf("step %d wrote nothing", i)
				}
			}
			if ef.after != nil {
				ef.after(t, rc)
			}
			for _, a := range rc.auth {
				if ef.bare != (a == rc.token) {
					t.Errorf("Authorization %q (bare %v)", a, ef.bare)
				}
			}
			for kind, ids := range map[string]map[string]string{"id": r.IDs, "gid": r.GroupIDs} {
				for n, id := range ids {
					if !scim.ValidID(id) {
						t.Errorf("%s:%s captured %q", kind, n, id)
					}
				}
			}
		})
	}
}
