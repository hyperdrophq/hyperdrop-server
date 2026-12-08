package scimtest

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"

	"hyperdrop/server/internal/scim"
)

func newID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err)
	}
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

var testPeople = map[string]Person{
	"a": {Name: "a", UserName: "ada@example.com", ExternalID: "5c1e0f6a-1d2b-4c3d-8e4f-a5b6c7d8e9f0",
		DisplayName: "Ada Lovelace", Email: "ada@example.com"},
	"b": {Name: "b", UserName: "brian.o'neil@example.com", ExternalID: "00ujl29u0le5T6Aj10h7",
		DisplayName: "Brian \"Bo\" O'Neil", Email: "brian@example.com"},
}

var testGroups = map[string]string{"g": "Design & Research"}

// recorder answers each request with the status the step expects, and
// checks that the request is one this server's protocol package reads.
type recorder struct {
	t     *testing.T
	scene string
	token string

	mu    sync.Mutex
	step  Step
	pages int // pages served for the current paged step
	seen  int
}

func (rc *recorder) expect(s Step) {
	rc.mu.Lock()
	rc.step, rc.pages = s, 0
	rc.mu.Unlock()
}

func (rc *recorder) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	rc.mu.Lock()
	step := rc.step
	rc.pages++
	page := rc.pages
	rc.seen++
	rc.mu.Unlock()
	t := rc.t

	if got := r.Header.Get("Authorization"); got != "Bearer "+rc.token {
		t.Errorf("%s: Authorization %q", rc.scene, got)
	}
	okta := strings.HasPrefix(rc.scene, "okta-")
	if ua := r.Header.Get("User-Agent"); okta != (ua == oktaAgent) {
		t.Errorf("%s: User-Agent %q", rc.scene, ua)
	}
	if r.Method != step.Method {
		t.Errorf("%s: method %s, the step says %s", rc.scene, r.Method, step.Method)
	}
	if strings.Contains(r.URL.RawQuery, "{{") || strings.Contains(r.URL.Path, "{{") {
		t.Errorf("%s: unresolved placeholder in %s", rc.scene, r.URL)
	}
	body, _ := io.ReadAll(r.Body)
	if len(body) > 0 {
		if ct := r.Header.Get("Content-Type"); ct != "application/scim+json" {
			t.Errorf("%s: Content-Type %q", rc.scene, ct)
		}
		if bytesContain(body, "{{") || !json.Valid(body) {
			t.Errorf("%s: body not resolved JSON: %s", rc.scene, body)
		}
	}
	rc.readsAsTheServerWould(r, body)

	answer := map[string]any{}
	if step.Capture != "" {
		id := newID()
		answer["id"] = id
		answer["Resources"] = []any{map[string]any{"id": id}}
	}
	if step.Pages {
		// Two pages: Okta reads on while startIndex+count-1 < totalResults.
		answer["totalResults"] = 150
		if page > 2 {
			t.Errorf("%s: a third page was read of 150 resources", rc.scene)
		}
	}
	w.Header().Set("Content-Type", "application/scim+json")
	w.WriteHeader(step.Want)
	if step.Want != http.StatusNoContent {
		_ = json.NewEncoder(w).Encode(answer)
	}
}

func bytesContain(b []byte, s string) bool { return strings.Contains(string(b), s) }

// readsAsTheServerWould holds each request to what package scim accepts: a
// filter it parses, a body it decodes, a patch it applies.
func (rc *recorder) readsAsTheServerWould(r *http.Request, body []byte) {
	t := rc.t
	parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/"), "/")
	res := scim.Users
	if parts[0] == "Groups" {
		res = scim.Groups
	} else if parts[0] != "Users" {
		t.Errorf("%s: path %s", rc.scene, r.URL.Path)
		return
	}
	if len(parts) == 2 && !scim.ValidID(parts[1]) {
		t.Errorf("%s: id %q in %s", rc.scene, parts[1], r.URL.Path)
	}
	q := r.URL.Query()
	if f := q.Get("filter"); f != "" {
		if _, err := scim.ParseFilter(f, res); err != nil {
			t.Errorf("%s: filter %q: %v", rc.scene, f, err)
		}
	}
	if _, err := scim.ParsePage(q); err != nil {
		t.Errorf("%s: page %q: %v", rc.scene, r.URL.RawQuery, err)
	}
	switch {
	case (r.Method == http.MethodPost || r.Method == http.MethodPut) && res == scim.Users:
		if _, err := scim.DecodeUser(body); err != nil {
			t.Errorf("%s: user body: %v\n%s", rc.scene, err, body)
		}
	case (r.Method == http.MethodPost || r.Method == http.MethodPut) && res == scim.Groups:
		g, err := scim.DecodeGroup(body)
		if err != nil {
			t.Errorf("%s: group body: %v\n%s", rc.scene, err, body)
		}
		rc.membersAreIDs(g.Members, body)
	case r.Method == http.MethodPatch:
		ops, err := scim.DecodePatch(body)
		if err != nil {
			t.Errorf("%s: patch: %v\n%s", rc.scene, err, body)
			return
		}
		if res == scim.Users {
			u := scim.User{UserName: "u"}
			if err := scim.ApplyUserPatch(&u, ops); err != nil {
				t.Errorf("%s: user patch: %v\n%s", rc.scene, err, body)
			}
			return
		}
		g := scim.Group{DisplayName: "g", Members: []string{newID()}}
		if err := scim.ApplyGroupPatch(&g, ops); err != nil {
			t.Errorf("%s: group patch: %v\n%s", rc.scene, err, body)
		}
		if g.DisplayName == "" {
			t.Errorf("%s: a group patch left no name\n%s", rc.scene, body)
		}
	}
}

// membersAreIDs checks that every member a body sends survives decoding,
// so a member list is written with this server's ids and none is dropped.
func (rc *recorder) membersAreIDs(kept []string, body []byte) {
	var raw struct {
		Members []struct {
			Value string `json:"value"`
		} `json:"members"`
	}
	_ = json.Unmarshal(body, &raw)
	if len(kept) != len(raw.Members) {
		rc.t.Errorf("%s: %d members sent, %d kept\n%s", rc.scene, len(raw.Members), len(kept), body)
	}
}

// prerequisite is the scene a vendor has played before the named one: the
// people and groups it acts on exist on the server.
func prerequisite(name string) string {
	switch {
	case name == "entra-test-connection", name == "entra-initial", name == "entra-duplicate-create":
		return ""
	case strings.HasPrefix(name, "entra-"):
		return "entra-initial"
	case name == "okta-aiw-initial", name == "okta-aiw-import":
		return ""
	default:
		return "okta-aiw-initial"
	}
}

func TestEveryScenePlaysAgainstARecorder(t *testing.T) {
	t.Parallel()
	names := Names()
	want := []string{
		"entra-test-connection", "entra-initial", "entra-update", "entra-disable", "entra-disable-unflagged",
		"entra-ondemand-disable", "entra-enable", "entra-member-remove", "entra-group-rename",
		"entra-hard-delete", "entra-duplicate-create",
		"okta-aiw-initial", "okta-aiw-update", "okta-aiw-deactivate", "okta-aiw-reactivate",
		"okta-aiw-import", "okta-aiw-group-push", "okta-oin-deactivate", "okta-oin-members",
	}
	for _, n := range want {
		if !slices.Contains(names, n) {
			t.Errorf("Names() lacks %s", n)
		}
	}
	if len(names) != len(want) {
		t.Errorf("Names() = %v", names)
	}
	if !slices.IsSorted(names) {
		t.Errorf("Names() is not sorted: %v", names)
	}

	for _, name := range names {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s, err := Load(name)
			if err != nil {
				t.Fatal(err)
			}
			if s.Name != name || s.Source == "" || len(s.Steps) == 0 {
				t.Fatalf("%+v", s)
			}
			rc := &recorder{t: t, scene: name, token: "hdscim_test"}
			srv := httptest.NewServer(rc)
			defer srv.Close()
			c := &Client{Base: srv.URL, Token: rc.token, HTTP: srv.Client()}
			c.onStep = rc.expect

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
				rc.scene = name
			}
			rc.seen = 0
			r, err := c.Play(context.Background(), s, testPeople, testGroups)
			if err != nil {
				t.Fatal(err)
			}
			if len(r.Failed) > 0 {
				t.Fatalf("failed steps: %+v", r.Failed)
			}
			if rc.seen < len(s.Steps) {
				t.Fatalf("%d requests for %d steps", rc.seen, len(s.Steps))
			}
			for _, st := range s.Steps {
				if st.Capture == "" {
					continue
				}
				kind, who, _ := strings.Cut(st.Capture, ":")
				got := r.IDs
				if kind == "gid" {
					got = r.GroupIDs
				}
				names := []string{who}
				if who == "each" {
					names = names[:0]
					if kind == "gid" {
						for n := range testGroups {
							names = append(names, n)
						}
					} else {
						for n := range testPeople {
							names = append(names, n)
						}
					}
				}
				for _, n := range names {
					if !scim.ValidID(got[n]) {
						t.Errorf("capture %s for %s: %q", st.Capture, n, got[n])
					}
				}
			}
		})
	}
}

func TestEveryPlaceholderIsEscapedForWhereItStands(t *testing.T) {
	t.Parallel()
	var mu sync.Mutex
	var paths []string
	var bodies [][]byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		paths = append(paths, r.URL.RequestURI())
		bodies = append(bodies, b)
		mu.Unlock()
		w.WriteHeader(201)
		_, _ = io.WriteString(w, `{"id":"`+newID()+`"}`)
	}))
	defer srv.Close()
	s := Scene{Name: "x", Source: "test", Steps: []Step{
		{Method: "GET", Path: `/Users?filter=userName eq "{{person:b.userName}}"&startIndex=1&count=100`, Want: 201, Capture: "id:b"},
		{Method: "POST", Path: "/Users", Want: 201, Body: json.RawMessage(`{"userName":"{{person:b.userName}}","displayName":"{{person:b.displayName}}","x":"{{members}}"}`)},
	}}
	c := &Client{Base: srv.URL, Token: "t", HTTP: srv.Client()}
	r, err := c.Play(context.Background(), s, map[string]Person{"b": testPeople["b"]}, testGroups)
	if err != nil || len(r.Failed) > 0 {
		t.Fatal(err, r.Failed)
	}
	if want := `/Users?filter=userName%20eq%20%22brian.o%27neil%40example.com%22&startIndex=1&count=100`; paths[0] != want {
		t.Errorf("path %s\nwant %s", paths[0], want)
	}
	var got struct {
		UserName, DisplayName string
		X                     []map[string]string
	}
	if err := json.Unmarshal(bodies[1], &got); err != nil {
		t.Fatalf("%v: %s", err, bodies[1])
	}
	if got.UserName != testPeople["b"].UserName || got.DisplayName != testPeople["b"].DisplayName {
		t.Errorf("%+v", got)
	}
	if len(got.X) != 1 || got.X[0]["value"] != r.IDs["b"] || got.X[0]["display"] != testPeople["b"].UserName {
		t.Errorf("members %s (ids %v)", bodies[1], r.IDs)
	}
}

func TestAStatusOtherThanTheVendorExpectsIsRecorded(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPatch {
			w.WriteHeader(200)
			return
		}
		w.WriteHeader(500)
		_, _ = io.WriteString(w, `{"detail":"no"}`)
	}))
	defer srv.Close()
	s := Scene{Name: "x", Source: "test", Steps: []Step{
		{Method: "DELETE", Path: "/Groups/" + newID(), Want: 204},
		{Method: "PATCH", Path: "/Groups/" + newID(), Want: 204, Also: []int{200}, Body: json.RawMessage(`{}`)},
		{Method: "PATCH", Path: "/Users/" + newID(), Want: 204, Body: json.RawMessage(`{}`)},
	}}
	c := &Client{Base: srv.URL, Token: "t", HTTP: srv.Client()}
	r, err := c.Play(context.Background(), s, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	want := []StepFailure{{Index: 0, Got: 500, Want: 204, Body: `{"detail":"no"}`}, {Index: 2, Got: 200, Want: 204}}
	if !slices.Equal(r.Failed, want) {
		t.Fatalf("%+v", r.Failed)
	}
}

func TestAMissingCaptureStopsThePlay(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"totalResults":0,"Resources":[]}`)
	}))
	defer srv.Close()
	s := Scene{Name: "x", Source: "test", Steps: []Step{
		{Method: "GET", Path: `/Users?filter=userName eq "{{person:a.userName}}"`, Want: 200, Capture: "id:a"},
		{Method: "DELETE", Path: "/Users/{{id:a}}", Want: 204},
	}}
	c := &Client{Base: srv.URL, Token: "t", HTTP: srv.Client()}
	if _, err := c.Play(context.Background(), s, testPeople, nil); err == nil {
		t.Fatal("a step naming an id no step captured was sent")
	}
}

func TestLoadRefusesAnIncompleteScene(t *testing.T) {
	t.Parallel()
	for name, body := range map[string]string{
		"no source":                `{"name":"x","steps":[{"method":"GET","path":"/Users","want":200}]}`,
		"no steps":                 `{"name":"x","source":"s","steps":[]}`,
		"a step with no want":      `{"name":"x","source":"s","steps":[{"method":"GET","path":"/Users"}]}`,
		"another name":             `{"name":"y","source":"s","steps":[{"method":"GET","path":"/Users","want":200}]}`,
		"a bad method":             `{"name":"x","source":"s","steps":[{"method":"HEAD","path":"/Users","want":200}]}`,
		"a bad capture":            `{"name":"x","source":"s","steps":[{"method":"GET","path":"/Users","want":200,"capture":"uid:a"}]}`,
		"a bad each":               `{"name":"x","source":"s","steps":[{"method":"GET","path":"/Users","want":200,"each":"everyone"}]}`,
		"each outside a loop":      `{"name":"x","source":"s","steps":[{"method":"GET","path":"/Users/{{id:each}}","want":200}]}`,
		"an unknown placeholder":   `{"name":"x","source":"s","steps":[{"method":"GET","path":"/Users/{{who:a}}","want":200}]}`,
		"an unknown field":         `{"name":"x","source":"s","steps":[{"method":"POST","path":"/Users","want":201,"body":{"userName":"{{person:a.phone}}"}}]}`,
		"pages without startIndex": `{"name":"x","source":"s","steps":[{"method":"GET","path":"/Users?count=100","want":200,"pages":true}]}`,
		"an unknown key":           `{"name":"x","source":"s","steps":[{"method":"GET","path":"/Users","want":200,"wnat":200}]}`,
	} {
		if _, err := parse("x", []byte(body)); err == nil {
			t.Errorf("%s: loaded", name)
		}
	}
	if _, err := parse("x", []byte(`{"name":"x","source":"s","steps":[{"method":"GET","path":"/Users","want":200}]}`)); err != nil {
		t.Fatal(err)
	}
	if _, err := Load("no-such-scene"); err == nil {
		t.Fatal("a missing scene loaded")
	}
}

func TestThePathKeepsItsQueryOrder(t *testing.T) {
	t.Parallel()
	u, err := url.Parse("http://x" + mustPath(t, `/Groups?excludedAttributes=members&filter=displayName eq "{{group:g}}"`))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(u.RawQuery, "excludedAttributes=members&filter=") || u.Query().Get("filter") != `displayName eq "Design & Research"` {
		t.Fatalf("%s", u.RawQuery)
	}
}

func mustPath(t *testing.T, p string) string {
	t.Helper()
	got, err := resolvePath(p, binding{people: testPeople, groups: testGroups})
	if err != nil {
		t.Fatal(err)
	}
	return got
}
