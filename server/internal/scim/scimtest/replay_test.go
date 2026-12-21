package scimtest

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
)

var testPeople = map[string]Person{
	"a": {Name: "a", UserName: "ada@example.com", ExternalID: "5c1e0f6a-1d2b-4c3d-8e4f-a5b6c7d8e9f0",
		DisplayName: "Ada Lovelace", Email: "ada@example.com"},
	"b": {Name: "b", UserName: "brian.o'neil@example.com", ExternalID: "00ujl29u0le5T6Aj10h7",
		DisplayName: "Brian \"Bo\" O'Neil", Email: "brian@example.com"},
}

var testGroups = map[string]string{"g": "Design & Research"}

func TestTheTokenIsSentBareOnRequest(t *testing.T) {
	t.Parallel()
	var got []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = append(got, r.Header.Get("Authorization"))
		w.WriteHeader(200)
	}))
	defer srv.Close()
	s := Scene{Name: "x", Source: "test", Steps: []Step{{Method: "GET", Path: "/Users", Want: 200}}}
	for _, bare := range []bool{false, true} {
		c := &Client{Base: srv.URL, Token: "hdscim_t", BareToken: bare, HTTP: srv.Client()}
		if _, err := c.Play(context.Background(), s, nil, nil); err != nil {
			t.Fatal(err)
		}
	}
	if !slices.Equal(got, []string{"Bearer hdscim_t", "hdscim_t"}) {
		t.Fatalf("%q", got)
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
		_, _ = io.WriteString(w, `{"id":"`+newUUID()+`"}`)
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
		{Method: "DELETE", Path: "/Groups/" + newUUID(), Want: 204},
		{Method: "PATCH", Path: "/Groups/" + newUUID(), Want: 204, Also: []int{200}, Body: json.RawMessage(`{}`)},
		{Method: "PATCH", Path: "/Users/" + newUUID(), Want: 204, Body: json.RawMessage(`{}`)},
		{Method: "PATCH", Path: "/Groups/" + newUUID(), Want: 204, Body: json.RawMessage(`{}`), Each: "member"},
	}}
	c := &Client{Base: srv.URL, Token: "t", HTTP: srv.Client()}
	r, err := c.Play(context.Background(), s, testPeople, testGroups)
	if err != nil {
		t.Fatal(err)
	}
	want := []StepFailure{
		{Index: 0, Got: 500, Want: 204, Body: `{"detail":"no"}`},
		{Index: 2, Got: 200, Want: 204},
		{Index: 3, Got: 200, Want: 204, Person: "a", Group: "g"},
		{Index: 3, Got: 200, Want: 204, Person: "b", Group: "g"},
	}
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

// Answered hears every request in the order it was sent, each with its
// step, turn, filled path, status and whether the step expects it, the
// failed one included.
func TestAnsweredHearsEveryRequest(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete {
			w.WriteHeader(500)
			return
		}
		w.WriteHeader(200)
		_, _ = io.WriteString(w, `{"id":"`+newUUID()+`"}`)
	}))
	defer srv.Close()
	s := Scene{Name: "x", Source: "test", Steps: []Step{
		{Method: "GET", Path: `/Users?filter=userName eq "{{person:each.userName}}"`, Want: 200, Capture: "id:each", Each: "person"},
		{Method: "DELETE", Path: "/Users/{{id:a}}", Want: 204},
	}}
	var got []Answer
	c := &Client{Base: srv.URL, Token: "hdscim_t", HTTP: srv.Client(), Answered: func(a Answer) { got = append(got, a) }}
	res, err := c.Play(context.Background(), s, testPeople, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 || len(res.Failed) != 1 {
		t.Fatalf("answers %+v, failed %+v", got, res.Failed)
	}
	if a := got[0]; a.Index != 0 || a.Person != "a" || a.Method != "GET" || a.Status != 200 || !a.OK ||
		a.Path != "/Users?filter=userName%20eq%20%22ada%40example.com%22" {
		t.Fatalf("the first answer = %+v", a)
	}
	if a := got[1]; a.Index != 0 || a.Person != "b" || !a.OK {
		t.Fatalf("the second answer = %+v", a)
	}
	if a := got[2]; a.Index != 1 || a.Person != "" || a.Path != "/Users/"+res.IDs["a"] || a.Status != 500 || a.OK || a.Step.Want != 204 {
		t.Fatalf("the third answer = %+v", a)
	}
}
