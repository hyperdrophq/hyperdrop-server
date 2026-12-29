// Package scimtest replays the requests Okta and Microsoft Entra ID send to a
// SCIM endpoint, as each vendor's documentation shows them, against a server.
//
// A scene is one vendor flow (a test connection, a first push, a disable, a
// group push), kept as a JSON file in testdata/ and embedded. Each step is
// copied from the document the scene's Source names; the values that name a
// person or a group are placeholders the replay fills from the people and
// groups it is given:
//
//	{{person:<name>.<field>}}  a person's name, userName, externalId, displayName or email
//	{{group:<name>}}           a group's display name
//	{{id:<name>}}              the SCIM id a step captured for that person
//	{{gid:<name>}}             the SCIM id a step captured for that group
//	{{random}}                 a fresh UUIDv4, as Entra's test connection sends
//	"{{members}}"              (a whole JSON string in a body) every person as
//	                           [{"value":<id>,"display":<userName>}], Okta's shape
//
// A step whose Each is "person" or "group" is sent once per person or group,
// in the order of their names, and "member" once per group and person; inside
// it <name> may be "each", the person or group of that turn. A scene keeps no
// id between replays: a step that acts on an existing person or group names
// an id an earlier step of the same scene captured, usually from the lookup
// the vendor sends when it matches a person.
package scimtest

import (
	"bytes"
	"context"
	"crypto/rand"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

//go:embed testdata/*.json
var scenes embed.FS

// oktaAgent is the User-Agent every Okta request carries (Okta's SCIM 2.0
// reference, every sample request).
const oktaAgent = "Okta SCIM Client 1.0.0"

// maxPages bounds a paged read, so a server that never stops reporting more
// results ends the replay rather than looping.
const maxPages = 10_000

// maxAnswer bounds how much of an answer the replay reads.
const maxAnswer = 8 << 20

// Step is one request a vendor sends and the status it expects back.
type Step struct {
	Method string `json:"method"`
	// Path is relative to the SCIM base URL and may carry a query. It may
	// hold {{id:<name>}} and {{gid:<name>}} in its path and any placeholder
	// but "{{members}}" in its query values.
	Path string `json:"path"`
	// Body may hold {{person:<name>.<field>}}, {{group:<name>}}, the id
	// placeholders and {{random}} inside JSON strings, and "{{members}}".
	Body json.RawMessage `json:"body,omitempty"`
	// Want is the status the vendor expects; Also lists the other statuses
	// its document accepts for the same request.
	Want int   `json:"want"`
	Also []int `json:"also,omitempty"`
	// Capture is "id:<name>" or "gid:<name>": the answer's "id", or for a
	// list the first resource's, kept for later steps.
	Capture string `json:"capture,omitempty"`
	// Each is "", "person", "group" or "member" (every group and person).
	Each string `json:"each,omitempty"`
	// Pages reads a list page by page, as Okta's import does: the path's
	// startIndex moves on by its count while startIndex+count-1 is below
	// the answer's totalResults.
	Pages bool `json:"pages,omitempty"`
}

// Scene is one vendor flow. Source names the documents its steps are copied
// from, and what those documents do not show.
type Scene struct {
	Name   string `json:"name"`
	Source string `json:"source"`
	Steps  []Step `json:"steps"`
}

// Person is one person a scene provisions, under the name the scene's
// placeholders use.
type Person struct {
	Name, UserName, ExternalID, DisplayName, Email string
}

// Result is what a replay learned and where it went wrong. IDs and GroupIDs
// map each person's and group's name to the SCIM id a step captured.
type Result struct {
	IDs, GroupIDs map[string]string
	Failed        []StepFailure
}

// StepFailure is a request answered with a status the vendor does not
// expect: Index is the step's index in the scene, Person and Group the
// names of the turn of an Each step ("" outside one), Body the answer's body.
type StepFailure struct {
	Index, Got, Want int
	Person, Group    string
	Body             string
}

// Answer is one request a replay sent and the status it got back: Index is
// the step's index in the scene, Person and Group the names of the turn of
// an Each step ("" outside one), Method and Path the request as sent (Path
// relative to the base, its placeholders filled), OK whether Status is one
// the step expects, and Body the answer's body.
type Answer struct {
	Index         int
	Step          Step
	Person, Group string
	Method, Path  string
	Status        int
	OK            bool
	Body          []byte
}

// Client sends a scene's requests to the SCIM endpoint at Base (for example
// https://example.com/scim/v2) with Token as its bearer token. BareToken
// sends the token as the whole Authorization value, with no scheme, as
// Okta's "Header" authentication mode sends what the administrator pasted.
// A nil HTTP is http.DefaultClient. Answered, when set, is called with each
// request's answer as it arrives, before the next request is sent.
type Client struct {
	Base, Token string
	BareToken   bool
	HTTP        *http.Client
	Answered    func(Answer)

	// onStep is called before each turn of a step with the step's index and
	// the turn's person and group; tests only.
	onStep func(index int, st Step, person, group string)
}

// Names lists the scenes in testdata/, sorted.
func Names() []string {
	entries, err := fs.ReadDir(scenes, "testdata")
	if err != nil {
		return nil
	}
	var names []string
	for _, e := range entries {
		if n, ok := strings.CutSuffix(e.Name(), ".json"); ok {
			names = append(names, n)
		}
	}
	slices.Sort(names)
	return names
}

// Load reads the named scene and checks it: a Source, at least one step,
// each with a method, a path, a Want and well-formed placeholders.
func Load(name string) (Scene, error) {
	if name == "" || strings.ContainsAny(name, `/\.`) {
		return Scene{}, fmt.Errorf("scimtest: no scene %q", name)
	}
	b, err := scenes.ReadFile(path.Join("testdata", name+".json"))
	if err != nil {
		return Scene{}, fmt.Errorf("scimtest: no scene %q", name)
	}
	return parse(name, b)
}

var methods = []string{http.MethodGet, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete}

func parse(name string, b []byte) (Scene, error) {
	var s Scene
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err := d.Decode(&s); err != nil {
		return Scene{}, fmt.Errorf("scimtest: scene %s: %w", name, err)
	}
	bad := func(format string, args ...any) (Scene, error) {
		return Scene{}, fmt.Errorf("scimtest: scene %s: "+format, append([]any{name}, args...)...)
	}
	if s.Name != name {
		return bad("its name is %q", s.Name)
	}
	if strings.TrimSpace(s.Source) == "" {
		return bad("no source")
	}
	if len(s.Steps) == 0 {
		return bad("no steps")
	}
	for i, st := range s.Steps {
		if err := checkStep(st); err != nil {
			return bad("step %d: %v", i, err)
		}
	}
	return s, nil
}

func validStatus(n int) bool { return n >= 100 && n <= 599 }

func checkStep(st Step) error {
	if !slices.Contains(methods, st.Method) {
		return fmt.Errorf("method %q", st.Method)
	}
	if !strings.HasPrefix(st.Path, "/") {
		return fmt.Errorf("path %q is not relative to the base", st.Path)
	}
	if !validStatus(st.Want) {
		return fmt.Errorf("want %d", st.Want)
	}
	for _, a := range st.Also {
		if !validStatus(a) {
			return fmt.Errorf("also %d", a)
		}
	}
	if !slices.Contains([]string{"", "person", "group", "member"}, st.Each) {
		return fmt.Errorf("each %q", st.Each)
	}
	if st.Capture != "" {
		kind, who, _ := strings.Cut(st.Capture, ":")
		if (kind != "id" && kind != "gid") || !validWho(who) {
			return fmt.Errorf("capture %q", st.Capture)
		}
		if err := checkEach(kind, who, st.Each); err != nil {
			return err
		}
	}
	if st.Pages {
		q := st.Path[strings.IndexByte(st.Path+"?", '?'):]
		if !strings.Contains(q, "startIndex=") || !strings.Contains(q, "count=") {
			return errors.New("a paged read names no startIndex and count")
		}
	}
	for _, m := range placeholder.FindAllStringSubmatch(st.Path, -1) {
		if m[1] == "members" {
			return errors.New("{{members}} in a path")
		}
		if err := checkPlaceholder(m[1], st.Each); err != nil {
			return err
		}
	}
	body := strings.ReplaceAll(string(st.Body), `"{{members}}"`, "[]")
	for _, m := range placeholder.FindAllStringSubmatch(body, -1) {
		if m[1] == "members" {
			return errors.New(`{{members}} stands only as a whole string, "{{members}}"`)
		}
		if err := checkPlaceholder(m[1], st.Each); err != nil {
			return err
		}
	}
	if strings.Count(st.Path+body, "{{") != len(placeholder.FindAllString(st.Path+body, -1)) {
		return errors.New("a placeholder is not closed")
	}
	return nil
}

var placeholder = regexp.MustCompile(`\{\{([^{}]*)\}\}`)

var personFields = []string{"name", "userName", "externalId", "displayName", "email"}

func validWho(who string) bool {
	if who == "" || len(who) > 64 {
		return false
	}
	for _, c := range who {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

// checkEach refuses "each" outside a step that loops over what kind names.
func checkEach(kind, who, each string) error {
	if who != "each" {
		return nil
	}
	switch kind {
	case "person", "id":
		if each == "person" || each == "member" {
			return nil
		}
	case "group", "gid":
		if each == "group" || each == "member" {
			return nil
		}
	}
	return fmt.Errorf("%s:each in a step whose each is %q", kind, each)
}

func checkPlaceholder(p, each string) error {
	if p == "random" || p == "members" {
		return nil
	}
	kind, rest, ok := strings.Cut(p, ":")
	if !ok {
		return fmt.Errorf("placeholder {{%s}}", p)
	}
	who := rest
	switch kind {
	case "person":
		var field string
		who, field, ok = strings.Cut(rest, ".")
		if !ok || !slices.Contains(personFields, field) {
			return fmt.Errorf("placeholder {{%s}}", p)
		}
	case "id", "gid", "group":
	default:
		return fmt.Errorf("placeholder {{%s}}", p)
	}
	if !validWho(who) {
		return fmt.Errorf("placeholder {{%s}}", p)
	}
	return checkEach(kind, who, each)
}

// binding is what a step's placeholders resolve against in one turn.
type binding struct {
	people        map[string]Person
	groups        map[string]string
	ids, gids     map[string]string
	person, group string // the turn's person and group, for "each"
}

func (b binding) who(kind, who string) string {
	if who != "each" {
		return who
	}
	if kind == "person" || kind == "id" {
		return b.person
	}
	return b.group
}

// value is the text one placeholder stands for.
func (b binding) value(p string) (string, error) {
	if p == "random" {
		return newUUID(), nil
	}
	kind, rest, _ := strings.Cut(p, ":")
	switch kind {
	case "person":
		who, field, _ := strings.Cut(rest, ".")
		per, ok := b.people[b.who(kind, who)]
		if !ok {
			return "", fmt.Errorf("no person %q", b.who(kind, who))
		}
		return map[string]string{"name": per.Name, "userName": per.UserName, "externalId": per.ExternalID,
			"displayName": per.DisplayName, "email": per.Email}[field], nil
	case "group":
		g, ok := b.groups[b.who(kind, rest)]
		if !ok {
			return "", fmt.Errorf("no group %q", b.who(kind, rest))
		}
		return g, nil
	case "id":
		id, ok := b.ids[b.who(kind, rest)]
		if !ok {
			return "", fmt.Errorf("no step captured id:%s", b.who(kind, rest))
		}
		return id, nil
	case "gid":
		id, ok := b.gids[b.who(kind, rest)]
		if !ok {
			return "", fmt.Errorf("no step captured gid:%s", b.who(kind, rest))
		}
		return id, nil
	}
	return "", fmt.Errorf("placeholder {{%s}}", p)
}

// fill replaces every placeholder in s with escape of its value.
func (b binding) fill(s string, escape func(string) string) (string, error) {
	var err error
	out := placeholder.ReplaceAllStringFunc(s, func(m string) string {
		v, e := b.value(m[2 : len(m)-2])
		if e != nil && err == nil {
			err = e
		}
		return escape(v)
	})
	return out, err
}

func queryEscape(s string) string { return strings.ReplaceAll(url.QueryEscape(s), "+", "%20") }

// resolvePath fills a step's path: placeholders in the path escaped as a
// path segment, each query value filled and then escaped whole, the query's
// order kept.
func resolvePath(p string, b binding) (string, error) {
	pathPart, query, hasQuery := strings.Cut(p, "?")
	out, err := b.fill(pathPart, url.PathEscape)
	if err != nil || !hasQuery {
		return out, err
	}
	pieces := strings.Split(query, "&")
	for i, piece := range pieces {
		k, v, _ := strings.Cut(piece, "=")
		if v, err = b.fill(v, func(s string) string { return s }); err != nil {
			return "", err
		}
		pieces[i] = k + "=" + queryEscape(v)
	}
	return out + "?" + strings.Join(pieces, "&"), nil
}

// jsonString is s escaped for the inside of a JSON string.
func jsonString(s string) string {
	var buf bytes.Buffer
	e := json.NewEncoder(&buf)
	e.SetEscapeHTML(false)
	_ = e.Encode(s)
	out := strings.TrimSuffix(buf.String(), "\n")
	return out[1 : len(out)-1]
}

// members is every person, in the order of their names, as Okta lists a
// group's members.
func (b binding) members() (string, error) {
	type member struct {
		Value   string `json:"value"`
		Display string `json:"display"`
	}
	list := []member{}
	for _, n := range sortedKeys(b.people) {
		id, ok := b.ids[n]
		if !ok {
			return "", fmt.Errorf("no step captured id:%s", n)
		}
		list = append(list, member{Value: id, Display: b.people[n].UserName})
	}
	out, err := json.Marshal(list)
	return string(out), err
}

func resolveBody(body json.RawMessage, b binding) ([]byte, error) {
	if len(body) == 0 {
		return nil, nil
	}
	s := string(body)
	if strings.Contains(s, `"{{members}}"`) {
		m, err := b.members()
		if err != nil {
			return nil, err
		}
		s = strings.ReplaceAll(s, `"{{members}}"`, m)
	}
	s, err := b.fill(s, jsonString)
	return []byte(s), err
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

// turns is the person and group of each turn a step is sent in.
func turns(each string, people map[string]Person, groups map[string]string) [][2]string {
	switch each {
	case "person":
		var t [][2]string
		for _, p := range sortedKeys(people) {
			t = append(t, [2]string{p, ""})
		}
		return t
	case "group":
		var t [][2]string
		for _, g := range sortedKeys(groups) {
			t = append(t, [2]string{"", g})
		}
		return t
	case "member":
		var t [][2]string
		for _, g := range sortedKeys(groups) {
			for _, p := range sortedKeys(people) {
				t = append(t, [2]string{p, g})
			}
		}
		return t
	}
	return [][2]string{{"", ""}}
}

// Play sends the scene's steps in order and records every answer whose
// status the vendor does not expect. Every request carries
// "Authorization: Bearer <Token>" (or the bare Token), a request with a body
// "Content-Type: application/scim+json", and a request of a scene named
// okta-… Okta's User-Agent. It stops with an error when a request
// cannot be built (a placeholder names a person, group or id it does not
// have, as when the step that would capture the id failed), when a step's
// expected answer carries no id to capture, or when a request fails to
// reach the server; the Result then holds what was learned so far.
func (c *Client) Play(ctx context.Context, s Scene, people map[string]Person, groups map[string]string) (Result, error) {
	res := Result{IDs: map[string]string{}, GroupIDs: map[string]string{}}
	for i, st := range s.Steps {
		for _, turn := range turns(st.Each, people, groups) {
			b := binding{people: people, groups: groups, ids: res.IDs, gids: res.GroupIDs, person: turn[0], group: turn[1]}
			if err := c.playTurn(ctx, s, i, st, b, &res); err != nil {
				return res, fmt.Errorf("scimtest: %s step %d: %w", s.Name, i, err)
			}
		}
	}
	return res, nil
}

func (c *Client) playTurn(ctx context.Context, s Scene, i int, st Step, b binding, res *Result) error {
	p, err := resolvePath(st.Path, b)
	if err != nil {
		return err
	}
	body, err := resolveBody(st.Body, b)
	if err != nil {
		return err
	}
	if c.onStep != nil {
		c.onStep(i, st, b.person, b.group)
	}
	for page := 0; ; page++ {
		status, answer, err := c.send(ctx, s, st.Method, p, body)
		if err != nil {
			return err
		}
		ok := status == st.Want || slices.Contains(st.Also, status)
		if c.Answered != nil {
			c.Answered(Answer{Index: i, Step: st, Person: b.person, Group: b.group, Method: st.Method, Path: p,
				Status: status, OK: ok, Body: answer})
		}
		if !ok {
			res.Failed = append(res.Failed, StepFailure{Index: i, Got: status, Want: st.Want,
				Person: b.person, Group: b.group, Body: string(answer)})
			return nil
		}
		if st.Capture != "" {
			id := capturedID(answer)
			if id == "" {
				return fmt.Errorf("the answer carries no id for %s", st.Capture)
			}
			kind, who, _ := strings.Cut(st.Capture, ":")
			if kind == "gid" {
				res.GroupIDs[b.who(kind, who)] = id
			} else {
				res.IDs[b.who(kind, who)] = id
			}
		}
		if !st.Pages {
			return nil
		}
		if page+1 >= maxPages {
			return fmt.Errorf("more than %d pages", maxPages)
		}
		next, more := nextPage(p, answer)
		if !more {
			return nil
		}
		p = next
	}
}

// nextPage is p asking for the page after the one answered, and whether
// there is one: Okta reads on while startIndex+count-1 < totalResults.
func nextPage(p string, answer []byte) (string, bool) {
	var list struct {
		TotalResults int `json:"totalResults"`
	}
	if json.Unmarshal(answer, &list) != nil {
		return "", false
	}
	base, query, _ := strings.Cut(p, "?")
	pieces := strings.Split(query, "&")
	start, count, at := 0, 0, -1
	for i, piece := range pieces {
		k, v, _ := strings.Cut(piece, "=")
		n, err := strconv.Atoi(v)
		if err != nil {
			continue
		}
		switch k {
		case "startIndex":
			start, at = n, i
		case "count":
			count = n
		}
	}
	if at < 0 || count < 1 || start+count-1 >= list.TotalResults {
		return "", false
	}
	pieces[at] = "startIndex=" + strconv.Itoa(start+count)
	return base + "?" + strings.Join(pieces, "&"), true
}

// capturedID is a resource answer's "id", or a list answer's first
// resource's.
func capturedID(answer []byte) string {
	var r struct {
		ID        string `json:"id"`
		Resources []struct {
			ID string `json:"id"`
		} `json:"Resources"`
	}
	if json.Unmarshal(answer, &r) != nil {
		return ""
	}
	if r.ID != "" {
		return r.ID
	}
	if len(r.Resources) > 0 {
		return r.Resources[0].ID
	}
	return ""
}

func (c *Client) send(ctx context.Context, s Scene, method, p string, body []byte) (int, []byte, error) {
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimSuffix(c.Base, "/")+p, rd)
	if err != nil {
		return 0, nil, err
	}
	if c.BareToken {
		req.Header.Set("Authorization", c.Token)
	} else {
		req.Header.Set("Authorization", "Bearer "+c.Token)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/scim+json")
	}
	if strings.HasPrefix(s.Name, "okta-") {
		req.Header.Set("User-Agent", oktaAgent)
	}
	hc := c.HTTP
	if hc == nil {
		hc = http.DefaultClient
	}
	resp, err := hc.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	answer, err := io.ReadAll(io.LimitReader(resp.Body, maxAnswer))
	if err != nil {
		return 0, nil, err
	}
	return resp.StatusCode, answer, nil
}

func newUUID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err)
	}
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}
