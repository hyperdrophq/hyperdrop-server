// Command hyperdrop-fakeslack is the fake Slack of the server's tests
// (internal/login/slacktest) as a process, for the web client's end-to-end
// suite: a test server started with HYPERDROP_SLACK_ENDPOINTS naming its URL
// signs people in through it and reads its directory. It is a development
// tool: no release builds it.
//
//	hyperdrop-fakeslack [-listen 127.0.0.1:18086] [-url http://host:port] [-user ID,name,Real Name,email]...
//
// Each -user adds a full member of the fake's one workspace (slacktest.Team,
// slacktest.TeamName). Beside Slack's own paths the fake answers a control
// API under /fake/, for the test driving it; it has no authentication, so
// the fake listens where only the test reaches it:
//
//	GET  /fake/app                   the app's credentials and workspace: {"clientId","clientSecret","botToken","team","teamName"}
//	GET  /fake/users                 the directory: [{"id","name","realName","email","deleted"}]
//	POST /fake/next-sign-in          {"user":"<id>"}: the person the authorize page signs in next
//	POST /fake/users/{id}/deactivate the person leaves the workspace (deleted, as Slack answers it)
//	POST /fake/users/{id}/reactivate the same person returns to the workspace
//	GET  /fake/messages              every message the app posted: [{"to","text"}]
//	POST /fake/user-groups           {"team","id","handle","name","members":["<id>"]}: adds or replaces a user group ("team" defaults to the workspace)
//	DELETE /fake/user-groups/{id}    the user group is gone (no_such_subteam)
//	POST /fake/user-groups/{id}/disable the user group is disabled: usergroups.list leaves it out
//	POST /fake/users/{id}/guest-in   {"teams":["<team id>"]}: the person is a guest in those workspaces ([] makes them a member again)
//	POST /fake/plan                  {"plan":"free"}: the user group methods answer plan_upgrade_required ("" restores a paid plan)
//	POST /fake/scopes                {"scopes":["<scope>"]}: the bot token's scopes, in x-oauth-scopes and missing_scope
//	POST /fake/rate-limit            {"method","times","retryAfterSeconds"}: the method's next calls answer HTTP 429
//	POST /fake/fail-page             {"method","page"}: the method fails that page (from 1; 0 clears)
//	POST /fake/refuse                {"method","code"}: the method answers "ok": false with code ("" clears)
//
// Every POST body is JSON with no field but the ones named; anything else is 400.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"hyperdrop/server/internal/login/slacktest"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:], os.Stderr, nil); err != nil {
		if !errors.Is(err, flag.ErrHelp) {
			fmt.Fprintln(os.Stderr, "hyperdrop-fakeslack:", err)
		}
		os.Exit(2)
	}
}

// config is what the flags name.
type config struct {
	listen string
	url    string
	users  []slacktest.User
}

// userList is the repeated -user flag.
type userList []slacktest.User

func (u *userList) String() string { return fmt.Sprint(len(*u), " users") }

// Set reads one person: "ID,name,Real Name,email", each part non-empty.
func (u *userList) Set(v string) error {
	parts := strings.Split(v, ",")
	if len(parts) != 4 || slices.Contains(parts, "") {
		return fmt.Errorf("%q is not ID,name,Real Name,email", v)
	}
	*u = append(*u, slacktest.User{ID: parts[0], TeamID: slacktest.Team, Name: parts[1], RealName: parts[2], Email: parts[3]})
	return nil
}

func parseFlags(args []string, stderr io.Writer) (config, error) {
	fs := flag.NewFlagSet("hyperdrop-fakeslack", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var c config
	var users userList
	fs.StringVar(&c.listen, "listen", "127.0.0.1:18086", "the address to listen on")
	fs.StringVar(&c.url, "url", "", "the fake's base URL as the server and the browser reach it, the ID tokens' issuer (default: http:// and the listen address)")
	fs.Var(&users, "user", "a member of the workspace, `ID,name,Real Name,email` (repeatable)")
	if err := fs.Parse(args); err != nil {
		return config{}, err
	}
	if fs.NArg() > 0 {
		return config{}, fmt.Errorf("unexpected arguments: %s", strings.Join(fs.Args(), " "))
	}
	c.users = users
	return c, nil
}

// run serves the fake the flags in args describe until ctx ends. ready, when
// set, is handed the fake once it serves.
func run(ctx context.Context, args []string, stderr io.Writer, ready func(*slacktest.Fake)) error {
	c, err := parseFlags(args, stderr)
	if err != nil {
		return err
	}
	l, err := net.Listen("tcp", c.listen)
	if err != nil {
		return err
	}
	f, err := slacktest.Serve(l, c.url)
	if err != nil {
		return err
	}
	defer f.Close()
	newControl(f, c.users).register(f)
	logger := log.New(stderr, "", log.LstdFlags)
	logger.Printf("fake Slack serving %s on %s with %d users", f.URL(), l.Addr(), len(c.users))
	if ready != nil {
		ready(f)
	}
	<-ctx.Done()
	return nil
}

// control is the fake's control API over the fake f and the directory it
// was seeded with.
type control struct {
	f     *slacktest.Fake
	mu    sync.Mutex
	users []slacktest.User
}

func newControl(f *slacktest.Fake, users []slacktest.User) *control {
	for _, u := range users {
		f.AddUser(u)
	}
	return &control{f: f, users: slices.Clone(users)}
}

func (c *control) register(f *slacktest.Fake) {
	f.Handle("GET /fake/app", http.HandlerFunc(c.app))
	f.Handle("GET /fake/users", http.HandlerFunc(c.list))
	f.Handle("POST /fake/next-sign-in", http.HandlerFunc(c.nextSignIn))
	f.Handle("POST /fake/users/{id}/deactivate", http.HandlerFunc(c.changeActivation))
	f.Handle("POST /fake/users/{id}/reactivate", http.HandlerFunc(c.changeActivation))
	f.Handle("GET /fake/messages", http.HandlerFunc(c.messages))
	f.Handle("POST /fake/user-groups", http.HandlerFunc(c.addUserGroup))
	f.Handle("DELETE /fake/user-groups/{id}", http.HandlerFunc(c.removeUserGroup))
	f.Handle("POST /fake/user-groups/{id}/disable", http.HandlerFunc(c.disableUserGroup))
	f.Handle("POST /fake/users/{id}/guest-in", http.HandlerFunc(c.guestIn))
	f.Handle("POST /fake/plan", http.HandlerFunc(c.setPlan))
	f.Handle("POST /fake/scopes", http.HandlerFunc(c.setScopes))
	f.Handle("POST /fake/rate-limit", http.HandlerFunc(c.rateLimit))
	f.Handle("POST /fake/fail-page", http.HandlerFunc(c.failPage))
	f.Handle("POST /fake/refuse", http.HandlerFunc(c.refuse))
}

// decode reads r's body into v, refusing a body that is not one JSON object of v's fields with
// 400; it reports whether it read one.
func decode(w http.ResponseWriter, r *http.Request, v any) bool {
	d := json.NewDecoder(r.Body)
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil || d.More() {
		http.Error(w, "the body is not the JSON object this route reads", http.StatusBadRequest)
		return false
	}
	return true
}

func (c *control) addUserGroup(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Team    string   `json:"team"`
		ID      string   `json:"id"`
		Handle  string   `json:"handle"`
		Name    string   `json:"name"`
		Members []string `json:"members"`
	}
	if !decode(w, r, &body) {
		return
	}
	if body.ID == "" || body.Handle == "" {
		http.Error(w, "a user group needs an id and a handle", http.StatusBadRequest)
		return
	}
	if body.Team == "" {
		body.Team = slacktest.Team
	}
	c.f.AddUserGroup(body.Team, body.ID, body.Handle, body.Name, body.Members...)
	w.WriteHeader(http.StatusNoContent)
}

func (c *control) removeUserGroup(w http.ResponseWriter, r *http.Request) {
	c.f.RemoveUserGroup(r.PathValue("id"))
	w.WriteHeader(http.StatusNoContent)
}

func (c *control) disableUserGroup(w http.ResponseWriter, r *http.Request) {
	if !c.f.DisableUserGroup(r.PathValue("id")) {
		http.Error(w, "no user group with that id", http.StatusNotFound)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (c *control) guestIn(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Teams []string `json:"teams"`
	}
	if !decode(w, r, &body) {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	i := c.find(r.PathValue("id"))
	if i < 0 {
		http.Error(w, "nobody with that id", http.StatusNotFound)
		return
	}
	c.users[i].GuestIn = slices.Clone(body.Teams)
	c.f.AddUser(c.users[i])
	w.WriteHeader(http.StatusNoContent)
}

func (c *control) setPlan(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Plan string `json:"plan"`
	}
	if !decode(w, r, &body) {
		return
	}
	c.f.SetPlan(body.Plan)
	w.WriteHeader(http.StatusNoContent)
}

func (c *control) setScopes(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Scopes []string `json:"scopes"`
	}
	if !decode(w, r, &body) {
		return
	}
	c.f.SetScopes(body.Scopes...)
	w.WriteHeader(http.StatusNoContent)
}

func (c *control) rateLimit(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Method            string `json:"method"`
		Times             int    `json:"times"`
		RetryAfterSeconds int    `json:"retryAfterSeconds"`
	}
	if !decode(w, r, &body) {
		return
	}
	if body.Method == "" || body.Times < 0 || body.RetryAfterSeconds < 0 {
		http.Error(w, "a rate limit needs a method and no negative number", http.StatusBadRequest)
		return
	}
	c.f.RateLimit(body.Method, body.Times, time.Duration(body.RetryAfterSeconds)*time.Second)
	w.WriteHeader(http.StatusNoContent)
}

func (c *control) failPage(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Method string `json:"method"`
		Page   int    `json:"page"`
	}
	if !decode(w, r, &body) {
		return
	}
	if body.Method == "" || body.Page < 0 {
		http.Error(w, "a failing page needs a method and a page from 0", http.StatusBadRequest)
		return
	}
	c.f.FailPage(body.Method, body.Page)
	w.WriteHeader(http.StatusNoContent)
}

func (c *control) refuse(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Method string `json:"method"`
		Code   string `json:"code"`
	}
	if !decode(w, r, &body) {
		return
	}
	if body.Method == "" {
		http.Error(w, "a refusal needs a method", http.StatusBadRequest)
		return
	}
	c.f.Refuse(body.Method, body.Code)
	w.WriteHeader(http.StatusNoContent)
}

func answer(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(v)
}

func (c *control) app(w http.ResponseWriter, r *http.Request) {
	answer(w, map[string]string{
		"clientId": slacktest.ClientID, "clientSecret": slacktest.ClientSecret, "botToken": slacktest.BotToken,
		"team": slacktest.Team, "teamName": slacktest.TeamName,
	})
}

type userView struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	RealName string `json:"realName"`
	Email    string `json:"email"`
	Deleted  bool   `json:"deleted"`
}

func (c *control) list(w http.ResponseWriter, r *http.Request) {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := []userView{}
	for _, u := range c.users {
		out = append(out, userView{ID: u.ID, Name: u.Name, RealName: u.RealName, Email: u.Email, Deleted: u.Deleted})
	}
	answer(w, out)
}

// find answers the index of the person id in the directory, -1 for nobody.
func (c *control) find(id string) int {
	return slices.IndexFunc(c.users, func(u slacktest.User) bool { return u.ID == id })
}

func (c *control) nextSignIn(w http.ResponseWriter, r *http.Request) {
	var body struct {
		User string `json:"user"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		http.Error(w, "the body is not {\"user\":\"<id>\"}", http.StatusBadRequest)
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.find(body.User) < 0 {
		http.Error(w, "nobody with that id", http.StatusNotFound)
		return
	}
	c.f.NextSignIn(body.User)
	w.WriteHeader(http.StatusNoContent)
}

func (c *control) changeActivation(w http.ResponseWriter, r *http.Request) {
	c.mu.Lock()
	defer c.mu.Unlock()
	i := c.find(r.PathValue("id"))
	if i < 0 {
		http.Error(w, "nobody with that id", http.StatusNotFound)
		return
	}
	c.users[i].Deleted = strings.HasSuffix(r.URL.Path, "/deactivate")
	c.f.AddUser(c.users[i])
	w.WriteHeader(http.StatusNoContent)
}

type messageView struct {
	To   string `json:"to"`
	Text string `json:"text"`
}

func (c *control) messages(w http.ResponseWriter, r *http.Request) {
	out := []messageView{}
	for _, m := range c.f.Messages() {
		out = append(out, messageView{To: m.To, Text: m.Text})
	}
	answer(w, out)
}
