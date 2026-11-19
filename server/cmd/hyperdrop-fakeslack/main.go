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
//	GET  /fake/messages              every message the app posted: [{"to","text"}]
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
	f.Handle("POST /fake/users/{id}/deactivate", http.HandlerFunc(c.deactivate))
	f.Handle("GET /fake/messages", http.HandlerFunc(c.messages))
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

func (c *control) deactivate(w http.ResponseWriter, r *http.Request) {
	c.mu.Lock()
	defer c.mu.Unlock()
	i := c.find(r.PathValue("id"))
	if i < 0 {
		http.Error(w, "nobody with that id", http.StatusNotFound)
		return
	}
	c.users[i].Deleted = true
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
