// Command hyperdrop-fakescim is the fake SCIM client of the server's tests
// (internal/scim/scimtest) as a process: it replays one of Okta's or
// Microsoft Entra ID's request sequences, as each vendor's documentation
// shows them, against a server's SCIM endpoint, for an end-to-end run of a
// company login's pushed directory. It is a development tool: no release
// builds it.
//
//	hyperdrop-fakescim -url https://host/scim/v2 -token hdscim_… -scene <name> [-bare]
//	    [-person name,userName,externalId,displayName,email]... [-group name]... [-timeout 2m]
//
// -url is the address the login's token was minted for, -token the token
// (sent as "Authorization: Bearer <token>", or bare with -bare, as Okta's
// Header mode sends it). Each -person is a person the scene pushes, its
// five values separated by commas (name and userName non-empty; name keys
// the person and orders the turns); each -group a group by its display
// name. A scene acts on every person and group given, so a scene that
// disables people disables each one named.
//
// It prints one JSON line per step of the scene to stdout:
//
//	{"scene","step","method","path","requests","statuses":[…],"ok"[,"failed":[{"person","group","status","want","body"}]]}
//
// path being the step's path as the scene writes it, before its
// placeholders are filled. It exits 0 when every request was answered as
// the vendor expects, 1 when a step was not or the replay could not go on
// (the error on stderr names the step), and 2 for a flag it cannot use.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"hyperdrop/server/internal/scim/scimtest"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	err := run(ctx, os.Args[1:], os.Stdout, os.Stderr)
	stop()
	var usage usageError
	switch {
	case err == nil:
	case errors.Is(err, flag.ErrHelp):
		os.Exit(2)
	case errors.As(err, &usage):
		fmt.Fprintln(os.Stderr, "hyperdrop-fakescim:", err)
		os.Exit(2)
	default:
		fmt.Fprintln(os.Stderr, "hyperdrop-fakescim:", err)
		os.Exit(1)
	}
}

// usageError is a flag run cannot use.
type usageError struct{ error }

// config is what the flags name.
type config struct {
	url, token string
	bare       bool
	scene      scimtest.Scene
	people     map[string]scimtest.Person
	groups     map[string]string
	timeout    time.Duration
}

// personList is the repeated -person flag.
type personList map[string]scimtest.Person

func (p personList) String() string { return fmt.Sprint(len(p), " people") }

// Set reads one person: "name,userName,externalId,displayName,email", name
// and userName non-empty, each name given once.
func (p personList) Set(v string) error {
	parts := strings.Split(v, ",")
	if len(parts) != 5 || parts[0] == "" || parts[1] == "" {
		return fmt.Errorf("%q is not name,userName,externalId,displayName,email", v)
	}
	if _, ok := p[parts[0]]; ok {
		return fmt.Errorf("the person %q is given twice", parts[0])
	}
	p[parts[0]] = scimtest.Person{Name: parts[0], UserName: parts[1], ExternalID: parts[2], DisplayName: parts[3], Email: parts[4]}
	return nil
}

// groupList is the repeated -group flag, each group keyed by its name.
type groupList map[string]string

func (g groupList) String() string { return fmt.Sprint(len(g), " groups") }

func (g groupList) Set(v string) error {
	if strings.TrimSpace(v) == "" {
		return errors.New("a group's name is empty")
	}
	if _, ok := g[v]; ok {
		return fmt.Errorf("the group %q is given twice", v)
	}
	g[v] = v
	return nil
}

func parseFlags(args []string, stderr io.Writer) (config, error) {
	fs := flag.NewFlagSet("hyperdrop-fakescim", flag.ContinueOnError)
	fs.SetOutput(stderr)
	c := config{people: map[string]scimtest.Person{}, groups: map[string]string{}}
	var scene string
	fs.StringVar(&c.url, "url", "", "the SCIM endpoint's base address, as the token's mint answered it (https://host/scim/v2)")
	fs.StringVar(&c.token, "token", "", "the login's SCIM token")
	fs.BoolVar(&c.bare, "bare", false, "send the token as the whole Authorization value, as Okta's Header mode does")
	fs.StringVar(&scene, "scene", "", "the scene to replay: one of "+strings.Join(scimtest.Names(), ", "))
	fs.Var(personList(c.people), "person", "a person the scene pushes, `name,userName,externalId,displayName,email` (repeatable)")
	fs.Var(groupList(c.groups), "group", "a group the scene pushes, by its display `name` (repeatable)")
	fs.DurationVar(&c.timeout, "timeout", 2*time.Minute, "how long the whole replay may take")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return config{}, err
		}
		return config{}, usageError{err}
	}
	if fs.NArg() > 0 {
		return config{}, usageError{fmt.Errorf("unexpected arguments: %s", strings.Join(fs.Args(), " "))}
	}
	u, err := url.Parse(c.url)
	if c.url == "" || err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil ||
		u.RawQuery != "" || u.Fragment != "" {
		return config{}, usageError{fmt.Errorf("-url %q is not an http:// or https:// address with a host and no query", c.url)}
	}
	if c.token == "" {
		return config{}, usageError{errors.New("name the token with -token")}
	}
	if c.timeout <= 0 {
		return config{}, usageError{errors.New("-timeout must be above zero")}
	}
	if c.scene, err = scimtest.Load(scene); err != nil {
		return config{}, usageError{fmt.Errorf("no scene %q; the scenes are %s", scene, strings.Join(scimtest.Names(), ", "))}
	}
	return c, nil
}

// stepLine is the line printed for one step.
type stepLine struct {
	Scene    string       `json:"scene"`
	Step     int          `json:"step"`
	Method   string       `json:"method"`
	Path     string       `json:"path"`
	Requests int          `json:"requests"`
	Statuses []int        `json:"statuses"`
	OK       bool         `json:"ok"`
	Failed   []failedTurn `json:"failed,omitempty"`
}

// failedTurn is one request of a step answered with a status the vendor
// does not expect.
type failedTurn struct {
	Person string `json:"person,omitempty"`
	Group  string `json:"group,omitempty"`
	Status int    `json:"status"`
	Want   int    `json:"want"`
	Body   string `json:"body,omitempty"`
}

// maxBody is how much of a failed answer's body a line carries.
const maxBody = 1 << 10

// run replays the scene the flags in args name, printing a line per step
// that ran to stdout, and answers an error naming the first step answered
// with a status the vendor does not expect, else the replay's own error (a
// request it could not send, or an id a later step needs that no step
// captured).
func run(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	c, err := parseFlags(args, stderr)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	answers := make([][]scimtest.Answer, len(c.scene.Steps))
	last := -1
	client := &scimtest.Client{Base: c.url, Token: c.token, BareToken: c.bare, Answered: func(a scimtest.Answer) {
		answers[a.Index] = append(answers[a.Index], a)
		last = a.Index
	}}
	_, playErr := client.Play(ctx, c.scene, c.people, c.groups)
	if playErr == nil {
		last = len(c.scene.Steps) - 1
	}
	enc := json.NewEncoder(stdout)
	enc.SetEscapeHTML(false)
	var failed error
	for i := 0; i <= last; i++ {
		st := c.scene.Steps[i]
		line := stepLine{Scene: c.scene.Name, Step: i, Method: st.Method, Path: st.Path, Statuses: []int{}, OK: true}
		for _, a := range answers[i] {
			line.Requests++
			line.Statuses = append(line.Statuses, a.Status)
			if a.OK {
				continue
			}
			line.OK = false
			body := string(a.Body)
			if len(body) > maxBody {
				body = body[:maxBody]
			}
			line.Failed = append(line.Failed, failedTurn{Person: a.Person, Group: a.Group, Status: a.Status, Want: st.Want, Body: body})
			if failed == nil {
				failed = fmt.Errorf("%s step %d (%s %s) was answered %d, want %d", c.scene.Name, i, st.Method, st.Path, a.Status, st.Want)
			}
		}
		if err := enc.Encode(line); err != nil {
			return err
		}
	}
	if failed != nil {
		return failed
	}
	return playErr
}
