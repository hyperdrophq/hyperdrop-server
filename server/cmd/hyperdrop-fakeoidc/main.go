// Command hyperdrop-fakeoidc is the fake OpenID Connect issuer of the server's tests
// (internal/login/oidctest) as a process, for an end-to-end run of a company login of the kind
// okta or oidc: a test server started with HYPERDROP_ALLOW_PRIVATE=1 takes its http:// address as
// the login's issuer, reads its discovery document and signs people in through it. It is a
// development tool: no release builds it.
//
//	hyperdrop-fakeoidc [-listen 127.0.0.1:18087] [-allow-remote] [-url http://host:port] -user sub,email,name[,claim=value]...
//
// Each -user (at least one) is a person the fake can sign in: its subject, email and name claims,
// and any further string claims (hd=example.com, groups=staff). The issuer is -url, the address
// the server and the browser both reach the fake at, or else http:// and the address the fake
// listens on (127.0.0.1 for an unspecified host). It listens on a loopback
// address only, unless -allow-remote is set: its control API has no authentication. Beside the
// issuer's own paths it answers that API under /fake/, for the test driving it:
//
//	GET  /fake/app   what the test pastes into the login: {"issuer","clientId","clientSecret"}
//	POST /fake/next  {"sub":"<subject>"}: the person the next authorize that issues a code signs
//	                 in; after it, the first -user again
//	POST /fake/deny  the next authorize answers error=access_denied, and signs nobody in
//
// Both POST routes take only Content-Type: application/json (415 otherwise).
//
// Each authorize approves at once, with no page: it signs in the person /fake/next chose, or the
// first -user.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"mime"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"slices"
	"strings"
	"sync"
	"syscall"

	"hyperdrop/server/internal/login/oidctest"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:], os.Stderr, nil); err != nil {
		if !errors.Is(err, flag.ErrHelp) {
			fmt.Fprintln(os.Stderr, "hyperdrop-fakeoidc:", err)
		}
		os.Exit(2)
	}
}

// config is what the flags name.
type config struct {
	listen      string
	url         string
	allowRemote bool
	users       []person
}

// person is one -user: the claims of the ID token that signs them in.
type person struct {
	sub    string
	claims map[string]any
}

// reserved are the claims a -user may not set beyond its three: the fake writes them itself.
var reserved = []string{"sub", "email", "name", "iss", "aud", "exp", "iat", "nonce"}

// userList is the repeated -user flag.
type userList []person

func (u *userList) String() string { return fmt.Sprint(len(*u), " users") }

// Set reads one person: "sub,email,name" with each part non-empty, then any claim=value parts,
// each claim named once and none of the reserved ones; a subject is given once.
func (u *userList) Set(v string) error {
	parts := strings.Split(v, ",")
	if len(parts) < 3 || slices.Contains(parts[:3], "") {
		return fmt.Errorf("%q is not sub,email,name[,claim=value...]", v)
	}
	if slices.ContainsFunc(*u, func(p person) bool { return p.sub == parts[0] }) {
		return fmt.Errorf("the subject %q is given twice", parts[0])
	}
	claims := map[string]any{"sub": parts[0], "email": parts[1], "name": parts[2]}
	for _, kv := range parts[3:] {
		k, val, ok := strings.Cut(kv, "=")
		switch {
		case !ok || k == "":
			return fmt.Errorf("%q in %q is not claim=value", kv, v)
		case slices.Contains(reserved, k):
			return fmt.Errorf("the claim %q in %q is the fake's own", k, v)
		case claims[k] != nil:
			return fmt.Errorf("the claim %q is given twice in %q", k, v)
		}
		claims[k] = val
	}
	*u = append(*u, person{sub: parts[0], claims: claims})
	return nil
}

func parseFlags(args []string, stderr io.Writer) (config, error) {
	fs := flag.NewFlagSet("hyperdrop-fakeoidc", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var c config
	var users userList
	fs.StringVar(&c.listen, "listen", "127.0.0.1:18087", "the address to listen on, a loopback one unless -allow-remote")
	fs.StringVar(&c.url, "url", "", "the fake's base URL as the server and the browser reach it, the issuer (default: http:// and the listen address)")
	fs.BoolVar(&c.allowRemote, "allow-remote", false, "listen on an address that is not loopback; the control API has no authentication")
	fs.Var(&users, "user", "a person the fake signs in, `sub,email,name[,claim=value...]` (repeatable; the first is the default)")
	if err := fs.Parse(args); err != nil {
		return config{}, err
	}
	if fs.NArg() > 0 {
		return config{}, fmt.Errorf("unexpected arguments: %s", strings.Join(fs.Args(), " "))
	}
	if len(users) == 0 {
		return config{}, errors.New("name at least one -user")
	}
	if c.url != "" {
		u, err := url.Parse(c.url)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil ||
			strings.Trim(u.Path, "/") != "" || u.RawQuery != "" || u.Fragment != "" {
			return config{}, fmt.Errorf("-url %q is not an http:// or https:// address with a host and no path", c.url)
		}
	}
	if !c.allowRemote && !loopback(c.listen) {
		return config{}, fmt.Errorf("%s is not a loopback address; the control API has no authentication (-allow-remote listens anyway)", c.listen)
	}
	c.users = users
	return c, nil
}

// loopback reports whether the listen address addr names a loopback host: localhost or a
// loopback IP. An empty or unspecified host, which listens everywhere, is not one.
func loopback(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// run serves the fake the flags in args describe until ctx ends. ready, when set, is handed the
// fake once it serves.
func run(ctx context.Context, args []string, stderr io.Writer, ready func(*oidctest.Fake)) error {
	c, err := parseFlags(args, stderr)
	if err != nil {
		return err
	}
	f, err := oidctest.Serve(c.listen, c.url)
	if err != nil {
		return err
	}
	defer f.Close()
	newControl(c.users).register(f)
	logger := log.New(stderr, "", log.LstdFlags)
	logger.Printf("fake OpenID Connect issuer serving %s with %d users", f.Issuer(), len(c.users))
	if ready != nil {
		ready(f)
	}
	<-ctx.Done()
	return nil
}

// control is the fake's control API over the people it can sign in.
type control struct {
	users []person

	mu sync.Mutex
	// next is the index of the person the next authorize signs in, -1 for the first -user.
	next int
}

func newControl(users []person) *control {
	return &control{users: slices.Clone(users), next: -1}
}

func (c *control) register(f *oidctest.Fake) {
	f.ChooseAtAuthorize(c.choose)
	f.Handle("GET /fake/app", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		answer(w, map[string]string{"issuer": f.Issuer(), "clientId": oidctest.ClientID, "clientSecret": oidctest.ClientSecret})
	}))
	f.Handle("POST /fake/next", jsonOnly(http.HandlerFunc(c.chooseNext)))
	f.Handle("POST /fake/deny", jsonOnly(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.Deny()
		w.WriteHeader(http.StatusNoContent)
	})))
}

// jsonOnly answers 415 to a request whose Content-Type is not application/json, so a web page,
// which can POST a form or text across origins without asking, cannot drive the control API.
func jsonOnly(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || mt != "application/json" {
			http.Error(w, "the control API takes Content-Type: application/json", http.StatusUnsupportedMediaType)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// choose answers the claims of the person an authorize signs in, the one /fake/next chose once,
// else the first -user.
func (c *control) choose() map[string]any {
	c.mu.Lock()
	defer c.mu.Unlock()
	p := c.users[0]
	if c.next >= 0 {
		p, c.next = c.users[c.next], -1
	}
	return p.claims
}

func (c *control) chooseNext(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Sub string `json:"sub"`
	}
	d := json.NewDecoder(r.Body)
	d.DisallowUnknownFields()
	if err := d.Decode(&body); err != nil || d.More() {
		http.Error(w, `the body is not {"sub":"<subject>"}`, http.StatusBadRequest)
		return
	}
	i := slices.IndexFunc(c.users, func(p person) bool { return p.sub == body.Sub })
	if i < 0 {
		http.Error(w, "no -user with that subject", http.StatusNotFound)
		return
	}
	c.mu.Lock()
	c.next = i
	c.mu.Unlock()
	w.WriteHeader(http.StatusNoContent)
}

func answer(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(v)
}
