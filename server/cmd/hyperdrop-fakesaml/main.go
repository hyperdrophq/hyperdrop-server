// Command hyperdrop-fakesaml is the fake SAML identity provider of the server's tests
// (internal/login/samltest) as a process, for an end-to-end run of a company login of the kind
// saml: a test server started with HYPERDROP_ALLOW_PRIVATE=1 takes its http:// metadata address,
// or the metadata XML itself, as the login's provider and signs people in through it. It is a
// development tool: no release builds it.
//
//	hyperdrop-fakesaml [-listen 127.0.0.1:18089] [-allow-remote] [-url http://host:port] -user nameid,email,name[,attr=value]...
//
// Each -user (at least one) is a person the fake can sign in: its persistent NameID, its email and
// displayName attributes, and any further attributes (groups=staff); an attribute named more than
// once carries each value. The entity id is -url's /metadata, -url being the address the server
// and the browser both reach the fake at, or else http:// and the address the fake listens on
// (127.0.0.1 for an unspecified host). It listens on a loopback address only, unless -allow-remote
// is set: its control API has no authentication. Beside the provider's own paths (/metadata, and
// /sso, the sign-in page) it answers that API under /fake/, for the test driving it:
//
//	GET  /fake/app          what the test gives the login: {"entityId","metadataUrl","metadataXml"}
//	POST /fake/next         {"nameId":"<NameID>"}: the person the next answer signs in; after it,
//	                        the first -user again
//	POST /fake/deny         the next answer is a refusal (status Responder/AuthnFailed), and signs
//	                        nobody in
//	POST /fake/rotate       {"keepOld":true|false}: a new key signs from now on; the metadata lists
//	                        the new certificate, then the old one when keepOld is true
//	GET  /fake/unsolicited?acs=<ACS address>
//	                        a page that posts, as soon as it loads, an answer nobody asked for to
//	                        that ACS (an http or https address ending /acs, as a login's
//	                        /login/<id>/acs does): no InResponseTo and no RelayState
//
// The POST routes take only Content-Type: application/json (415 otherwise).
//
// Each sign-in approves at once: /sso answers a page that posts the signed answer to the login's
// ACS as soon as it loads, naming the person /fake/next chose, or the first -user.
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

	"hyperdrop/server/internal/login/samltest"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:], os.Stderr, nil); err != nil {
		if !errors.Is(err, flag.ErrHelp) {
			fmt.Fprintln(os.Stderr, "hyperdrop-fakesaml:", err)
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

// person is one -user: the NameID and the attributes of the answer that signs them in.
type person struct {
	nameID string
	attrs  map[string][]string
}

// reserved are the attributes a -user may not set beyond its three: the fake writes them itself.
var reserved = []string{"email", "displayName"}

// userList is the repeated -user flag.
type userList []person

func (u *userList) String() string { return fmt.Sprint(len(*u), " users") }

// Set reads one person: "nameid,email,name" with each part non-empty, then any attr=value parts,
// none of the reserved ones; an attribute named again adds a value. A NameID is given once.
func (u *userList) Set(v string) error {
	parts := strings.Split(v, ",")
	if len(parts) < 3 || slices.Contains(parts[:3], "") {
		return fmt.Errorf("%q is not nameid,email,name[,attr=value...]", v)
	}
	if slices.ContainsFunc(*u, func(p person) bool { return p.nameID == parts[0] }) {
		return fmt.Errorf("the NameID %q is given twice", parts[0])
	}
	attrs := map[string][]string{"email": {parts[1]}, "displayName": {parts[2]}}
	for _, kv := range parts[3:] {
		k, val, ok := strings.Cut(kv, "=")
		switch {
		case !ok || k == "":
			return fmt.Errorf("%q in %q is not attr=value", kv, v)
		case slices.Contains(reserved, k):
			return fmt.Errorf("the attribute %q in %q is the fake's own", k, v)
		}
		attrs[k] = append(attrs[k], val)
	}
	*u = append(*u, person{nameID: parts[0], attrs: attrs})
	return nil
}

func parseFlags(args []string, stderr io.Writer) (config, error) {
	fs := flag.NewFlagSet("hyperdrop-fakesaml", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var c config
	var users userList
	fs.StringVar(&c.listen, "listen", "127.0.0.1:18089", "the address to listen on, a loopback one unless -allow-remote")
	fs.StringVar(&c.url, "url", "", "the fake's base URL as the server and the browser reach it, which the entity id names (default: http:// and the listen address)")
	fs.BoolVar(&c.allowRemote, "allow-remote", false, "listen on an address that is not loopback; the control API has no authentication")
	fs.Var(&users, "user", "a person the fake signs in, `nameid,email,name[,attr=value...]` (repeatable; the first is the default)")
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
func run(ctx context.Context, args []string, stderr io.Writer, ready func(*samltest.Fake)) error {
	c, err := parseFlags(args, stderr)
	if err != nil {
		return err
	}
	f, err := samltest.Serve(c.listen, c.url)
	if err != nil {
		return err
	}
	defer f.Close()
	newControl(c.users).register(f)
	logger := log.New(stderr, "", log.LstdFlags)
	logger.Printf("fake SAML identity provider serving %s with %d users", f.EntityID(), len(c.users))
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
	// next is the index of the person the next answer signs in, -1 for the first -user.
	next int
}

func newControl(users []person) *control {
	return &control{users: slices.Clone(users), next: -1}
}

func (c *control) register(f *samltest.Fake) {
	f.ChooseAtAnswer(c.choose)
	f.Handle("GET /fake/app", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		answer(w, map[string]string{"entityId": f.EntityID(), "metadataUrl": f.MetadataURL(), "metadataXml": string(f.Metadata())})
	}))
	f.Handle("POST /fake/next", jsonOnly(http.HandlerFunc(c.chooseNext)))
	f.Handle("POST /fake/deny", jsonOnly(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.Tamper("status-denied")
		w.WriteHeader(http.StatusNoContent)
	})))
	f.Handle("POST /fake/rotate", jsonOnly(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			KeepOld *bool `json:"keepOld"`
		}
		if !decode(r, &body) || body.KeepOld == nil {
			http.Error(w, `the body is not {"keepOld":true|false}`, http.StatusBadRequest)
			return
		}
		f.RotateKeys(*body.KeepOld)
		w.WriteHeader(http.StatusNoContent)
	})))
	f.Handle("GET /fake/unsolicited", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		acs := r.URL.Query().Get("acs")
		form, err := f.UnsolicitedTo(acs)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		samltest.WritePage(w, acs, form)
	}))
}

// jsonOnly answers 415 to a request whose Content-Type is not application/json, so a web page,
// which can POST a form or text across origins without asking, cannot drive the POST routes. A
// page can still open /sso or /fake/unsolicited, whose answer spends a pending /fake/next choice
// or /fake/deny.
func jsonOnly(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || mt != "application/json" {
			http.Error(w, "the control API takes Content-Type: application/json", http.StatusUnsupportedMediaType)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// decode reads r's body as exactly one JSON value into v, refusing a field v does not name.
func decode(r *http.Request, v any) bool {
	d := json.NewDecoder(r.Body)
	d.DisallowUnknownFields()
	return d.Decode(v) == nil && !d.More()
}

// choose answers the person an answer signs in, the one /fake/next chose once, else the first
// -user.
func (c *control) choose() samltest.Person {
	c.mu.Lock()
	defer c.mu.Unlock()
	p := c.users[0]
	if c.next >= 0 {
		p, c.next = c.users[c.next], -1
	}
	attrs := make(map[string][]string, len(p.attrs))
	for k, v := range p.attrs {
		attrs[k] = slices.Clone(v)
	}
	return samltest.Person{NameID: p.nameID, Attributes: attrs}
}

func (c *control) chooseNext(w http.ResponseWriter, r *http.Request) {
	var body struct {
		NameID string `json:"nameId"`
	}
	if !decode(r, &body) {
		http.Error(w, `the body is not {"nameId":"<NameID>"}`, http.StatusBadRequest)
		return
	}
	i := slices.IndexFunc(c.users, func(p person) bool { return p.nameID == body.NameID })
	if i < 0 {
		http.Error(w, "no -user with that NameID", http.StatusNotFound)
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
