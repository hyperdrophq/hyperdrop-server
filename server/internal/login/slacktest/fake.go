// Package slacktest is a fake Slack for tests and local runs: Sign in with Slack (authorize,
// token, signing keys) and the Web API methods the slack package calls, over an httptest.Server.
// Its paths are Slack's own under one base URL, which is also the ID tokens' issuer. New starts
// one on a loopback port of its own; Serve starts one on a listener, under the URL its callers
// reach it at (cmd/hyperdrop-fakeslack, the fake as a process).
package slacktest

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"

	"hyperdrop/server/internal/login/slack"
)

// The fake's app credentials and its first workspace.
const (
	ClientID     = "1000000000.2000000000"
	ClientSecret = "fake-client-secret"
	BotToken     = "xoxb-fake-bot-token"
	Team         = "T1"
	TeamName     = "Fake Workspace"
)

// keyID names the fake's one signing key in its key set and in every ID token header.
const keyID = "fake-slack-key"

// User is a person in the fake's directory, with the fields users.info answers about them.
// EnterpriseTeams, when set, is the enterprise_user.teams of a user of the fake's organisation.
// GuestIn names the workspaces where the user is a guest: on an organisation install a users.list
// with one of them as team_id answers them restricted; on a plain install, GuestIn naming the
// install's workspace makes users.info and users.list answer them restricted.
type User struct {
	ID, TeamID, Name, RealName, Email                                          string
	Deleted, IsBot, IsRestricted, IsUltraRestricted, IsInvitedUser, IsStranger bool
	EnterpriseTeams, GuestIn                                                   []string
}

// DefaultScopes are the bot scopes the fake's token holds until SetScopes: the ones HyperDrop's
// app manifest asks for.
var DefaultScopes = []string{"users:read", "users:read.email", "chat:write", "usergroups:read", "team:read"}

// methodScopes names the bot scope each Web API method of the fake needs; a method missing here
// needs none.
var methodScopes = map[string]string{
	"team.info":             "team:read",
	"users.info":            "users:read",
	"users.list":            "users:read",
	"chat.postMessage":      "chat:write",
	"usergroups.list":       "usergroups:read",
	"usergroups.users.list": "usergroups:read",
}

// userGroup is a user group in the fake's directory: team is its workspace, or the organisation's
// id for a group every workspace of the organisation lists.
type userGroup struct {
	team, id, handle, name string
	members                []string
	disabled               bool
}

// limit is a run of rate-limited answers a method has still to give.
type limit struct {
	times      int
	retryAfter time.Duration
}

// Message is one chat.postMessage the fake received: To is its channel, a user ID.
type Message struct {
	To, Text string
}

// grant is a code the authorize page issued, waiting for the token exchange.
type grant struct {
	user, team, nonce, redirectURI, challenge string
}

// Fake is a fake Slack serving on an httptest.Server.
type Fake struct {
	srv *httptest.Server
	// base is the fake's base URL as its callers reach it, the issuer of its ID tokens.
	base   string
	mux    *http.ServeMux
	key    *rsa.PrivateKey
	forged *rsa.PrivateKey

	mu         sync.Mutex
	users      []User
	names      map[string]string
	team       string
	enterprise string
	orgTeams   []string
	next       string
	codes      map[string]grant
	messages   []Message
	down       bool
	slow       time.Duration
	tamper     string
	refuseMsg  string
	blind      bool
	infoAsked  []string
	groups     []userGroup
	plan       string
	scopes     []string
	limits     map[string]limit
	failPages  map[string]int
	refusals   map[string]string
	calls      map[string]int
}

// New starts a fake Slack with one workspace (Team, TeamName) and nobody in it. With t it is
// closed when the test ends and a failure to start fails the test; t may be nil, and then the
// caller closes it and a failure to start panics.
func New(t testing.TB) *Fake {
	f, err := build()
	if err != nil {
		if t == nil {
			panic(err)
		}
		t.Helper()
		t.Fatal(err)
	}
	f.srv = httptest.NewServer(f.gate(f.mux))
	f.base = f.srv.URL
	if t != nil {
		t.Cleanup(f.Close)
	}
	return f
}

// Serve starts a fake Slack like New(nil), serving on l until the caller's Close, which closes l
// too. base is its base URL as its callers reach l (a container's name, say, rather than the
// address it listens on), and so the issuer of its ID tokens; "" is "http://" and l's address.
func Serve(l net.Listener, base string) (*Fake, error) {
	f, err := build()
	if err != nil {
		l.Close()
		return nil, err
	}
	f.srv = &httptest.Server{Listener: l, Config: &http.Server{Handler: f.gate(f.mux)}}
	f.srv.Start()
	f.base = strings.TrimSuffix(base, "/")
	if f.base == "" {
		f.base = f.srv.URL
	}
	return f, nil
}

// build makes a fake Slack and its routes, not yet serving.
func build() (*Fake, error) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}
	forged, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}
	f := &Fake{mux: http.NewServeMux(), key: key, forged: forged, names: map[string]string{Team: TeamName}, team: Team, codes: map[string]grant{},
		scopes: slices.Clone(DefaultScopes), limits: map[string]limit{}, failPages: map[string]int{}, refusals: map[string]string{},
		calls: map[string]int{}}
	f.mux.HandleFunc("GET /openid/connect/authorize", f.authorize)
	f.mux.HandleFunc("POST /api/openid.connect.token", f.token)
	f.mux.HandleFunc("GET /openid/connect/keys", f.keys)
	for method, h := range map[string]func(http.ResponseWriter, *http.Request){
		"users.info":            f.usersInfo,
		"users.list":            f.usersList,
		"auth.test":             f.authTest,
		"auth.teams.list":       f.authTeamsList,
		"team.info":             f.teamInfo,
		"chat.postMessage":      f.postMessage,
		"usergroups.list":       f.userGroupsList,
		"usergroups.users.list": f.userGroupsUsersList,
	} {
		f.mux.HandleFunc("/api/"+method, f.bot(method, h))
	}
	return f, nil
}

// Handle serves h at pattern (an http.ServeMux pattern) beside the fake's own routes, under
// Down and Slow like them.
func (f *Fake) Handle(pattern string, h http.Handler) { f.mux.Handle(pattern, h) }

// Close stops the fake.
func (f *Fake) Close() { f.srv.Close() }

// URL is the fake's base URL, the issuer of its ID tokens.
func (f *Fake) URL() string { return f.base }

// Endpoints answers the fake's endpoints for the slack package.
func (f *Fake) Endpoints() slack.Endpoints {
	return slack.Endpoints{
		AuthURL:    f.base + "/openid/connect/authorize",
		TokenURL:   f.base + "/api/openid.connect.token",
		JWKSURL:    f.base + "/openid/connect/keys",
		Issuer:     f.base,
		APIBase:    f.base + "/api/",
		HTTPClient: f.srv.Client(),
	}
}

// AddUser adds u to the directory, or replaces the user with u's ID.
func (f *Fake) AddUser(u User) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for i := range f.users {
		if f.users[i].ID == u.ID {
			f.users[i] = u
			return
		}
	}
	f.users = append(f.users, u)
}

// SetTeam names a workspace (or, by its id, the organisation) and makes the workspace the one a
// plain install is in.
func (f *Fake) SetTeam(id, name string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.names[id] = name
	f.team = id
}

// SetEnterprise makes the install one across the organisation id, added to the workspaces whose
// IDs teams holds.
func (f *Fake) SetEnterprise(id string, teams ...string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.enterprise = id
	f.orgTeams = slices.Clone(teams)
}

// Down makes every endpoint answer 503 with an HTML page while down is true.
func (f *Fake) Down(down bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.down = down
}

// Slow makes every endpoint wait d before it answers (or until the request is abandoned).
func (f *Fake) Slow(d time.Duration) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.slow = d
}

// Blind makes users.info answer user_not_found about everyone while blind is true, as Slack
// answers a bot token of another workspace.
func (f *Fake) Blind(blind bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.blind = blind
}

// InfoAsked answers the users users.info was asked about so far, in order.
func (f *Fake) InfoAsked() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.infoAsked)
}

// Calls answers how many calls of the Web API method with the bot token the fake has taken so
// far, the ones it limited or refused included.
func (f *Fake) Calls(method string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls[method]
}

// RefuseMessages makes chat.postMessage refuse every message with the error code while code is
// not "", as Slack does for a person who blocked the app.
func (f *Fake) RefuseMessages(code string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.refuseMsg = code
}

// AddUserGroup adds the user group id of team (a workspace, or the organisation's id for a group
// every workspace of the organisation lists) holding members, or replaces the group with that id.
func (f *Fake) AddUserGroup(team, id, handle, name string, members ...string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	g := userGroup{team: team, id: id, handle: handle, name: name, members: slices.Clone(members)}
	for i := range f.groups {
		if f.groups[i].id == id {
			f.groups[i] = g
			return
		}
	}
	f.groups = append(f.groups, g)
}

// RemoveUserGroup deletes the user group id: Slack answers no_such_subteam about it from now on.
func (f *Fake) RemoveUserGroup(id string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.groups = slices.DeleteFunc(f.groups, func(g userGroup) bool { return g.id == id })
}

// DisableUserGroup disables the user group id, so usergroups.list leaves it out, and reports
// whether there is such a group.
func (f *Fake) DisableUserGroup(id string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	for i := range f.groups {
		if f.groups[i].id == id {
			f.groups[i].disabled = true
			return true
		}
	}
	return false
}

// SetPlan sets the workspace's plan: on "free" the user group methods answer
// plan_upgrade_required; any other plan has user groups.
func (f *Fake) SetPlan(plan string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.plan = plan
}

// SetScopes sets the bot token's scopes: every answer's x-oauth-scopes header lists them, and a
// method whose scope is not among them answers missing_scope.
func (f *Fake) SetScopes(scopes ...string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.scopes = slices.Clone(scopes)
}

// RateLimit makes the next times calls of the Web API method answer HTTP 429 with a Retry-After
// of retryAfter in whole seconds (none for 0), as Slack does past a method's rate.
func (f *Fake) RateLimit(method string, times int, retryAfter time.Duration) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if times <= 0 {
		delete(f.limits, method)
		return
	}
	f.limits[method] = limit{times: times, retryAfter: retryAfter}
}

// FailPage makes the Web API method fail with HTTP 500 whenever it is asked for its page'th page
// (counting from 1; a method that does not page has only page 1), until FailPage(method, 0).
func (f *Fake) FailPage(method string, page int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if page <= 0 {
		delete(f.failPages, method)
		return
	}
	f.failPages[method] = page
}

// Refuse makes the Web API method answer "ok": false with the error code while code is not "".
func (f *Fake) Refuse(method, code string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if code == "" {
		delete(f.refusals, method)
		return
	}
	f.refusals[method] = code
}

// NextSignIn names the user the authorize page signs in.
func (f *Fake) NextSignIn(subject string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.next = subject
}

// Messages answers every message posted so far.
func (f *Fake) Messages() []Message {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.messages)
}

// Tamper makes every ID token the fake issues from now on wrong in one way: "sig" (signed by
// another key under the real key's id), "aud" (another client), "iss" (another issuer), "exp"
// (expired), "nonce" (another nonce), "team" (a workspace nobody configured). "" issues them
// right again.
func (f *Fake) Tamper(kind string) {
	switch kind {
	case "", "sig", "aud", "iss", "exp", "nonce", "team":
	default:
		panic("slacktest: no tamper kind " + strconv.Quote(kind))
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.tamper = kind
}

// gate holds every request to Down and Slow.
func (f *Fake) gate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		down, slow := f.down, f.slow
		f.mu.Unlock()
		if slow > 0 {
			// The server notices a caller that gave up only once the request body is read.
			r.ParseForm()
			select {
			case <-time.After(slow):
			case <-r.Context().Done():
				return
			}
		}
		if down {
			w.Header().Set("Content-Type", "text/html")
			w.WriteHeader(http.StatusServiceUnavailable)
			w.Write([]byte("<html><body>Slack is down</body></html>"))
			return
		}
		next.ServeHTTP(w, r)
	})
}

func answer(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	json.NewEncoder(w).Encode(v)
}

func refuse(w http.ResponseWriter, code string) {
	answer(w, map[string]any{"ok": false, "error": code})
}

func random() string {
	b := make([]byte, 16)
	rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func (f *Fake) userLocked(id string) (User, bool) {
	for _, u := range f.users {
		if u.ID == id {
			return u, true
		}
	}
	return User{}, false
}

// authorize signs in the NextSignIn user at once and sends the browser back to redirect_uri with
// a code and the state, as Slack does once the person approves.
func (f *Fake) authorize(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	back, err := url.Parse(q.Get("redirect_uri"))
	if q.Get("client_id") != ClientID || q.Get("response_type") != "code" || err != nil || !back.IsAbs() {
		http.Error(w, "bad authorize request", http.StatusBadRequest)
		return
	}
	f.mu.Lock()
	u, ok := f.userLocked(f.next)
	if !ok {
		f.mu.Unlock()
		http.Error(w, "nobody to sign in", http.StatusBadRequest)
		return
	}
	team := u.TeamID
	if t := q.Get("team"); t != "" && slices.Contains(u.EnterpriseTeams, t) {
		team = t
	}
	code := random()
	f.codes[code] = grant{user: u.ID, team: team, nonce: q.Get("nonce"), redirectURI: q.Get("redirect_uri"), challenge: q.Get("code_challenge")}
	f.mu.Unlock()
	values := back.Query()
	values.Set("code", code)
	values.Set("state", q.Get("state"))
	back.RawQuery = values.Encode()
	http.Redirect(w, r, back.String(), http.StatusFound)
}

// token exchanges a code once, for the app's client id and secret and the redirect_uri it was
// issued for, and answers an ID token signed with the fake's key carrying the authorize nonce.
func (f *Fake) token(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		refuse(w, "invalid_arguments")
		return
	}
	id, secret := r.PostForm.Get("client_id"), r.PostForm.Get("client_secret")
	if u, p, ok := r.BasicAuth(); ok {
		id, secret = u, p
	}
	if id != ClientID {
		refuse(w, "invalid_client_id")
		return
	}
	if secret != ClientSecret {
		refuse(w, "bad_client_secret")
		return
	}
	f.mu.Lock()
	g, ok := f.codes[r.PostForm.Get("code")]
	delete(f.codes, r.PostForm.Get("code"))
	u, known := f.userLocked(g.user)
	tamper := f.tamper
	f.mu.Unlock()
	if !ok || !known {
		refuse(w, "invalid_code")
		return
	}
	if r.PostForm.Get("redirect_uri") != g.redirectURI {
		refuse(w, "bad_redirect_uri")
		return
	}
	if g.challenge != "" {
		sum := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
		if base64.RawURLEncoding.EncodeToString(sum[:]) != g.challenge {
			refuse(w, "invalid_code_verifier")
			return
		}
	}

	now := time.Now()
	name := u.RealName
	if name == "" {
		name = u.Name
	}
	claims := map[string]any{
		"iss": f.base, "sub": u.ID, "aud": ClientID,
		"exp": now.Add(5 * time.Minute).Unix(), "iat": now.Unix(), "auth_time": now.Unix(),
		"nonce": g.nonce, "email": u.Email, "email_verified": u.Email != "", "name": name,
		"https://slack.com/user_id": u.ID, "https://slack.com/team_id": g.team,
	}
	key := f.key
	switch tamper {
	case "sig":
		key = f.forged
	case "aud":
		claims["aud"] = "another-client"
	case "iss":
		claims["iss"] = "https://issuer.invalid"
	case "exp":
		claims["exp"] = now.Add(-time.Minute).Unix()
	case "nonce":
		claims["nonce"] = "another-nonce"
	case "team":
		claims["https://slack.com/team_id"] = "T-FORGED"
	}
	signed, err := sign(key, claims)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	answer(w, map[string]any{"ok": true, "access_token": "xoxp-fake-" + random(), "token_type": "Bearer", "id_token": signed})
}

func sign(key *rsa.PrivateKey, claims map[string]any) (string, error) {
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: key},
		(&jose.SignerOptions{}).WithType("JWT").WithHeader(jose.HeaderKey("kid"), keyID))
	if err != nil {
		return "", err
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	jws, err := signer.Sign(payload)
	if err != nil {
		return "", err
	}
	return jws.CompactSerialize()
}

// keys answers the fake's key set: its one public key.
func (f *Fake) keys(w http.ResponseWriter, r *http.Request) {
	answer(w, jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &f.key.PublicKey, KeyID: keyID, Algorithm: string(jose.RS256), Use: "sig"}}})
}

// bot holds the Web API method to the fake's bot token, then to RateLimit, SetScopes and Refuse:
// every answer it lets through lists the token's scopes in x-oauth-scopes.
func (f *Fake) bot(method string, h func(http.ResponseWriter, *http.Request)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+BotToken {
			refuse(w, "invalid_auth")
			return
		}
		if err := r.ParseForm(); err != nil {
			refuse(w, "invalid_arguments")
			return
		}
		f.mu.Lock()
		f.calls[method]++
		l, limited := f.limits[method]
		if limited {
			if l.times--; l.times > 0 {
				f.limits[method] = l
			} else {
				delete(f.limits, method)
			}
		}
		granted := slices.Clone(f.scopes)
		refusal := f.refusals[method]
		f.mu.Unlock()
		if limited {
			if l.retryAfter > 0 {
				w.Header().Set("Retry-After", strconv.Itoa(int(l.retryAfter/time.Second)))
			}
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.WriteHeader(http.StatusTooManyRequests)
			json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": "ratelimited"})
			return
		}
		w.Header().Set("X-OAuth-Scopes", strings.Join(granted, ","))
		if need, ok := methodScopes[method]; ok && !slices.Contains(granted, need) {
			answer(w, map[string]any{"ok": false, "error": "missing_scope", "needed": need, "provided": strings.Join(granted, ",")})
			return
		}
		if refusal != "" {
			refuse(w, refusal)
			return
		}
		h(w, r)
	}
}

// failsPage reports whether the method is set to fail its page'th page; the caller holds f.mu.
func (f *Fake) failsPage(method string, page int) bool { return f.failPages[method] == page }

func failed(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusInternalServerError)
	json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": "internal_error"})
}

// userObject is u as users.info and users.list answer it: as the workspace listedIn sees them,
// the install's own workspace on a plain install and the team_id asked for on an organisation
// install ("" for none).
func (f *Fake) userObject(u User, listedIn string) map[string]any {
	if f.enterprise == "" {
		listedIn = f.team
	}
	restricted := u.IsRestricted || (listedIn != "" && slices.Contains(u.GuestIn, listedIn))
	o := map[string]any{
		"id": u.ID, "team_id": u.TeamID, "name": u.Name, "real_name": u.RealName,
		"deleted": u.Deleted, "is_bot": u.IsBot, "is_restricted": restricted,
		"is_ultra_restricted": u.IsUltraRestricted,
		"profile":             map[string]any{"display_name": u.Name, "real_name": u.RealName, "email": u.Email},
	}
	if u.IsInvitedUser {
		o["is_invited_user"] = true
	}
	if u.IsStranger {
		o["is_stranger"] = true
	}
	if len(u.EnterpriseTeams) > 0 {
		o["enterprise_user"] = map[string]any{"id": u.ID, "enterprise_id": f.enterprise, "teams": u.EnterpriseTeams}
	}
	return o
}

func (f *Fake) usersInfo(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.infoAsked = append(f.infoAsked, r.Form.Get("user"))
	u, ok := f.userLocked(r.Form.Get("user"))
	if !ok || f.blind {
		refuse(w, "user_not_found")
		return
	}
	answer(w, map[string]any{"ok": true, "user": f.userObject(u, "")})
}

// usersList answers up to limit users (at most 200) a page, from the offset the cursor carries.
// On an organisation install it needs team_id and lists that workspace's users. FailPage fails
// the page the offset falls in.
func (f *Fake) usersList(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	limit, err := strconv.Atoi(r.Form.Get("limit"))
	if err != nil || limit <= 0 || limit > 200 {
		limit = 200
	}
	var users []User
	team := r.Form.Get("team_id")
	if f.enterprise != "" {
		if team == "" {
			refuse(w, "missing_argument")
			return
		}
		for _, u := range f.users {
			if u.TeamID == team || slices.Contains(u.EnterpriseTeams, team) {
				users = append(users, u)
			}
		}
	} else {
		users = f.users
	}
	from := 0
	if c := r.Form.Get("cursor"); c != "" {
		if from, err = strconv.Atoi(strings.TrimPrefix(c, "offset:")); err != nil || from < 0 || from > len(users) {
			refuse(w, "invalid_cursor")
			return
		}
	}
	if f.failsPage("users.list", from/limit+1) {
		failed(w)
		return
	}
	to := min(from+limit, len(users))
	members := []map[string]any{}
	for _, u := range users[from:to] {
		members = append(members, f.userObject(u, team))
	}
	next := ""
	if to < len(users) {
		next = "offset:" + strconv.Itoa(to)
	}
	answer(w, map[string]any{"ok": true, "members": members, "response_metadata": map[string]any{"next_cursor": next}})
}

func (f *Fake) authTest(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.enterprise != "" {
		answer(w, map[string]any{"ok": true, "url": "https://fake.enterprise.slack.com/", "team": f.names[f.enterprise],
			"user": "hyperdrop", "team_id": "", "user_id": "UBOT", "bot_id": "BBOT",
			"enterprise_id": f.enterprise, "is_enterprise_install": true})
		return
	}
	answer(w, map[string]any{"ok": true, "url": "https://fake.slack.com/", "team": f.names[f.team],
		"user": "hyperdrop", "team_id": f.team, "user_id": "UBOT", "bot_id": "BBOT", "is_enterprise_install": false})
}

func (f *Fake) teamInfo(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	id := f.team
	if f.enterprise != "" {
		id = f.enterprise
	}
	if t := r.Form.Get("team"); t != "" {
		id = t
	}
	name, ok := f.names[id]
	if !ok {
		refuse(w, "team_not_found")
		return
	}
	team := map[string]any{"id": id, "name": name, "domain": strings.ToLower(strings.ReplaceAll(name, " ", "-"))}
	if f.enterprise != "" {
		team["enterprise_id"] = f.enterprise
		team["enterprise_name"] = f.names[f.enterprise]
	}
	answer(w, map[string]any{"ok": true, "team": team})
}

// authTeamsList answers the workspaces an organisation install has been added to, one a page.
func (f *Fake) authTeamsList(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.enterprise == "" {
		refuse(w, "not_an_enterprise")
		return
	}
	from := 0
	if c := r.Form.Get("cursor"); c != "" {
		var err error
		if from, err = strconv.Atoi(strings.TrimPrefix(c, "offset:")); err != nil || from < 0 || from >= len(f.orgTeams) {
			refuse(w, "invalid_cursor")
			return
		}
	}
	teams := []map[string]any{}
	if from < len(f.orgTeams) {
		id := f.orgTeams[from]
		name := f.names[id]
		if name == "" {
			name = id
		}
		teams = append(teams, map[string]any{"id": id, "name": name})
	}
	next := ""
	if from+1 < len(f.orgTeams) {
		next = "offset:" + strconv.Itoa(from+1)
	}
	answer(w, map[string]any{"ok": true, "teams": teams, "response_metadata": map[string]any{"next_cursor": next}})
}

// groupsRefusedLocked answers the refusal a user group method gives before it looks at any
// group: a free plan, a failing page, or an organisation install without team_id. The caller
// holds f.mu.
func (f *Fake) groupsRefusedLocked(w http.ResponseWriter, r *http.Request, method string) bool {
	switch {
	case f.plan == "free":
		refuse(w, "plan_upgrade_required")
	case f.failsPage(method, 1):
		failed(w)
	case f.enterprise != "" && r.Form.Get("team_id") == "":
		refuse(w, "missing_argument")
	default:
		return false
	}
	return true
}

// sees reports whether a user group call for the workspace team_id (the install's own workspace
// on a plain install) reaches g.
func (f *Fake) sees(g userGroup, team string) bool {
	if f.enterprise == "" {
		return g.team == f.team
	}
	return g.team == team || g.team == f.enterprise
}

// userGroupsList answers the enabled user groups the workspace sees, with their user_count when
// include_count is true.
func (f *Fake) userGroupsList(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.groupsRefusedLocked(w, r, "usergroups.list") {
		return
	}
	withDisabled := r.Form.Get("include_disabled") == "true"
	groups := []map[string]any{}
	for _, g := range f.groups {
		if !f.sees(g, r.Form.Get("team_id")) || (g.disabled && !withDisabled) {
			continue
		}
		o := map[string]any{"id": g.id, "team_id": g.team, "handle": g.handle, "name": g.name, "is_usergroup": true}
		if r.Form.Get("include_count") == "true" {
			o["user_count"] = len(g.members)
		}
		groups = append(groups, o)
	}
	answer(w, map[string]any{"ok": true, "usergroups": groups})
}

// userGroupsUsersList answers the user IDs of the user group the workspace sees, no_such_subteam
// for one it does not.
func (f *Fake) userGroupsUsersList(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.groupsRefusedLocked(w, r, "usergroups.users.list") {
		return
	}
	i := slices.IndexFunc(f.groups, func(g userGroup) bool { return g.id == r.Form.Get("usergroup") })
	if i < 0 || !f.sees(f.groups[i], r.Form.Get("team_id")) {
		refuse(w, "no_such_subteam")
		return
	}
	answer(w, map[string]any{"ok": true, "users": append([]string{}, f.groups[i].members...)})
}

func (f *Fake) postMessage(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	to, text := r.Form.Get("channel"), r.Form.Get("text")
	if f.refuseMsg != "" {
		refuse(w, f.refuseMsg)
		return
	}
	if _, ok := f.userLocked(to); !ok {
		refuse(w, "channel_not_found")
		return
	}
	if text == "" {
		refuse(w, "no_text")
		return
	}
	f.messages = append(f.messages, Message{To: to, Text: text})
	answer(w, map[string]any{"ok": true, "channel": "D" + to, "ts": fmt.Sprintf("%d.000100", time.Now().Unix())})
}
