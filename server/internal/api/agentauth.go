package api

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"html/template"
	"io"
	"log"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"hyperdrop/core/signinannounce"
	"hyperdrop/server/internal/metadb"
)

// AI apps: an AI app in a phone or a browser (the Claude app, ChatGPT)
// reaches this server from its vendor's cloud, at the MCP endpoint (mcp.go),
// and signs in to it with OAuth 2.1, this server being its own
// authorization server. This file is that sign-in.
//
// What it mints is an agent connection (metadb/agentconnections.go): a row
// among the account's devices that only the MCP endpoint accepts. No /api
// route takes one, and no route here answers a device token or a web
// session.
//
// The person proves who they are on the page GET /oauth/authorize renders,
// in one of two ways. A signed-in HyperDrop app can mint a connect address
// (POST /api/me/agent-links), the MCP address with a one-time key in its
// path; an AI app given that address names it as the sign-in's resource,
// and the page then asks only Allow: the device that minted the key vouches
// for the account, and the connection is revoked with that device.
// Otherwise the page asks the account's username, password and, when it has
// a second factor, its code, checked on the login's own path.
//
// A client registers itself (POST /oauth/register) and no row is kept of
// it: its client id is the registration, signed with the volume secret.
// Client ID Metadata Documents are not offered, since reading one means
// fetching an address a stranger names.

// agentSwitchKey is the administrator's switch: "off" is off, absent is on.
const agentSwitchKey = metadb.AgentSwitchSetting

const (
	// agentLinkFor is how long a connect address's key lets the page ask
	// Allow alone.
	agentLinkFor = 15 * time.Minute
	// agentLinksPerAccount bounds the live keys one account holds; a mint
	// past it drops the account's oldest.
	agentLinksPerAccount = 8
	// agentLinksMax bounds the live keys the server holds.
	agentLinksMax = 4096
	// agentCodeFor is how long an authorization code waits for the AI app
	// to trade it, and so how long an allowed connection stays pending.
	agentCodeFor = 2 * time.Minute
	// agentCodesMax bounds the live authorization codes, and
	// agentCodesPerAccount one account's share of them.
	agentCodesMax        = 1024
	agentCodesPerAccount = 8
	// agentClientRedirects and agentClientBytes bound a registration: how
	// many return addresses it names and how long they are together.
	agentClientRedirects = 5
	agentClientBytes     = 1024
	// agentClientNameMax bounds a client's name, in runes.
	agentClientNameMax = 40
)

// agentLabelPrefix starts an agent connection's label in the device list.
const agentLabelPrefix = "AI app · "

// agentKeyShape is a connect address's key: 24 random bytes in base64url.
var agentKeyShape = regexp.MustCompile(`^[A-Za-z0-9_-]{32}$`)

// agentsOn reports whether the administrator's switch is on. A setting that
// cannot be read is off.
func (h *handler) agentsOn() bool {
	v, ok, err := h.readSwitch(agentSwitchKey, &h.agentSwitchUnread, "AI apps", "the switch", "AI apps are off until it can be read")
	if err != nil {
		return false
	}
	return !ok || v != "off"
}

// setAgentSwitch turns AI apps on or off. Off is stored with every agent
// connection deleted in one transaction (metadb.TurnAgentsOff), then every
// live key and code is dropped; a code left over from a sign-in that raced
// the switch names a connection that no longer exists, and a mint after the
// switch went off is refused inside its own transaction.
func (h *handler) setAgentSwitch(on bool) error {
	if on {
		return h.db.DeleteSetting(agentSwitchKey)
	}
	n, err := h.db.TurnAgentsOff()
	if err != nil {
		return err
	}
	h.agentLinks.clear()
	h.agentCodes.clear()
	if n > 0 {
		log.Printf("AI apps: turned off, %d connections revoked", n)
	}
	return nil
}

// refuseAgentsOff answers 403 agents-off while the switch is off and
// reports whether it did.
func (h *handler) refuseAgentsOff(w http.ResponseWriter) bool {
	if h.agentsOn() {
		return false
	}
	writeErrorCode(w, http.StatusForbidden, "agents-off", "AI apps are turned off on this server")
	return true
}

// agentLink is one live connect key: the account it vouches for and the
// device token that minted it.
type agentLink struct {
	user, tokenID string
	until         time.Time
}

// agentLinkBook holds the live connect keys by the hash of the key, in
// memory only, so a restart forgets every one and the page asks the
// password instead.
type agentLinkBook struct {
	mu sync.Mutex
	m  map[string]agentLink
}

func agentSecretHash(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func randomURLToken(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic("random token: " + err.Error())
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

// sweep drops the keys that ran out. Callers hold mu.
func (b *agentLinkBook) sweep(now time.Time) {
	for k, l := range b.m {
		if !now.Before(l.until) {
			delete(b.m, k)
		}
	}
}

// mint stores a new key for user, minted by tokenID, and answers it and its
// end; ok is false when the server holds agentLinksMax live keys.
func (b *agentLinkBook) mint(user, tokenID string, now time.Time) (key string, until time.Time, ok bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.sweep(now)
	if b.m == nil {
		b.m = map[string]agentLink{}
	}
	var mine []string
	for k, l := range b.m {
		if l.user == user {
			mine = append(mine, k)
		}
	}
	for len(mine) >= agentLinksPerAccount {
		oldest := 0
		for i, k := range mine {
			if b.m[k].until.Before(b.m[mine[oldest]].until) {
				oldest = i
			}
		}
		delete(b.m, mine[oldest])
		mine = append(mine[:oldest], mine[oldest+1:]...)
	}
	if len(b.m) >= agentLinksMax {
		return "", time.Time{}, false
	}
	key, until = randomURLToken(24), now.Add(agentLinkFor)
	b.m[agentSecretHash(key)] = agentLink{user: user, tokenID: tokenID, until: until}
	return key, until, true
}

// find answers the live key's link; spend also removes it, so a key allows
// one connection.
func (b *agentLinkBook) find(key string, now time.Time, spend bool) (agentLink, bool) {
	if !agentKeyShape.MatchString(key) {
		return agentLink{}, false
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.sweep(now)
	h := agentSecretHash(key)
	l, ok := b.m[h]
	if ok && spend {
		delete(b.m, h)
	}
	return l, ok
}

func (b *agentLinkBook) clear() {
	b.mu.Lock()
	b.m = nil
	b.mu.Unlock()
}

// agentCode is one authorization code: the request it answers and the
// pending connection the AI app collects with it.
type agentCode struct {
	clientID, redirectURI, challenge, resource string
	// user is the account the code signs in, raw its pending connection.
	user, raw string
	until     time.Time
}

// agentCodeBook holds the live authorization codes by hash, in memory only.
type agentCodeBook struct {
	mu sync.Mutex
	m  map[string]agentCode
}

// put stores c under a new code and answers the code, and the pending
// connections of the codes that ran out, which the caller ends; ok is false
// when agentCodesMax codes are live, or agentCodesPerAccount of c.user's, so
// one account cannot hold the book against every other.
func (b *agentCodeBook) put(c agentCode, now time.Time) (code string, lapsed []string, ok bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for k, old := range b.m {
		if !now.Before(old.until) {
			lapsed = append(lapsed, old.raw)
			delete(b.m, k)
		}
	}
	mine := 0
	for _, old := range b.m {
		if old.user == c.user {
			mine++
		}
	}
	if len(b.m) >= agentCodesMax || mine >= agentCodesPerAccount {
		return "", lapsed, false
	}
	if b.m == nil {
		b.m = map[string]agentCode{}
	}
	code = randomURLToken(32)
	b.m[agentSecretHash(code)] = c
	return code, lapsed, true
}

// take removes and answers the code's record: a code is spent by its first
// presentation, right or wrong.
func (b *agentCodeBook) take(code string, now time.Time) (agentCode, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	h := agentSecretHash(code)
	c, ok := b.m[h]
	delete(b.m, h)
	return c, ok && now.Before(c.until)
}

func (b *agentCodeBook) clear() {
	b.mu.Lock()
	b.m = nil
	b.mu.Unlock()
}

// agentClient is a registration, carried whole in its client id.
type agentClient struct {
	Name      string   `json:"n"`
	Redirects []string `json:"r"`
	At        int64    `json:"t"`
}

const agentClientPrefix = "hdc_"

// agentClientID is c's client id: its JSON in base64url and an HMAC of that
// under the volume secret.
func (h *handler) agentClientID(c agentClient) string {
	b, _ := json.Marshal(c)
	payload := base64.RawURLEncoding.EncodeToString(b)
	mac := h.visitorHash("agent-client", payload)
	return agentClientPrefix + payload + "." + base64.RawURLEncoding.EncodeToString(mac[:16])
}

// agentClientOf reads a client id this server issued.
func (h *handler) agentClientOf(id string) (agentClient, bool) {
	rest, ok := strings.CutPrefix(id, agentClientPrefix)
	payload, sig, found := strings.Cut(rest, ".")
	if !ok || !found || len(id) > 4*agentClientBytes {
		return agentClient{}, false
	}
	mac := h.visitorHash("agent-client", payload)
	got, err := base64.RawURLEncoding.DecodeString(sig)
	if err != nil || subtle.ConstantTimeCompare(got, mac[:16]) != 1 {
		return agentClient{}, false
	}
	b, err := base64.RawURLEncoding.DecodeString(payload)
	var c agentClient
	if err != nil || json.Unmarshal(b, &c) != nil {
		return agentClient{}, false
	}
	return c, true
}

// validAgentRedirect reports whether a client may name u as a return
// address: an https address, an http one on this computer's loopback (a
// desktop tool's own listener), or an app's private scheme. No fragment,
// and never a scheme a browser runs or reads a file by.
func validAgentRedirect(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Fragment != "" || strings.Contains(raw, "#") || len(raw) > agentClientBytes {
		return false
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		return u.Host != "" && u.User == nil
	case "http":
		return isLoopbackHost(u.Hostname()) && u.User == nil
	case "", "javascript", "data", "vbscript", "file", "blob", "about", "ftp", "ws", "wss", "hyperdrop":
		return false
	}
	if browserScheme[strings.ToLower(u.Scheme)] {
		return false
	}
	// A private scheme names its app (RFC 8252 asks for a reverse domain).
	return strings.Contains(u.Scheme, ".") || len(u.Scheme) >= 3
}

// browserScheme holds the schemes that hand their address on to a web
// browser (iOS's Safari, Chrome, Edge, Firefox and Opera, Windows' Edge,
// Android's intents): as a return address each would carry the code to a
// web host the sign-in page cannot show.
var browserScheme = map[string]bool{
	"x-safari": true, "x-safari-http": true, "x-safari-https": true,
	"googlechrome": true, "googlechromes": true, "googlechrome-x-callback": true,
	"microsoft-edge": true, "microsoft-edge-http": true, "microsoft-edge-https": true,
	"firefox": true, "firefox-focus": true, "focus": true,
	"opera-http": true, "opera-https": true, "touch-http": true, "touch-https": true,
	"brave": true, "intent": true, "android-app": true, "x-web-search": true,
}

// ownRedirect reports whether a return address leads to this server: an
// https address on its domain, its files origin or any other name under the
// domain, an old address it forwards, or, with no domain, the host the
// request reached. A page there can be a document someone uploaded, which
// would read the code the sign-in hands it.
func (h *handler) ownRedirect(r *http.Request, redirect string) bool {
	u, err := url.Parse(redirect)
	if err != nil {
		return true
	}
	if !strings.EqualFold(u.Scheme, "https") {
		return false
	}
	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	if cur := strings.TrimSuffix(strings.ToLower(h.dom.Current()), "."); cur != "" &&
		(host == cur || strings.HasSuffix(host, "."+cur)) {
		return true
	}
	if _, ok := h.forwardedHost(host); ok {
		return true
	}
	return host == strings.TrimSuffix(strings.ToLower(hostOnly(r.Host)), ".")
}

// agentReturnAllowed reports whether a sign-in may return to redirect for
// client: a return address the client registered, still one a client may
// name, and not this server's own.
func (h *handler) agentReturnAllowed(r *http.Request, client agentClient, redirect string) bool {
	return client.allows(redirect) && validAgentRedirect(redirect) && !h.ownRedirect(r, redirect)
}

func isLoopbackHost(host string) bool {
	return host == "localhost" || host == "127.0.0.1" || host == "::1"
}

// allows reports whether redirect is one of the client's return addresses.
// An http loopback address matches whatever its port: a desktop tool
// listens on the port it is given.
func (c agentClient) allows(redirect string) bool {
	for _, r := range c.Redirects {
		if r == redirect {
			return true
		}
		a, errA := url.Parse(r)
		b, errB := url.Parse(redirect)
		if errA == nil && errB == nil && a.Scheme == "http" && b.Scheme == "http" &&
			isLoopbackHost(a.Hostname()) && a.Hostname() == b.Hostname() &&
			a.Path == b.Path && a.RawQuery == b.RawQuery && b.Fragment == "" && b.User == nil {
			return true
		}
	}
	return false
}

// display is how the page and the device list name the client: its own
// name, cleaned, and the host it returns to, the one thing about it this
// server knows for a fact.
func (c agentClient) display(redirect string) string {
	name := sanitizeSignInLabel(c.Name)
	if r := []rune(name); len(r) > agentClientNameMax {
		name = string(r[:agentClientNameMax])
	}
	host := agentReturnHost(redirect)
	if c.Name == "" || name == signInLabelDefault {
		return host
	}
	return name + " (" + host + ")"
}

// agentReturnHost is where a return address leads: its host, "this
// computer" for a loopback listener, or the app scheme.
func agentReturnHost(redirect string) string {
	u, err := url.Parse(redirect)
	switch {
	case err != nil:
		return "an app"
	case u.Scheme == "http" && isLoopbackHost(u.Hostname()):
		return "this computer"
	case u.Scheme == "https":
		return u.Hostname()
	case u.Host != "":
		return u.Scheme + "://" + u.Host
	}
	return u.Scheme + ":"
}

// agentIssuer is this server as an authorization server, and the base of
// every address it names: the canonical origin.
func (h *handler) agentIssuer(r *http.Request) string { return h.canonicalBase(r) }

// agentResource reads a sign-in's resource parameter: the MCP address, with
// or without a connect key. ok is false for any other address; an empty
// resource is the plain MCP address.
func (h *handler) agentResource(r *http.Request, resource string) (key string, ok bool) {
	base := h.agentIssuer(r) + "/mcp"
	resource = strings.TrimSuffix(resource, "/")
	if resource == "" || resource == base {
		return "", true
	}
	key, found := strings.CutPrefix(resource, base+"/")
	if !found || !agentKeyShape.MatchString(key) {
		return "", false
	}
	return key, true
}

// agentMetadataHeaders are the headers of every discovery document: public,
// cacheable for a short while, readable by a page on any origin.
func agentMetadataHeaders(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "public, max-age=300")
	w.Header().Set("Access-Control-Allow-Origin", "*")
}

// agentResourceMetadata answers the protected resource metadata (RFC 9728)
// of the MCP address the path names: the plain one, or a connect address,
// whose resource is that address itself, as the AI app was given it.
func (h *handler) agentResourceMetadata(w http.ResponseWriter, r *http.Request) {
	if h.refuseAgentsOff(w) {
		return
	}
	base := h.agentIssuer(r)
	resource := base + "/mcp"
	if key := r.PathValue("key"); key != "" {
		if !agentKeyShape.MatchString(key) {
			writeError(w, http.StatusNotFound, "not found")
			return
		}
		resource += "/" + key
	}
	agentMetadataHeaders(w)
	writeJSON(w, http.StatusOK, map[string]any{
		"resource":                 resource,
		"authorization_servers":    []string{base},
		"bearer_methods_supported": []string{"header"},
		"scopes_supported":         []string{agentScope},
		"resource_name":            "HyperDrop",
	})
}

// agentScope is the one scope: everything the MCP endpoint offers.
const agentScope = "hyperdrop"

// agentServerMetadata answers the authorization server metadata (RFC 8414).
func (h *handler) agentServerMetadata(w http.ResponseWriter, r *http.Request) {
	if h.refuseAgentsOff(w) {
		return
	}
	base := h.agentIssuer(r)
	agentMetadataHeaders(w)
	writeJSON(w, http.StatusOK, map[string]any{
		"issuer":                                         base,
		"authorization_endpoint":                         base + "/oauth/authorize",
		"token_endpoint":                                 base + "/oauth/token",
		"registration_endpoint":                          base + "/oauth/register",
		"response_types_supported":                       []string{"code"},
		"response_modes_supported":                       []string{"query"},
		"grant_types_supported":                          []string{"authorization_code"},
		"token_endpoint_auth_methods_supported":          []string{"none"},
		"code_challenge_methods_supported":               []string{"S256"},
		"scopes_supported":                               []string{agentScope},
		"authorization_response_iss_parameter_supported": true,
	})
}

// errAgentOwesTwoFactor refuses an AI app's sign-in to an account that owes
// a second factor.
var errAgentOwesTwoFactor = refuse(http.StatusForbidden, "two-factor-setup-required",
	"Set up two-factor for this account in the HyperDrop app before connecting an AI app.")

// writeOAuthError answers an OAuth endpoint's refusal in OAuth's own shape.
func writeOAuthError(w http.ResponseWriter, status int, code, desc string) {
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, status, map[string]string{"error": code, "error_description": desc})
}

// agentRegister answers POST /oauth/register (RFC 7591): a public client
// names itself and where it returns to, and gets a client id that carries
// both. Fields this server has no use for are ignored, as the RFC asks.
func (h *handler) agentRegister(w http.ResponseWriter, r *http.Request) {
	if h.refuseAgentsOff(w) {
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 16<<10))
	var req struct {
		Name      string   `json:"client_name"`
		Redirects []string `json:"redirect_uris"`
	}
	if err != nil || json.Unmarshal(body, &req) != nil {
		writeOAuthError(w, http.StatusBadRequest, "invalid_client_metadata", "the registration is not a JSON object this server can read")
		return
	}
	total := 0
	for _, u := range req.Redirects {
		total += len(u)
		if !validAgentRedirect(u) {
			writeOAuthError(w, http.StatusBadRequest, "invalid_redirect_uri", "a redirect URI is https, http on this computer's loopback, or an app's own scheme, with no fragment")
			return
		}
		if h.ownRedirect(r, u) {
			writeOAuthError(w, http.StatusBadRequest, "invalid_redirect_uri", "a redirect URI cannot be an address of this server")
			return
		}
	}
	if len(req.Redirects) == 0 || len(req.Redirects) > agentClientRedirects || total > agentClientBytes {
		writeOAuthError(w, http.StatusBadRequest, "invalid_redirect_uri", "name one to five redirect URIs")
		return
	}
	name := sanitizeSignInLabel(req.Name)
	if req.Name == "" {
		name = ""
	}
	if rs := []rune(name); len(rs) > agentClientNameMax {
		name = string(rs[:agentClientNameMax])
	}
	c := agentClient{Name: name, Redirects: req.Redirects, At: time.Now().Unix()}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusCreated, map[string]any{
		"client_id":                  h.agentClientID(c),
		"client_id_issued_at":        c.At,
		"client_name":                c.Name,
		"redirect_uris":              c.Redirects,
		"grant_types":                []string{"authorization_code"},
		"response_types":             []string{"code"},
		"token_endpoint_auth_method": "none",
	})
}

var connectTmpl = page("connect", "connect.html")

// connectPageData is the sign-in page's data.
type connectPageData struct {
	pageScript
	// Problem, when set, is all the page says: the request cannot be
	// answered, and nothing is asked.
	Problem string
	// Client names the AI app (agentClient.display), Server this server's
	// host, and Account the account a live connect key vouches for: with it
	// the page asks Allow alone, without it the sign-in form.
	Client, Server, Account string
	// Request is the sign-in request the page's script posts back with the
	// person's answer, as JSON.
	Request template.JS
	// Cancel returns to the AI app saying the person refused: a return
	// address agentReturnAllowed passed, so a private scheme is not
	// replaced by html/template's #ZgotmplZ.
	Cancel template.URL
}

// agentRedirect is redirect with params added to its query.
func agentRedirect(redirect string, params url.Values) string {
	u, err := url.Parse(redirect)
	if err != nil {
		return redirect
	}
	q := u.Query()
	for k, v := range params {
		q[k] = v
	}
	u.RawQuery = q.Encode()
	return u.String()
}

// agentAuthorize renders GET /oauth/authorize. Every fault is answered on
// the page and never redirected: a client registers itself, with no
// account, so a redirect before the person has done anything would make
// this server send a browser wherever a stranger asked. A return address
// the client did not register, or one that leads back to this server
// (ownRedirect), is refused the same way.
func (h *handler) agentAuthorize(w http.ResponseWriter, r *http.Request) {
	problem := func(status int, text string) {
		h.renderPage(w, unframed, status, true, connectTmpl, &connectPageData{Problem: text})
	}
	if !h.agentsOn() {
		problem(http.StatusForbidden, "AI apps are turned off on this server.")
		return
	}
	q := r.URL.Query()
	client, ok := h.agentClientOf(q.Get("client_id"))
	redirect := q.Get("redirect_uri")
	if !ok || !h.agentReturnAllowed(r, client, redirect) {
		problem(http.StatusBadRequest, "This sign-in request is not valid. Start again from the AI app.")
		return
	}
	iss := h.agentIssuer(r)
	if q.Get("response_type") != "code" {
		problem(http.StatusBadRequest, "This AI app asked for a kind of sign-in this server does not offer.")
		return
	}
	if q.Get("code_challenge_method") != "S256" || !validChallenge(q.Get("code_challenge")) {
		problem(http.StatusBadRequest, "This AI app's sign-in request is missing its PKCE check. Start again from the AI app.")
		return
	}
	key, ok := h.agentResource(r, q.Get("resource"))
	if !ok {
		problem(http.StatusBadRequest, "This sign-in request names another address than this server's MCP address.")
		return
	}
	req, _ := json.Marshal(map[string]string{
		"client_id": q.Get("client_id"), "redirect_uri": redirect, "code_challenge": q.Get("code_challenge"),
		"state": q.Get("state"), "resource": q.Get("resource"),
	})
	deny := url.Values{"error": {"access_denied"}, "iss": {iss}}
	if s := q.Get("state"); s != "" {
		deny.Set("state", s)
	}
	data := &connectPageData{
		Client:  client.display(redirect),
		Server:  strings.TrimPrefix(strings.TrimPrefix(iss, "https://"), "http://"),
		Request: template.JS(req),                            // #nosec G203 -- json.Marshal of strings, which escapes <, > and &
		Cancel:  template.URL(agentRedirect(redirect, deny)), // #nosec G203 -- agentReturnAllowed refused every scheme a browser runs
	}
	if l, ok := h.agentLinks.find(key, time.Now(), false); ok {
		data.Account = l.user
	}
	h.renderPage(w, unframed, 0, true, connectTmpl, data)
}

// validChallenge reports whether s is a PKCE S256 challenge: a SHA-256 in
// unpadded base64url.
func validChallenge(s string) bool {
	b, err := base64.RawURLEncoding.DecodeString(s)
	return err == nil && len(b) == sha256.Size
}

// ownPageRequest reports whether a request is the sign-in page's own call:
// on the app host, JSON (which another site's form cannot send), and, when
// the browser says, from this origin.
func (h *handler) ownPageRequest(r *http.Request) bool {
	if !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
		return false
	}
	if site := r.Header.Get("Sec-Fetch-Site"); site != "" && site != "same-origin" {
		return false
	}
	origin := r.Header.Get("Origin")
	if o := h.origins(); o.Split() {
		if hostOnly(r.Host) != o.App {
			return false
		}
		return origin == "" || origin == "https://"+o.App || origin == "https://"+strings.ToLower(r.Host)
	}
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	return origin == "" || origin == scheme+"://"+strings.ToLower(r.Host)
}

// agentApprove answers POST /oauth/approve, the sign-in page's one call:
// the request the page was opened with and the person's answer, either
// Allow under a live connect key or the account's username, password and
// code. The password path is the login's own (signIn), so its address
// lockout, the account name's lane, the bcrypt cap and the second-factor
// counting are the login's. An account that owes a second factor
// (twoFactorRestricted) is refused 403 two-factor-setup-required on both
// paths before anything is minted: every tool would be refused it. It
// answers 200 {"redirect"}: the client's return address carrying the
// authorization code. The connection is minted here, pending, and lasts
// only if the client trades the code in time; the sign-in is recorded in the
// audit log as the AI app's.
func (h *handler) agentApprove(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if h.refuseAgentsOff(w) {
		return
	}
	if !h.ownPageRequest(r) {
		writeErrorCode(w, http.StatusForbidden, "agent-sign-in-refused", "allow an AI app from this server's own sign-in page")
		return
	}
	var req struct {
		ClientID      string `json:"client_id"`
		RedirectURI   string `json:"redirect_uri"`
		CodeChallenge string `json:"code_challenge"`
		State         string `json:"state"`
		Resource      string `json:"resource"`
		Allow         bool   `json:"allow"`
		Username      string `json:"username"`
		Password      string `json:"password"`
		TOTP          string `json:"totp"`
	}
	if !decodeJSONBody(w, r, 64<<10, &req) {
		return
	}
	client, ok := h.agentClientOf(req.ClientID)
	key, resourceOK := h.agentResource(r, req.Resource)
	if !ok || !h.agentReturnAllowed(r, client, req.RedirectURI) || !validChallenge(req.CodeChallenge) || !resourceOK {
		writeErrorCode(w, http.StatusBadRequest, "agent-sign-in-invalid", "this sign-in request is not valid: start again from the AI app")
		return
	}
	now := time.Now()
	collectBy := now.Add(agentCodeFor)
	label := agentLabelPrefix + client.display(req.RedirectURI)
	var raw, owner string
	announce := func() {}
	if req.Allow {
		expired := func() {
			writeErrorCode(w, http.StatusGone, "agent-link-expired", "the connect address ran out: sign in with your password, or copy a new address in HyperDrop")
		}
		l, ok := h.agentLinks.find(key, now, false)
		if !ok {
			expired()
			return
		}
		// A refusal leaves the address unspent, so it still connects once the
		// account has its second factor.
		if owner, err := h.db.User(l.user); err == nil && h.twoFactorRestricted(owner, metadb.Token{}) {
			writeRefusal(w, errAgentOwesTwoFactor)
			return
		}
		if _, ok := h.agentLinks.find(key, now, true); !ok {
			expired()
			return
		}
		u, minted, id, approver, err := h.db.MintAgentConnectionApprovedBy(l.user, l.tokenID, label, now, collectBy)
		if errors.Is(err, metadb.ErrNoSuchToken) {
			writeErrorCode(w, http.StatusGone, "agent-link-expired", "the device that made this connect address signed out: copy a new address in HyperDrop")
			return
		}
		if err != nil {
			writeRefusal(w, err)
			return
		}
		raw, owner = minted, u.Username
		// A connection a device allowed is announced to the account's other
		// devices, as every approved sign-in is.
		announce = func() {
			h.announceDeviceSignedIn(u, id, signinannounce.SignIn{Label: label, ApprovedBy: approver, At: now})
			h.auditSignIn(r, u.Username, metadb.SignInMethodApproved, label)
		}
	} else {
		att, ok := h.admitLogin(w, r, now)
		if !ok {
			return
		}
		defer att.abandon()
		lockedOut := h.codeLockout(r, totpLoginKey(loginTarget(req.Username)))
		u, minted, ok := h.signIn(w, r, att, req.Username, req.Password, signInLaneKey(req.Username), lockedOut, func(u metadb.User) (string, error) {
			if h.twoFactorRestricted(u, metadb.Token{}) {
				return "", errAgentOwesTwoFactor
			}
			return h.db.MintAgentConnectionIfPasswordIs(u.Username, label, u.PasswordHash, req.TOTP, now, collectBy)
		})
		if !ok {
			return
		}
		raw, owner = minted, u.Username
		announce = func() { h.auditSignIn(r, u.Username, metadb.SignInMethodPassword, label) }
	}
	code, lapsed, ok := h.agentCodes.put(agentCode{
		clientID: req.ClientID, redirectURI: req.RedirectURI, challenge: req.CodeChallenge,
		resource: strings.TrimSuffix(req.Resource, "/"), user: owner, raw: raw, until: collectBy,
	}, now)
	for _, old := range lapsed {
		_ = h.db.EndAgentConnection(old)
	}
	if !ok {
		_ = h.db.EndAgentConnection(raw)
		w.Header().Set("Retry-After", "30")
		writeErrorCode(w, http.StatusServiceUnavailable, "busy", "too many sign-ins are waiting: try again in a moment")
		return
	}
	announce()
	p := url.Values{"code": {code}, "iss": {h.agentIssuer(r)}}
	if req.State != "" {
		p.Set("state", req.State)
	}
	writeJSON(w, http.StatusOK, map[string]string{"redirect": agentRedirect(req.RedirectURI, p)})
}

// agentToken answers POST /oauth/token: the authorization code and its PKCE
// verifier for the connection's token. A code is spent by its first
// presentation; one presented wrongly ends the connection it carried. There
// is no refresh token: the connection ends as a device token ends.
func (h *handler) agentToken(w http.ResponseWriter, r *http.Request) {
	if !h.agentsOn() {
		writeOAuthError(w, http.StatusForbidden, "access_denied", "AI apps are turned off on this server")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	if err := r.ParseForm(); err != nil {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "the token request is a form-encoded body")
		return
	}
	f := r.PostForm
	if f.Get("grant_type") != "authorization_code" {
		writeOAuthError(w, http.StatusBadRequest, "unsupported_grant_type", "only the authorization_code grant is supported")
		return
	}
	now := time.Now()
	c, ok := h.agentCodes.take(f.Get("code"), now)
	if !ok {
		if c.raw != "" {
			_ = h.db.EndAgentConnection(c.raw)
		}
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "the authorization code is unknown, spent or ran out")
		return
	}
	sum := sha256.Sum256([]byte(f.Get("code_verifier")))
	verified := subtle.ConstantTimeCompare([]byte(base64.RawURLEncoding.EncodeToString(sum[:])), []byte(c.challenge)) == 1
	resource := strings.TrimSuffix(f.Get("resource"), "/")
	if !verified || f.Get("client_id") != c.clientID || f.Get("redirect_uri") != c.redirectURI ||
		(resource != "" && c.resource != "" && resource != c.resource) {
		_ = h.db.EndAgentConnection(c.raw)
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "the code does not belong to this request")
		return
	}
	if err := h.db.ConfirmAgentConnection(c.raw, now); errors.Is(err, metadb.ErrAgentsOff) {
		writeOAuthError(w, http.StatusForbidden, "access_denied", "AI apps are turned off on this server")
		return
	} else if err != nil {
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "the sign-in ran out: start again")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	writeJSON(w, http.StatusOK, map[string]string{"access_token": c.raw, "token_type": "Bearer", "scope": agentScope})
}

// mintAgentLink answers POST /api/me/agent-links: a connect address for an
// AI app, minted by a signed-in device. 201 {"url", "address",
// "expiresAt"}: url is the MCP address with a one-time key in its path,
// which lets the sign-in page ask Allow alone until expiresAt, and address
// the plain MCP address, which asks the password. Only a device token mints
// one, never a computer a phone signed in (signInToken), and never a device
// that owes proof of its owner (owesOwnerProof: 403 device-too-new), since
// the address vouches for a sign-in as an approval does; the plain address
// still connects it with the password.
func (h *handler) mintAgentLink(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if h.refuseAgentsOff(w) {
		return
	}
	tok, ok := h.signInToken(w, r)
	if !ok {
		return
	}
	if tok.Kind != "" {
		writeErrorCode(w, http.StatusForbidden, "device-only", "a connect address is made by a signed-in HyperDrop app")
		return
	}
	if owesOwnerProof(tok, reqUser(r)) {
		writeDeviceTooNew(w)
		return
	}
	now := time.Now()
	key, until, ok := h.agentLinks.mint(reqUser(r).Username, tok.ID, now)
	if !ok {
		w.Header().Set("Retry-After", "60")
		writeErrorCode(w, http.StatusServiceUnavailable, "busy", "too many connect addresses are waiting: try again in a minute")
		return
	}
	base := h.agentIssuer(r) + "/mcp"
	writeJSON(w, http.StatusCreated, map[string]any{"url": base + "/" + key, "address": base, "expiresAt": until})
}

// isAgentPath reports whether a program, not a person, reads the answer at
// path: an AI app's endpoint, its discovery and its token calls. A refusal
// there is JSON; the sign-in page alone is a person's.
func isAgentPath(path string) bool {
	return path == "/mcp" || strings.HasPrefix(path, "/mcp/") || strings.HasPrefix(path, "/.well-known/oauth-") ||
		path == "/oauth/register" || path == "/oauth/token" || path == "/oauth/approve"
}

//lint:file-ignore SA4006 agentSignInAllow starts announce as a no-op that both of its branches replace before the call.
