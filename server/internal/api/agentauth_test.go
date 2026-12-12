package api

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"hyperdrop/server/internal/metadb"
)

const agentTestRedirect = "https://claude.ai/api/mcp/auth_callback"

// agentTestBase is the origin a test server calls itself, with no domain
// configured.
const agentTestBase = "https://203.0.113.7"

func doJSON(t *testing.T, h http.Handler, method, path, bearer, body string, headers ...string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	for i := 0; i+1 < len(headers); i += 2 {
		req.Header.Set(headers[i], headers[i+1])
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

// registerAgentClient registers a client the way Claude does and answers
// its client id.
func registerAgentClient(t *testing.T, h http.Handler) string {
	t.Helper()
	rec := doJSON(t, h, "POST", "/oauth/register", "",
		`{"client_name":"Claude","redirect_uris":["`+agentTestRedirect+`"],"application_type":"web","token_endpoint_auth_method":"none"}`)
	if rec.Code != 201 {
		t.Fatalf("register: %d %s", rec.Code, rec.Body)
	}
	var out struct {
		ClientID string `json:"client_id"`
	}
	unmarshal(t, rec, &out)
	return out.ClientID
}

func pkce() (verifier, challenge string) {
	verifier = "a-verifier-of-at-least-forty-three-characters-long"
	sum := sha256.Sum256([]byte(verifier))
	return verifier, base64.RawURLEncoding.EncodeToString(sum[:])
}

// approveAgent posts the sign-in page's call and answers the authorization
// code out of the redirect it gets.
func approveAgent(t *testing.T, h http.Handler, clientID, resource, answer string) string {
	t.Helper()
	_, challenge := pkce()
	body := `{"client_id":"` + clientID + `","redirect_uri":"` + agentTestRedirect + `","code_challenge":"` + challenge +
		`","state":"st4te","resource":"` + resource + `",` + answer + `}`
	rec := doJSON(t, h, "POST", "/oauth/approve", "", body)
	if rec.Code != 200 {
		t.Fatalf("approve: %d %s", rec.Code, rec.Body)
	}
	var out struct {
		Redirect string `json:"redirect"`
	}
	unmarshal(t, rec, &out)
	u, err := url.Parse(out.Redirect)
	if err != nil || !strings.HasPrefix(out.Redirect, agentTestRedirect+"?") {
		t.Fatalf("redirect %q", out.Redirect)
	}
	if u.Query().Get("state") != "st4te" || u.Query().Get("iss") != agentTestBase || u.Query().Get("code") == "" {
		t.Fatalf("redirect carries %v", u.Query())
	}
	return u.Query().Get("code")
}

func tradeAgentCode(t *testing.T, h http.Handler, clientID, code, verifier string) *httptest.ResponseRecorder {
	t.Helper()
	form := url.Values{"grant_type": {"authorization_code"}, "code": {code}, "client_id": {clientID},
		"redirect_uri": {agentTestRedirect}, "code_verifier": {verifier}}
	return doReqForm(t, h, "POST", "/oauth/token", form.Encode())
}

// connectAgent signs an AI app in to account name with its password and
// answers the connection's token.
func connectAgent(t *testing.T, h http.Handler, name string) string {
	t.Helper()
	clientID := registerAgentClient(t, h)
	code := approveAgent(t, h, clientID, agentTestBase+"/mcp", `"username":"`+name+`","password":"`+name+`-pw"`)
	verifier, _ := pkce()
	rec := tradeAgentCode(t, h, clientID, code, verifier)
	if rec.Code != 200 {
		t.Fatalf("token: %d %s", rec.Code, rec.Body)
	}
	var out struct {
		AccessToken string `json:"access_token"`
		TokenType   string `json:"token_type"`
	}
	unmarshal(t, rec, &out)
	if !strings.HasPrefix(out.AccessToken, metadb.AgentTokenPrefix) || out.TokenType != "Bearer" {
		t.Fatalf("token answer %s", rec.Body)
	}
	return out.AccessToken
}

func TestAnAIAppSignsInWithThePasswordAndReachesOnlyMCP(t *testing.T) {
	h, db, _ := newMultiUserAPI(t)
	bob := seedUser(t, db, "bob")

	// Discovery starts at the 401.
	rec := doJSON(t, h, "POST", "/mcp", "", `{"jsonrpc":"2.0","id":1,"method":"initialize"}`)
	if rec.Code != 401 || !strings.Contains(rec.Header().Get("WWW-Authenticate"), `resource_metadata="`+agentTestBase+`/.well-known/oauth-protected-resource/mcp"`) {
		t.Fatalf("no challenge: %d %q", rec.Code, rec.Header().Get("WWW-Authenticate"))
	}
	rec = doReq(t, h, "GET", "/.well-known/oauth-protected-resource/mcp", "", "")
	var prm struct {
		Resource string   `json:"resource"`
		Servers  []string `json:"authorization_servers"`
	}
	unmarshal(t, rec, &prm)
	if rec.Code != 200 || prm.Resource != agentTestBase+"/mcp" || len(prm.Servers) != 1 || prm.Servers[0] != agentTestBase {
		t.Fatalf("resource metadata: %d %s", rec.Code, rec.Body)
	}
	rec = doReq(t, h, "GET", "/.well-known/oauth-authorization-server", "", "")
	var asm map[string]any
	unmarshal(t, rec, &asm)
	if asm["issuer"] != agentTestBase || asm["token_endpoint"] != agentTestBase+"/oauth/token" || asm["registration_endpoint"] == nil {
		t.Fatalf("server metadata: %s", rec.Body)
	}

	agent := connectAgent(t, h, "bob")

	// The connection calls MCP.
	rec = doJSON(t, h, "POST", "/mcp", agent, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"claude-ai","version":"1"}}}`)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"protocolVersion":"2025-06-18"`) {
		t.Fatalf("initialize: %d %s", rec.Code, rec.Body)
	}
	// It is no bearer of the API, and a device token is none of MCP.
	if rec = doReq(t, h, "GET", "/api/me", agent, ""); rec.Code != 401 {
		t.Fatalf("an agent connection reached /api: %d %s", rec.Code, rec.Body)
	}
	if rec = doJSON(t, h, "POST", "/mcp", bob, `{"jsonrpc":"2.0","id":1,"method":"ping"}`); rec.Code != 401 {
		t.Fatalf("a device token reached MCP: %d", rec.Code)
	}
	// It is listed among the account's devices, as an agent.
	rec = doReq(t, h, "GET", "/api/me/tokens", bob, "")
	if !strings.Contains(rec.Body.String(), `"kind":"agent"`) || !strings.Contains(rec.Body.String(), "AI app · Claude (claude.ai)") {
		t.Fatalf("devices list: %s", rec.Body)
	}
	// A password change signs it out with every device.
	if err := db.SetPassword("bob", "a-new-password-1"); err != nil {
		t.Fatal(err)
	}
	if rec = doJSON(t, h, "POST", "/mcp", agent, `{"jsonrpc":"2.0","id":1,"method":"ping"}`); rec.Code != 401 {
		t.Fatalf("the connection outlived a password change: %d", rec.Code)
	}
}

func TestAnAIAppSignInAsksTheSecondFactor(t *testing.T) {
	h, _, _ := newMultiUserAPI(t)
	clientID := registerAgentClient(t, h)
	_, challenge := pkce()
	body := func(extra string) string {
		return `{"client_id":"` + clientID + `","redirect_uri":"` + agentTestRedirect + `","code_challenge":"` + challenge +
			`","username":"admin","password":"` + testAdminPassword + `"` + extra + `}`
	}
	rec := doJSON(t, h, "POST", "/oauth/approve", "", body(""))
	if rec.Code != 401 || errCode(t, rec.Body.String()) != "totp-required" {
		t.Fatalf("no code asked: %d %s", rec.Code, rec.Body)
	}
	rec = doJSON(t, h, "POST", "/oauth/approve", "", body(seededAdminTOTP(t)))
	if rec.Code != 200 {
		t.Fatalf("with the code: %d %s", rec.Code, rec.Body)
	}
	rec = doJSON(t, h, "POST", "/oauth/approve", "", strings.Replace(body(""), testAdminPassword, "wrong-password", 1))
	if rec.Code != 401 || errCode(t, rec.Body.String()) != "bad-credentials" {
		t.Fatalf("wrong password: %d %s", rec.Code, rec.Body)
	}
}

// An account that owes a second factor is refused at the sign-in page on
// both paths, since every tool it could call would be refused: an
// administrator with none, and any account once the server requires one.
func TestAnAccountOwingASecondFactorConnectsNoAIApp(t *testing.T) {
	dir := t.TempDir()
	b := testBackendAt(t, dir)
	h, db := New(b, "2.0.0", testDomain(t), nil), b.DB
	bob := seedUser(t, db, "bob")
	rec := doReq(t, h, "POST", "/api/me/agent-links", bob, "")
	if rec.Code != 201 {
		t.Fatalf("mint: %d %s", rec.Code, rec.Body)
	}
	var link struct {
		URL string `json:"url"`
	}
	unmarshal(t, rec, &link)
	execRaw(t, dir, `UPDATE tokens SET created_at = created_at - ? WHERE username = 'bob'`, time.Minute.Nanoseconds())
	patchRequireTwoFactor(t, h, true)

	clientID := registerAgentClient(t, h)
	_, challenge := pkce()
	approve := func(resource, answer string) *httptest.ResponseRecorder {
		return doJSON(t, h, "POST", "/oauth/approve", "", `{"client_id":"`+clientID+`","redirect_uri":"`+agentTestRedirect+
			`","code_challenge":"`+challenge+`","resource":"`+resource+`",`+answer+`}`)
	}
	for what, rec := range map[string]*httptest.ResponseRecorder{
		"Allow":    approve(link.URL, `"allow":true`),
		"password": approve("", `"username":"bob","password":"bob-pw"`),
	} {
		if rec.Code != 403 || errCode(t, rec.Body.String()) != "two-factor-setup-required" {
			t.Errorf("%s under the switch: %d %s", what, rec.Code, rec.Body)
		}
	}
	patchRequireTwoFactor(t, h, false)
	clearSeededAdminTOTP(t, db)
	if rec := approve("", `"username":"admin","password":"`+testAdminPassword+`"`); rec.Code != 403 ||
		errCode(t, rec.Body.String()) != "two-factor-setup-required" {
		t.Errorf("an administrator with no second factor: %d %s", rec.Code, rec.Body)
	}
	if rec := approve(link.URL, `"allow":true`); rec.Code != 200 {
		t.Errorf("Allow with the switch off: %d %s", rec.Code, rec.Body)
	}
	u, err := db.User("bob")
	if err != nil {
		t.Fatal(err)
	}
	agents := 0
	for _, tok := range u.Tokens {
		if tok.Kind == metadb.TokenKindAgent {
			agents++
		}
	}
	if agents != 1 {
		t.Errorf("bob holds %d AI app connections, want the one allowed with the switch off", agents)
	}
}

func TestAConnectAddressAsksAllowAloneAndDiesWithItsDevice(t *testing.T) {
	h, db, _ := newMultiUserAPI(t)
	bob := seedUser(t, db, "bob")
	rec := doReq(t, h, "POST", "/api/me/agent-links", bob, "")
	if rec.Code != 201 {
		t.Fatalf("mint: %d %s", rec.Code, rec.Body)
	}
	var link struct {
		URL     string `json:"url"`
		Address string `json:"address"`
	}
	unmarshal(t, rec, &link)
	if link.Address != agentTestBase+"/mcp" || !strings.HasPrefix(link.URL, link.Address+"/") {
		t.Fatalf("link %+v", link)
	}
	key := strings.TrimPrefix(link.URL, link.Address+"/")

	// The keyed address names itself as the resource, as the app was given it.
	rec = doReq(t, h, "GET", "/.well-known/oauth-protected-resource/mcp/"+key, "", "")
	if !strings.Contains(rec.Body.String(), `"resource":"`+link.URL+`"`) {
		t.Fatalf("keyed resource metadata: %s", rec.Body)
	}
	// The key alone opens nothing.
	if rec = doJSON(t, h, "POST", "/mcp/"+key, "", `{"jsonrpc":"2.0","id":1,"method":"ping"}`); rec.Code != 401 ||
		!strings.Contains(rec.Header().Get("WWW-Authenticate"), "/mcp/"+key) {
		t.Fatalf("keyed address without a token: %d %q", rec.Code, rec.Header().Get("WWW-Authenticate"))
	}

	clientID := registerAgentClient(t, h)
	_, challenge := pkce()
	page := doReq(t, h, "GET", "/oauth/authorize?"+url.Values{"response_type": {"code"}, "client_id": {clientID},
		"redirect_uri": {agentTestRedirect}, "code_challenge": {challenge}, "code_challenge_method": {"S256"},
		"state": {"st4te"}, "resource": {link.URL}}.Encode(), "", "")
	if page.Code != 200 || !strings.Contains(page.Body.String(), "<strong>bob</strong>") || strings.Contains(page.Body.String(), `name="password"`) {
		t.Fatalf("the page did not ask Allow alone: %d %s", page.Code, page.Body)
	}
	if page.Header().Get("X-Frame-Options") != "DENY" {
		t.Fatal("the sign-in page may be framed")
	}

	code := approveAgent(t, h, clientID, link.URL, `"allow":true`)
	verifier, _ := pkce()
	rec = tradeAgentCode(t, h, clientID, code, verifier)
	var out struct {
		AccessToken string `json:"access_token"`
	}
	unmarshal(t, rec, &out)
	if rec.Code != 200 || out.AccessToken == "" {
		t.Fatalf("token: %d %s", rec.Code, rec.Body)
	}
	if rec = doJSON(t, h, "POST", "/mcp/"+key, out.AccessToken, `{"jsonrpc":"2.0","id":1,"method":"ping"}`); rec.Code != 200 {
		t.Fatalf("ping: %d %s", rec.Code, rec.Body)
	}

	// The key is spent: a second Allow is refused, and the page asks the password.
	rec = doJSON(t, h, "POST", "/oauth/approve", "", `{"client_id":"`+clientID+`","redirect_uri":"`+agentTestRedirect+
		`","code_challenge":"`+challenge+`","resource":"`+link.URL+`","allow":true}`)
	if rec.Code != 410 || errCode(t, rec.Body.String()) != "agent-link-expired" {
		t.Fatalf("a spent key allowed again: %d %s", rec.Code, rec.Body)
	}

	// Signing the device out takes the connection it allowed.
	u, err := db.UserByToken(bob, metadb.ClientInfo{})
	if err != nil {
		t.Fatal(err)
	}
	var device string
	for _, tok := range u.Tokens {
		if tok.Kind == "" {
			device = tok.ID
		}
	}
	if _, err := db.RevokeTokenCascade("bob", device, nil); err != nil {
		t.Fatal(err)
	}
	if rec = doJSON(t, h, "POST", "/mcp", out.AccessToken, `{"jsonrpc":"2.0","id":1,"method":"ping"}`); rec.Code != 401 {
		t.Fatalf("the connection outlived the device that allowed it: %d", rec.Code)
	}
}

func TestAnAuthorizationCodeIsSpentOnceAndBoundToItsVerifier(t *testing.T) {
	h, db, _ := newMultiUserAPI(t)
	seedUser(t, db, "bob")
	clientID := registerAgentClient(t, h)
	verifier, _ := pkce()
	answer := `"username":"bob","password":"bob-pw"`

	code := approveAgent(t, h, clientID, "", answer)
	if rec := tradeAgentCode(t, h, clientID, code, "another-verifier-of-at-least-forty-three-chars"); rec.Code != 400 ||
		!strings.Contains(rec.Body.String(), "invalid_grant") {
		t.Fatalf("a wrong verifier traded the code: %d %s", rec.Code, rec.Body)
	}
	if rec := tradeAgentCode(t, h, clientID, code, verifier); rec.Code != 400 {
		t.Fatalf("a code presented wrongly stayed good: %d %s", rec.Code, rec.Body)
	}
	u, err := db.User("bob")
	if err != nil {
		t.Fatal(err)
	}
	for _, tok := range u.Tokens {
		if tok.Kind == metadb.TokenKindAgent {
			t.Fatalf("the failed sign-in left a connection: %+v", tok)
		}
	}

	code = approveAgent(t, h, clientID, "", answer)
	if rec := tradeAgentCode(t, h, clientID, code, verifier); rec.Code != 200 {
		t.Fatalf("token: %d %s", rec.Code, rec.Body)
	}
	if rec := tradeAgentCode(t, h, clientID, code, verifier); rec.Code != 400 {
		t.Fatalf("a code traded twice: %d %s", rec.Code, rec.Body)
	}
}

func TestAPendingConnectionCallsNothingAndIsPruned(t *testing.T) {
	_, db, _ := newMultiUserAPI(t)
	seedUser(t, db, "bob")
	u, err := db.User("bob")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	raw, err := db.MintAgentConnectionIfPasswordIs("bob", "AI app · test", u.PasswordHash, "", now, now.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := db.UserByAgentToken(raw, now); err != metadb.ErrBadCredentials {
		t.Fatalf("a pending connection resolved: %v", err)
	}
	if err := db.ConfirmAgentConnection(raw, now.Add(2*time.Minute)); err != metadb.ErrBadCredentials {
		t.Fatalf("a lapsed connection was confirmed: %v", err)
	}
	raw, _ = db.MintAgentConnectionIfPasswordIs("bob", "AI app · test", u.PasswordHash, "", now, now.Add(time.Minute))
	if n, err := db.PruneAgentConnections(now.Add(2 * time.Minute)); err != nil || n != 2 {
		t.Fatalf("prune: %d %v", n, err)
	}
	if _, err := db.UserByToken(raw, metadb.ClientInfo{}); err != metadb.ErrBadCredentials {
		t.Fatalf("an agent value resolved as a bearer: %v", err)
	}
}

func TestTheSignInRefusesWhatItDidNotIssue(t *testing.T) {
	h, db, _ := newMultiUserAPI(t)
	seedUser(t, db, "bob")
	clientID := registerAgentClient(t, h)
	_, challenge := pkce()
	authorize := func(q url.Values) *httptest.ResponseRecorder {
		return doReq(t, h, "GET", "/oauth/authorize?"+q.Encode(), "", "")
	}
	good := url.Values{"response_type": {"code"}, "client_id": {clientID}, "redirect_uri": {agentTestRedirect},
		"code_challenge": {challenge}, "code_challenge_method": {"S256"}}
	if rec := authorize(good); rec.Code != 200 || !strings.Contains(rec.Body.String(), `name="password"`) {
		t.Fatalf("the form: %d %s", rec.Code, rec.Body)
	}
	// An unknown client and an unregistered return address are answered on
	// the page, never redirected.
	for name, change := range map[string]func(url.Values){
		"forged client":       func(q url.Values) { q.Set("client_id", clientID[:len(clientID)-2]+"xx") },
		"unregistered return": func(q url.Values) { q.Set("redirect_uri", "https://evil.example/cb") },
	} {
		q := url.Values{}
		for k, v := range good {
			q[k] = v
		}
		change(q)
		if rec := authorize(q); rec.Code != 400 || rec.Header().Get("Location") != "" {
			t.Errorf("%s: %d location %q", name, rec.Code, rec.Header().Get("Location"))
		}
	}
	// No PKCE goes back to the client as an error.
	q := url.Values{}
	for k, v := range good {
		q[k] = v
	}
	q.Del("code_challenge")
	if rec := authorize(q); rec.Code != 302 || !strings.Contains(rec.Header().Get("Location"), "error=invalid_request") {
		t.Fatalf("no PKCE: %d %q", rec.Code, rec.Header().Get("Location"))
	}
	// Another site's page cannot post the approval.
	body := `{"client_id":"` + clientID + `","redirect_uri":"` + agentTestRedirect + `","code_challenge":"` + challenge +
		`","username":"bob","password":"bob-pw"}`
	if rec := doJSON(t, h, "POST", "/oauth/approve", "", body, "Origin", "https://evil.example"); rec.Code != 403 {
		t.Fatalf("a cross-origin approval: %d %s", rec.Code, rec.Body)
	}
	if rec := doJSON(t, h, "POST", "/oauth/approve", "", body, "Sec-Fetch-Site", "cross-site"); rec.Code != 403 {
		t.Fatalf("a cross-site approval: %d %s", rec.Code, rec.Body)
	}
	// A registration naming a return address a browser would run is refused.
	for _, bad := range []string{"javascript:alert(1)", "http://evil.example/cb", "https://ok.example/cb#frag", "data:text/html,x"} {
		b, _ := json.Marshal(map[string]any{"redirect_uris": []string{bad}})
		if rec := doJSON(t, h, "POST", "/oauth/register", "", string(b)); rec.Code != 400 {
			t.Errorf("registered %q: %d", bad, rec.Code)
		}
	}
	b, _ := json.Marshal(map[string]any{"redirect_uris": []string{"http://127.0.0.1/callback", "cursor://anysphere.cursor-mcp/oauth/callback"}})
	if rec := doJSON(t, h, "POST", "/oauth/register", "", string(b)); rec.Code != 201 {
		t.Fatalf("a loopback and an app scheme: %d %s", rec.Code, rec.Body)
	}
}

func TestTurningAIAppsOffRevokesEveryConnection(t *testing.T) {
	h, db, _ := newMultiUserAPI(t)
	seedUser(t, db, "bob")
	agent := connectAgent(t, h, "bob")
	var health map[string]any
	unmarshal(t, doReq(t, h, "GET", "/api/health", "", ""), &health)
	if health["aiApps"] != true {
		t.Fatalf("health: %v", health)
	}
	if rec := doReq(t, h, "PATCH", "/api/server/settings", testToken, `{"aiApps":false}`); rec.Code != 200 {
		t.Fatalf("switch off: %d %s", rec.Code, rec.Body)
	}
	health = nil
	unmarshal(t, doReq(t, h, "GET", "/api/health", "", ""), &health)
	if _, on := health["aiApps"]; on {
		t.Fatalf("health still offers AI apps")
	}
	for _, probe := range []*httptest.ResponseRecorder{
		doJSON(t, h, "POST", "/mcp", agent, `{"jsonrpc":"2.0","id":1,"method":"ping"}`),
		doJSON(t, h, "POST", "/oauth/register", "", `{"redirect_uris":["`+agentTestRedirect+`"]}`),
		doReq(t, h, "GET", "/.well-known/oauth-authorization-server", "", ""),
		doReq(t, h, "POST", "/api/me/agent-links", testToken, ""),
	} {
		if probe.Code != 403 || errCode(t, probe.Body.String()) != "agents-off" {
			t.Errorf("while off: %d %s", probe.Code, probe.Body)
		}
	}
	if rec := doReq(t, h, "PATCH", "/api/server/settings", testToken, `{"aiApps":true}`); rec.Code != 200 {
		t.Fatalf("switch on: %d %s", rec.Code, rec.Body)
	}
	if rec := doJSON(t, h, "POST", "/mcp", agent, `{"jsonrpc":"2.0","id":1,"method":"ping"}`); rec.Code != 401 {
		t.Fatalf("a revoked connection came back with the switch: %d", rec.Code)
	}
}

// An administrator's AI app makes no admin change, whatever the method and
// however it reaches the route: an admin route, and the change of owner an
// administrator makes on another account's behalf, refuse it in process.
func TestAnAdministratorsAIAppIsRefusedEveryAdminChange(t *testing.T) {
	b := testBackend(t)
	hd := newHandler(b, "2.0.0", testDomain(t), nil, Deployment{})
	h := hd.routes()
	bob := seedUser(t, b.DB, "bob")
	seedUser(t, b.DB, "carl")
	id := createShareAs(t, h, bob, `{"name":"bob's"}`)
	admin, err := b.DB.User(metadb.DefaultAdminName)
	if err != nil {
		t.Fatal(err)
	}
	var device string
	for _, tok := range admin.Tokens {
		if tok.Kind == "" {
			device = tok.ID
		}
	}
	now := time.Now()
	_, raw, _, _, err := b.DB.MintAgentConnectionApprovedBy(admin.Username, device, "AI app · Claude (claude.ai)", now, now.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if err := b.DB.ConfirmAgentConnection(raw, now); err != nil {
		t.Fatal(err)
	}
	u, tok, err := b.DB.UserByAgentToken(raw, now)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ method, path, body string }{
		{"GET", "/api/users", ""},
		{"PATCH", "/api/server/settings", `{"aiApps":false}`},
		{"POST", "/api/shares/" + id + "/owner", `{"username":"carl"}`},
	} {
		r := httptest.NewRequest(c.method, c.path, strings.NewReader(c.body))
		r = r.WithContext(context.WithValue(r.Context(), agentCallKey{}, agentCaller{user: u, tok: tok}))
		if c.body != "" {
			r.Header.Set("Content-Type", "application/json")
		}
		rec := httptest.NewRecorder()
		hd.agentMux.ServeHTTP(rec, r)
		if rec.Code != 403 || errCode(t, rec.Body.String()) != "agent-refused" {
			t.Errorf("%s %s by the administrator's AI app: %d %s", c.method, c.path, rec.Code, rec.Body)
		}
	}
	if got, err := b.DB.Share(id); err != nil || got.Owner != "bob" {
		t.Fatalf("the share's owner is %q (%v), want bob", got.Owner, err)
	}
}

// A device signed in less than a day ago on an account without a second
// factor makes no connect address, as it approves no sign-in; the plain
// address still connects the account with its password.
func TestAFreshDeviceMakesNoConnectAddress(t *testing.T) {
	withFreshDeviceRule(t)
	h, db, _ := newMultiUserAPI(t)
	bob := seedUser(t, db, "bob")
	rec := doReq(t, h, "POST", "/api/me/agent-links", bob, "")
	if rec.Code != 403 || errCode(t, rec.Body.String()) != "device-too-new" {
		t.Fatalf("a fresh device's connect address: %d %s, want 403 device-too-new", rec.Code, rec.Body)
	}
	connectAgent(t, h, "bob")
}
