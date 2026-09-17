package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"

	"hyperdrop/server/internal/ddns"
	"hyperdrop/server/internal/domain"
	"hyperdrop/server/internal/store"
	"hyperdrop/server/internal/users"
)

func init() { bcryptHashCost = bcrypt.MinCost }

// testAdminPassword is the seeded admin password (bcrypt.MinCost — this is a
// fixture, not a security boundary).
const testAdminPassword = "admin-test-pw"

// testUsers builds a users.Manager whose admin account already holds a
// device token equal to testToken, so existing tests keep passing the same
// constant bearer. The user file is written directly (MinCost bcrypt) —
// EnsureAdmin's DefaultCost hash per test would slow the suite noticeably.
func testUsers(t *testing.T) *users.Manager {
	t.Helper()
	return testUsersAt(t, t.TempDir())
}

// testUsersAt is testUsers rooted at a caller-chosen directory instead of a
// throwaway one, for a test that needs the users store CO-LOCATED with
// something else on disk: matching a real deployment's <dataDir>/users
// layout, rather than a separate temp dir nothing else on that box drops.
// Unlike t.TempDir(), a caller-chosen directory is not guaranteed to exist
// yet, so this creates it itself rather than relying on the WriteFile below
// to fail loudly if it doesn't.
func testUsersAt(t *testing.T, dir string) *users.Manager {
	t.Helper()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(testAdminPassword), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	u := users.User{Username: users.DefaultAdminName, PasswordHash: string(hash),
		Role: users.RoleAdmin, CreatedAt: time.Now().UTC(),
		Tokens: []users.Token{{ID: "seeded", SHA256: users.TokenHash(testToken),
			CreatedAt: time.Now().UTC()}}}
	data, err := json.Marshal(u)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, users.DefaultAdminName+".json"), data, 0o600); err != nil {
		t.Fatal(err)
	}
	m, err := users.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// seedUser creates a normal user with a known password and returns a device
// token for them.
func seedUser(t *testing.T, m *users.Manager, name string) string {
	t.Helper()
	if _, err := m.Create(name, name+"-pw", users.RoleUser, users.Settings{}); err != nil {
		t.Fatal(err)
	}
	tok, err := m.MintToken(name, "test")
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

// testDomain is the domain manager most handler tests pass to New — TLS
// mode (a public IP) with no domain configured.
func testDomain(t *testing.T) *domain.Manager {
	t.Helper()
	dom, err := domain.Load(filepath.Join(t.TempDir(), "domain"), "203.0.113.7")
	if err != nil {
		t.Fatal(err)
	}
	return dom
}

// testDDNS builds a ddns.Updater over a fresh state file, wired to a stub
// names service that answers every update the same way and counts how many
// times it was hit, which is what makes a heartbeat OBSERVABLE from a test
// that has no server-side log to read. It also answers /v1/claim, issuing
// whatever name it was asked for, so a caller that goes through Take (a PUT
// with no token) succeeds the same way a real, uncontested claim would. The
// updater is stopped in cleanup: a run loop still ticking after the test
// function returns races the store's own writes against the harness
// removing the TempDir underneath it.
func testDDNS(t *testing.T) (*ddns.Updater, *atomic.Int32) {
	t.Helper()
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("content-type", "application/json")
		if strings.HasSuffix(r.URL.Path, "/v1/claim") {
			var in struct {
				Name string `json:"name"`
			}
			_ = json.NewDecoder(r.Body).Decode(&in)
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"name":"` + in.Name + `","fqdn":"` + ddns.FQDN(in.Name) +
				`","token":"claimed-tok","expiresAt":9000}`))
			return
		}
		_, _ = w.Write([]byte(`{"ip":"203.0.113.7","changed":true,"state":"active","expiresAt":0}`))
	}))
	t.Cleanup(srv.Close)
	s, err := ddns.Load(filepath.Join(t.TempDir(), "ddns"))
	if err != nil {
		t.Fatal(err)
	}
	addr := func(context.Context) (string, bool) { return "203.0.113.7", true }
	upd := ddns.NewUpdater(s, &ddns.Client{BaseURL: srv.URL}, addr)
	t.Cleanup(upd.Stop)
	return upd, &hits
}

// newTestAPIWithService builds a handler over a fresh store and domain
// manager, with its ddns updater talking to service instead of the real
// names service. The common base every test that needs to dictate exactly
// what a claim or update answers builds on, rather than each wiring its own
// store, ddns state file and updater.
func newTestAPIWithService(t *testing.T, service http.Handler) http.Handler {
	t.Helper()
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(service)
	t.Cleanup(srv.Close)
	s, err := ddns.Load(filepath.Join(t.TempDir(), "ddns"))
	if err != nil {
		t.Fatal(err)
	}
	addr := func(context.Context) (string, bool) { return "203.0.113.7", true }
	upd := ddns.NewUpdater(s, &ddns.Client{BaseURL: srv.URL}, addr)
	t.Cleanup(upd.Stop)
	return New(st, testUsers(t), "2.0.0", testDomain(t), upd)
}

// newTestAPIRefusingClaims builds a handler whose names service refuses
// every claim with status and reason, the shape a real refusal has: the
// service's own status code and the reason in an "error" field.
func newTestAPIRefusingClaims(t *testing.T, status int, reason string) http.Handler {
	t.Helper()
	return newTestAPIWithService(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("content-type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(`{"error":"` + reason + `"}`))
	}))
}

func doReqWithHeader(t *testing.T, h http.Handler, method, path, header, value string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, path, nil)
	req.Header.Set(header, value)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func doReqForm(t *testing.T, h http.Handler, method, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func unmarshal(t *testing.T, rec *httptest.ResponseRecorder, v any) {
	t.Helper()
	if err := json.Unmarshal(rec.Body.Bytes(), v); err != nil {
		t.Fatalf("bad JSON %s: %v", rec.Body, err)
	}
}
