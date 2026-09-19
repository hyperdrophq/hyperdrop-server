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
	"hyperdrop/server/internal/dropfs"
	"hyperdrop/server/internal/linked"
	"hyperdrop/server/internal/metadb"
	"hyperdrop/server/internal/store"
	"hyperdrop/server/internal/users"
)

func init() {
	bcryptHashCost = bcrypt.MinCost
	metadb.BcryptCost = bcrypt.MinCost
}

// testAdminPassword is the seeded admin password (bcrypt.MinCost - this is a
// fixture, not a security boundary).
const testAdminPassword = "admin-test-pw"

// testBackend opens a fresh database and file layer in one temp dir and
// seeds the admin holding the constant bearer every test passes.
func testBackend(t *testing.T) Backend {
	t.Helper()
	return testBackendAt(t, t.TempDir())
}

// testBackendAt is testBackend rooted at a caller-chosen directory, for a
// test that needs the data laid out where something else on disk expects it.
func testBackendAt(t *testing.T, dir string) Backend {
	t.Helper()
	db, err := metadb.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	fs, err := dropfs.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(testAdminPassword), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	admin := metadb.UserRecord{User: metadb.User{Username: metadb.DefaultAdminName,
		PasswordHash: string(hash), Role: metadb.RoleAdmin, CreatedAt: time.Now().UTC(),
		Tokens: []metadb.Token{{ID: "seeded", SHA256: metadb.TokenHash(testToken),
			CreatedAt: time.Now().UTC()}}}}
	if err := db.ImportUsers([]metadb.UserRecord{admin}); err != nil {
		t.Fatal(err)
	}
	return Backend{DB: db, FS: fs}
}

// testBackendWithRoots is testBackend with the server folders a linked drop
// may serve from, which the handler needs before it is built: the roots gate
// every serve, so a test that links a fixture volume has to name it here
// rather than after the fact.
func testBackendWithRoots(t *testing.T, roots *linked.Roots) Backend {
	t.Helper()
	b := testBackend(t)
	b.Roots = roots
	return b
}

// seedUser creates a normal user with a known password and returns a device
// token for them.
func seedUser(t *testing.T, db *metadb.DB, name string) string {
	t.Helper()
	if _, err := db.CreateUser(name, name+"-pw", metadb.RoleUser, metadb.Settings{}); err != nil {
		t.Fatal(err)
	}
	tok, err := db.MintToken(name, "test")
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

// commitFile stages and commits one file into a drop the way an upload does:
// the bytes first, then the row.
func commitFile(t *testing.T, b Backend, id, rel, content string) {
	t.Helper()
	if _, err := b.FS.Write(id, rel, strings.NewReader(content)); err != nil {
		t.Fatal(err)
	}
	c, err := b.FS.Commit(id, rel, int64(len(content)))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.DB.CommitFile(metadb.CommitInput{DropID: id, Path: rel,
		Size: c.Size, SHA256: c.SHA256, Mime: c.Mime}); err != nil {
		t.Fatal(err)
	}
}

// newTestAPIParts is a handler plus the struct behind it, for a test that
// needs the request state a route keeps rather than only its routes (the
// catch name claims in flight).
func newTestAPIParts(t *testing.T) (http.Handler, *handler) {
	t.Helper()
	hd := newHandler(testBackend(t), "2.0.0", testDomain(t), nil)
	return hd.routes(), hd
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
	srv := httptest.NewServer(service)
	t.Cleanup(srv.Close)
	s, err := ddns.Load(filepath.Join(t.TempDir(), "ddns"))
	if err != nil {
		t.Fatal(err)
	}
	addr := func(context.Context) (string, bool) { return "203.0.113.7", true }
	upd := ddns.NewUpdater(s, &ddns.Client{BaseURL: srv.URL}, addr)
	t.Cleanup(upd.Stop)
	return New(testBackend(t), "2.0.0", testDomain(t), upd)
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

// The fixtures below stand beside a handler whose routes for that area have
// not moved onto the backend yet: a store and a users manager of their own,
// in the shape those tests still read.

func legacyStore(t *testing.T) *store.Store {
	t.Helper()
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return st
}

func legacyUsers(t *testing.T) *users.Manager {
	t.Helper()
	return legacyUsersAt(t, t.TempDir())
}

// legacyUsersAt is legacyUsers rooted at a caller-chosen directory, for a
// test that needs the users store CO-LOCATED with something else on disk.
func legacyUsersAt(t *testing.T, dir string) *users.Manager {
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

func newTestAPIStore(t *testing.T) (http.Handler, *store.Store) {
	t.Helper()
	return New(testBackend(t), "2.0.0", testDomain(t), nil), legacyStore(t)
}

func newTestAPIStoreUsers(t *testing.T) (http.Handler, *store.Store, *users.Manager) {
	t.Helper()
	h, st := newTestAPIStore(t)
	return h, st, legacyUsers(t)
}

// errCode reads the machine-readable code out of an error body, which is
// what a client acts on; the wording beside it is for a person.
func errCode(t *testing.T, body string) string {
	t.Helper()
	var e struct {
		Code  string `json:"code"`
		Error string `json:"error"`
	}
	if err := json.Unmarshal([]byte(body), &e); err != nil {
		t.Fatalf("decoding error body %q: %v", body, err)
	}
	return e.Code
}

// TestMain removes the throwaway tree the unconverted routes' legacy backends
// are built under. The suite makes one per handler and several hundred
// handlers, which without this is several hundred directories left in the
// system temp directory after every run.
func TestMain(m *testing.M) {
	code := m.Run()
	if legacyRootDir != "" {
		_ = os.RemoveAll(legacyRootDir)
	}
	os.Exit(code)
}
