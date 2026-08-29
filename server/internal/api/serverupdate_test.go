package api

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"hyperdrop/server/internal/store"
)

// updateAPI is a handler whose update route is armed, plus the staging dir the
// installer unit would watch.
func updateAPI(t *testing.T) (http.Handler, string) {
	t.Helper()
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	h := newHandler(st, testUsers(t), "9.9.9", testDomain(t), nil)
	h.updateStagingDir = dir
	return h.routes(), dir
}

func postUpdate(t *testing.T, h http.Handler, token, password, code string, body []byte) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest("POST", "/api/server/update", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+token)
	if password != "" {
		req.Header.Set("X-HyperDrop-Password", password)
	}
	if code != "" {
		req.Header.Set("X-HyperDrop-TOTP", code)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func elfBody(size int) []byte {
	b := make([]byte, size)
	copy(b, []byte{0x7f, 'E', 'L', 'F'})
	return b
}

// This route grants ROOT on the box, so it must not rest on a single factor.
// An admin who never set one up is refused with a code that says what to do.
func TestUpdateRefusesAnAdminWithNoSecondFactor(t *testing.T) {
	h, dir := updateAPI(t)
	rec := postUpdate(t, h, testToken, testAdminPassword, "", elfBody(64))
	if rec.Code != 403 || !strings.Contains(rec.Body.String(), "totp-setup-required") {
		t.Fatalf("no second factor = %d %s, want 403 totp-setup-required", rec.Code, rec.Body)
	}
	assertNothingStaged(t, dir)
}

// A device token stolen from a Mac's Keychain must not be enough: that is the
// whole reason this is step-up rather than the ordinary admin gate.
func TestUpdateRefusesTheTokenAlone(t *testing.T) {
	h, dir := updateAPI(t)
	secret, _ := enableTOTP(t, h, testToken, testAdminPassword)
	if rec := postUpdate(t, h, testToken, "", nextCode(t, secret), elfBody(64)); rec.Code != 400 {
		t.Fatalf("no password = %d, want 400", rec.Code)
	}
	if rec := postUpdate(t, h, testToken, "wrong-password", nextCode(t, secret), elfBody(64)); rec.Code != 401 {
		t.Fatalf("wrong password = %d, want 401", rec.Code)
	}
	if rec := postUpdate(t, h, testToken, testAdminPassword, "000000", elfBody(64)); rec.Code != 401 {
		t.Fatalf("wrong code = %d, want 401", rec.Code)
	}
	assertNothingStaged(t, dir)
}

func TestUpdateStagesTheBinaryItWasSent(t *testing.T) {
	h, dir := updateAPI(t)
	secret, _ := enableTOTP(t, h, testToken, testAdminPassword)
	body := elfBody(4096)
	body[100] = 0xAB // something to recognise
	rec := postUpdate(t, h, testToken, testAdminPassword, nextCode(t, secret), body)
	if rec.Code != 202 {
		t.Fatalf("update = %d %s, want 202", rec.Code, rec.Body)
	}
	staged, err := os.ReadFile(filepath.Join(dir, stagedName))
	if err != nil {
		t.Fatalf("nothing staged: %v", err)
	}
	if !bytes.Equal(staged, body) {
		t.Fatalf("staged %d bytes, sent %d, and they differ", len(staged), len(body))
	}
	// The .part must be gone: the installer watches for the final name only.
	if _, err := os.Stat(filepath.Join(dir, stagedPartName)); !os.IsNotExist(err) {
		t.Fatal("the partial file survived the rename")
	}
}

// A text file, a macOS build, or a truncated download is refused before
// anything is armed. Not a security boundary (a real attacker sends a valid
// ELF), but it catches the mistake that would otherwise brick the server.
func TestUpdateRefusesSomethingThatIsNotALinuxBinary(t *testing.T) {
	h, dir := updateAPI(t)
	secret, _ := enableTOTP(t, h, testToken, testAdminPassword)
	rec := postUpdate(t, h, testToken, testAdminPassword, nextCode(t, secret),
		[]byte("this is definitely not a server"))
	if rec.Code != 400 || !strings.Contains(rec.Body.String(), "not-a-server-binary") {
		t.Fatalf("junk upload = %d %s, want 400 not-a-server-binary", rec.Code, rec.Body)
	}
	assertNothingStaged(t, dir)
}

// The client sends the arch /api/health reported. A mismatch means the wrong
// artifact was chosen, and installing it would leave a server that cannot start.
func TestUpdateRefusesAForeignArchitecture(t *testing.T) {
	h, dir := updateAPI(t)
	secret, _ := enableTOTP(t, h, testToken, testAdminPassword)
	req := httptest.NewRequest("POST", "/api/server/update", bytes.NewReader(elfBody(64)))
	req.Header.Set("Authorization", "Bearer "+testToken)
	req.Header.Set("X-HyperDrop-Password", testAdminPassword)
	req.Header.Set("X-HyperDrop-TOTP", nextCode(t, secret))
	req.Header.Set("X-HyperDrop-Arch", "s390x")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 400 || !strings.Contains(rec.Body.String(), "arch-mismatch") {
		t.Fatalf("foreign arch = %d %s, want 400 arch-mismatch", rec.Code, rec.Body)
	}
	assertNothingStaged(t, dir)
}

// A server installed before the installer unit existed must say so rather than
// accept a binary nothing will ever pick up.
func TestUpdateIsRefusedWhenTheInstallerIsNotPresent(t *testing.T) {
	h := newTestAPI(t) // no updateStagingDir
	rec := postUpdate(t, h, testToken, testAdminPassword, "123456", elfBody(64))
	if rec.Code != 501 || !strings.Contains(rec.Body.String(), "update-unsupported") {
		t.Fatalf("no installer = %d %s, want 501 update-unsupported", rec.Code, rec.Body)
	}
}

func TestANonAdminCannotUpdateTheServer(t *testing.T) {
	_, dir := updateAPI(t)
	// A second handler, because the first seeds only admin.
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	um := testUsers(t)
	tok := seedUser(t, um, "alice")
	h2 := newHandler(st, um, "9.9.9", testDomain(t), nil)
	h2.updateStagingDir = dir
	if rec := postUpdate(t, h2.routes(), tok, "alice-pw", "123456", elfBody(64)); rec.Code != 403 {
		t.Fatalf("non-admin = %d, want 403", rec.Code)
	}
	assertNothingStaged(t, dir)
}

// /api/health carries what a client needs to pick the right build and to know
// whether this route exists at all.
func TestHealthAdvertisesArchAndUpdateSupport(t *testing.T) {
	h, _ := updateAPI(t)
	rec := doReq(t, h, "GET", "/api/health", "", "")
	body := rec.Body.String()
	if !strings.Contains(body, `"arch"`) {
		t.Fatalf("health does not report arch: %s", body)
	}
	if !strings.Contains(body, `"updateOverAPI":true`) {
		t.Fatalf("health does not advertise update support: %s", body)
	}
	// And a server without the installer says nothing, rather than claiming it.
	rec = doReq(t, newTestAPI(t), "GET", "/api/health", "", "")
	if strings.Contains(rec.Body.String(), "updateOverAPI") {
		t.Fatalf("a server with no installer still advertised updates: %s", rec.Body)
	}
}

func assertNothingStaged(t *testing.T, dir string) {
	t.Helper()
	for _, name := range []string{stagedName, stagedPartName} {
		if _, err := os.Stat(filepath.Join(dir, name)); !os.IsNotExist(err) {
			t.Fatalf("%s exists after a refused update", name)
		}
	}
}
