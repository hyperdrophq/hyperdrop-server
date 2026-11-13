package target

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"hyperdrop/server/internal/loadrig/report"
	"hyperdrop/server/internal/loadrig/volume"
)

var (
	buildOnce  sync.Once
	binaryPath string
	buildErr   error
	volOnce    sync.Once
	volDir     string
	volMan     volume.Manifest
	volErr     error
	scratch    string
)

func TestMain(m *testing.M) {
	var err error
	scratch, err = os.MkdirTemp("", "loadrig-target-")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	code := m.Run()
	os.RemoveAll(scratch)
	os.Exit(code)
}

func serverBinary(t *testing.T) string {
	t.Helper()
	if testing.Short() {
		t.Skip("starts a server")
	}
	buildOnce.Do(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
		defer cancel()
		binaryPath, buildErr = BuildServer(ctx, "../../..", scratch)
	})
	if buildErr != nil {
		t.Fatal(buildErr)
	}
	return binaryPath
}

// tinyVolume is one small generated volume the tests share.
func tinyVolume(t *testing.T) (string, volume.Manifest) {
	t.Helper()
	volOnce.Do(func() {
		volDir = scratch + "/volume"
		if volErr = os.Mkdir(volDir, 0o755); volErr != nil {
			return
		}
		volMan, volErr = volume.Generate(context.Background(), volume.Options{Dir: volDir, Plan: volume.NewPlan(300, 1)})
	})
	if volErr != nil {
		t.Fatal(volErr)
	}
	return volDir, volMan
}

func startTarget(t *testing.T) (Target, volume.Manifest) {
	t.Helper()
	bin := serverBinary(t)
	dir, man := tinyVolume(t)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	tg, err := StartLocal(ctx, bin, dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tg.Close() })
	return tg, man
}

func TestStartLocalIsHealthyAndReportsItself(t *testing.T) {
	tg, _ := startTarget(t)
	v, err := health(context.Background(), tg.BaseURL())
	if err != nil {
		t.Fatal(err)
	}
	info := tg.Info()
	if !info.Local || info.BaseURL != tg.BaseURL() || info.Version != v || v == "" {
		t.Fatalf("info = %+v, health version %q", info, v)
	}
	if !tg.Alive() {
		t.Fatal("not alive")
	}
}

func TestMemoryAndLog(t *testing.T) {
	tg, _ := startTarget(t)
	cur, peak, ok := tg.Memory()
	if !ok || cur <= 0 || peak < cur {
		t.Fatalf("Memory() = %d, %d, %v", cur, peak, ok)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	line, err := tg.WaitLog(ctx, "housekeeping first pass: ")
	if err != nil {
		t.Fatal(err)
	}
	lines, ok := tg.Log()
	if !ok || len(lines) == 0 {
		t.Fatalf("Log() = %d lines, %v", len(lines), ok)
	}
	found := false
	for _, l := range lines {
		found = found || strings.HasSuffix(l, line)
	}
	if !found {
		t.Fatalf("WaitLog line %q is not in Log()", line)
	}
}

func TestRestartWaitsForTheNewProcessLog(t *testing.T) {
	tg, _ := startTarget(t)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	if _, err := tg.WaitLog(ctx, "housekeeping first pass: "); err != nil {
		t.Fatal(err)
	}
	before, _ := tg.Log()
	took, err := tg.Restart(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if took <= 0 || !tg.Alive() {
		t.Fatalf("took %v, alive %v", took, tg.Alive())
	}
	if _, err := tg.WaitLog(ctx, "housekeeping first pass: "); err != nil {
		t.Fatal(err)
	}
	after, _ := tg.Log()
	if len(after) <= len(before) {
		t.Fatalf("log did not grow across the restart: %d then %d", len(before), len(after))
	}
}

func TestKilledChildIsNotAliveAndDoFails(t *testing.T) {
	tg, _ := startTarget(t)
	l := tg.(*local)
	l.cmd.Process.Kill()
	<-l.done
	if tg.Alive() {
		t.Fatal("alive after kill")
	}
	if info := tg.Info(); info.Version == "" {
		t.Fatalf("Info() after the kill lost the version: %+v", info)
	}
	if cur, _, ok := tg.Memory(); !ok || cur <= 0 {
		t.Fatalf("Memory() after the kill = %d, %v", cur, ok)
	}
	rec := report.NewRecorder()
	c := NewClient(tg, rec, nil)
	defer c.Close()
	if err := c.Do(context.Background(), "health", "GET", "/api/health", "", nil, nil); err == nil {
		t.Fatal("Do succeeded against a dead server")
	}
	sc := rec.Scenario("dead", time.Second)
	if len(sc.Ops) != 1 || sc.Ops[0].Wrong == 0 {
		t.Fatalf("recorder = %+v", sc.Ops)
	}
}

func TestRemoteHasNoMemoryOrLog(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]string{"status": "ok", "version": "9.9.9"})
	}))
	defer srv.Close()
	r := Remote(srv.URL + "/")
	if _, _, ok := r.Memory(); ok {
		t.Fatal("remote Memory ok")
	}
	if _, ok := r.Log(); ok {
		t.Fatal("remote Log ok")
	}
	if _, err := r.Restart(context.Background()); err == nil {
		t.Fatal("remote Restart succeeded")
	}
	if info := r.Info(); info.Version != "9.9.9" || info.Local || info.BaseURL != srv.URL {
		t.Fatalf("info = %+v", info)
	}
	if !r.Alive() {
		t.Fatal("remote not alive")
	}
}

func TestClientListsAnAccountsShares(t *testing.T) {
	tg, man := startTarget(t)
	acc := man.Accounts[0]
	rec := report.NewRecorder()
	c := NewClient(tg, rec, nil)
	defer c.Close()
	var got struct {
		Shares []json.RawMessage `json:"shares"`
	}
	err := c.Do(context.Background(), "list", "GET", "/api/shares", acc.Token, nil, func(r *http.Response) error {
		if r.StatusCode != 200 {
			return fmt.Errorf("status %d", r.StatusCode)
		}
		return json.NewDecoder(r.Body).Decode(&got)
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Shares) == 0 {
		t.Fatalf("account %s lists no shares (owns %d)", acc.Name, acc.Shares)
	}
}

func TestClientRecordsErrorCodesAndWrongAnswers(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/denied":
			w.WriteHeader(http.StatusForbidden)
			json.NewEncoder(w).Encode(map[string]string{"error": "no", "code": "nope"})
		case "/boom":
			w.WriteHeader(http.StatusInternalServerError)
		case "/big":
			fmt.Fprint(w, strings.Repeat("y", bodyKeepLimit+10))
		case "/moved":
			http.Redirect(w, r, "/elsewhere", http.StatusFound)
		case "/cookie":
			if _, err := r.Cookie("k"); err != nil {
				http.SetCookie(w, &http.Cookie{Name: "k", Value: "v"})
				return
			}
			w.WriteHeader(http.StatusNoContent)
		default:
			fmt.Fprint(w, strings.Repeat("x", 1000))
		}
	}))
	defer srv.Close()
	rec := report.NewRecorder()
	c := NewClient(Remote(srv.URL), rec, nil)
	defer c.Close()
	ctx := context.Background()
	c.Do(ctx, "denied", "GET", "/denied", "tok", nil, nil)
	c.Do(ctx, "moved", "GET", "/moved", "", nil, nil)
	err := c.Do(ctx, "wrong", "GET", "/ok", "", nil, func(*http.Response) error { return fmt.Errorf("bad body") })
	if err == nil {
		t.Fatal("check error not returned")
	}
	c.Do(ctx, "boom", "GET", "/boom", "", nil, func(*http.Response) error { return fmt.Errorf("rejected") })
	var seen int64
	var kept int
	c.Do(ctx, "big", "GET", "/big", "", nil, func(r *http.Response) error {
		b, _ := io.ReadAll(r.Body)
		seen, kept = r.ContentLength, len(b)
		return nil
	})
	if seen != bodyKeepLimit+10 || kept != bodyKeepLimit {
		t.Fatalf("big body: length %d, kept %d", seen, kept)
	}
	if bodyKeepLimit != 64<<20 {
		t.Fatalf("bodyKeepLimit = %d, want 64 MiB: a full listing page at the page cap must reach the check", bodyKeepLimit)
	}
	jar := c.WithJar()
	jar.Do(ctx, "cookie", "GET", "/cookie", "", nil, nil)
	jar.Do(ctx, "cookie", "GET", "/cookie", "", nil, nil)
	c.Do(ctx, "nojar", "GET", "/cookie", "", nil, nil)
	c.Do(ctx, "nojar", "GET", "/cookie", "", nil, nil)

	sc := rec.Scenario("s", time.Second)
	byName := map[string]report.Op{}
	for _, o := range sc.Ops {
		byName[o.Name] = o
	}
	if a := byName["denied"].ByAnswer; a["403 nope"] != 1 {
		t.Fatalf("denied answers = %v", byName["denied"].ByAnswer)
	}
	if b := byName["boom"]; b.Wrong != 1 || b.Count != 1 {
		t.Fatalf("boom = %+v", b)
	}
	if a := byName["moved"].ByAnswer; a["302"] != 1 {
		t.Fatalf("moved answers = %v", byName["moved"].ByAnswer)
	}
	if w := byName["wrong"]; w.Wrong != 1 || w.Count != 1 {
		t.Fatalf("wrong op = %+v", w)
	}
	if a := byName["cookie"].ByAnswer; a["204"] != 1 {
		t.Fatalf("jar did not carry its cookie: %v", a)
	}
	if a := byName["nojar"].ByAnswer; a["204"] != 0 {
		t.Fatalf("the plain client kept a cookie: %v", a)
	}
}

func TestSourceAddrsAndAliasHint(t *testing.T) {
	addrs := SourceAddrs()
	if len(addrs) == 0 || addrs[0].String() != "127.0.0.1" {
		t.Fatalf("addrs = %v", addrs)
	}
	if AliasHint(3) == "" {
		t.Fatal("empty hint")
	}
}
