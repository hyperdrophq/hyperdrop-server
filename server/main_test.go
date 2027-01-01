package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/caddyserver/certmagic"

	"hyperdrop/server/internal/api"
	"hyperdrop/server/internal/ddns"
	"hyperdrop/server/internal/domain"
	"hyperdrop/server/internal/forward"
	"hyperdrop/server/internal/login/slack"
	"hyperdrop/server/internal/login/slacktest"
	"hyperdrop/server/internal/metadb"
	"hyperdrop/server/internal/metadb/olderrelease"
	"hyperdrop/server/internal/selfupdate"
	"hyperdrop/server/internal/totp"

	_ "modernc.org/sqlite"
)

func TestRunCheckSchema(t *testing.T) {
	// A fresh directory: the database is created and opens.
	if code := runCheck("checkschema", t.TempDir(), false); code != 0 {
		t.Fatalf("fresh dir exit = %d, want 0", code)
	}
	// A database this server did not create (stamp 0, but holding tables): 1.
	foreign := t.TempDir()
	foreignDB, err := sql.Open("sqlite", "file:"+filepath.Join(foreign, metadb.FileName))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := foreignDB.Exec(`CREATE TABLE stranger (x)`); err != nil {
		t.Fatal(err)
	}
	foreignDB.Close()
	if code := runCheck("checkschema", foreign, false); code != 1 {
		t.Fatalf("foreign database exit = %d, want 1", code)
	}
	// A stamp newer than this binary knows: 3, so the provisioner refuses the
	// downgrade while the running server is still serving.
	newer := t.TempDir()
	stampUserVersion(t, filepath.Join(newer, metadb.FileName), 99)
	if code := runCheck("checkschema", newer, false); code != 3 {
		t.Fatalf("newer stamp exit = %d, want 3", code)
	}
}

// stampUserVersion writes a schema stamp straight into a new database file,
// which is the only way to produce a volume this binary considers too new.
func stampUserVersion(t *testing.T, path string, v int) {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(fmt.Sprintf(`PRAGMA user_version = %d`, v)); err != nil {
		t.Fatal(err)
	}
}

func TestRunResetAdminSetsThePassword(t *testing.T) {
	dir := t.TempDir()
	db, err := metadb.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.EnsureAdmin("root", "first-password"); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	seed := filepath.Join(t.TempDir(), "admin-password.seed")
	if err := os.WriteFile(seed, []byte("second-password"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code := runResetAdmin(dir, "", seed); code != 0 {
		t.Fatalf("resetadmin exit = %d, want 0", code)
	}
	// The seed is gone once read: the password does not outlive the command.
	if _, err := os.Lstat(seed); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("the seed is still on disk: %v", err)
	}
	db, err = metadb.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	// The sole admin is the one reset, under its own name rather than the
	// default one, and the new password is what logs in.
	if _, err := db.Authenticate("root", "second-password"); err != nil {
		t.Fatalf("the reset password does not log in: %v", err)
	}
	if _, err := db.Authenticate("root", "first-password"); err == nil {
		t.Fatal("the replaced password still logs in")
	}
}

// No seed, a missing seed and an empty one are each refused before the
// volume is opened at all, so a mis-configured run cannot blank an
// administrator.
func TestRunResetAdminRefusesAnEmptyPassword(t *testing.T) {
	empty := filepath.Join(t.TempDir(), "empty.seed")
	if err := os.WriteFile(empty, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for name, seed := range map[string]string{
		"no seed named":  "",
		"a missing seed": filepath.Join(t.TempDir(), "absent.seed"),
		"an empty seed":  empty,
	} {
		dir := t.TempDir()
		if code := runResetAdmin(dir, "", seed); code != 2 {
			t.Errorf("%s: exit = %d, want 2", name, code)
		}
		if _, err := os.Lstat(filepath.Join(dir, metadb.FileName)); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("%s: the volume was opened: %v", name, err)
		}
	}
}

// captureOutput runs fn with the process's standard output and standard
// error redirected into pipes and returns what fn wrote to each. The
// subcommands print straight to os.Stdout and os.Stderr, which is what
// their callers read over SSH.
func captureOutput(t *testing.T, fn func()) (stdout, stderr string) {
	t.Helper()
	outR, outW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	errR, errW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	savedOut, savedErr := os.Stdout, os.Stderr
	os.Stdout, os.Stderr = outW, errW
	defer func() { os.Stdout, os.Stderr = savedOut, savedErr }()
	fn()
	outW.Close()
	errW.Close()
	o, err := io.ReadAll(outR)
	if err != nil {
		t.Fatal(err)
	}
	e, err := io.ReadAll(errR)
	if err != nil {
		t.Fatal(err)
	}
	outR.Close()
	errR.Close()
	return string(o), string(e)
}

func TestRunAdminsListsAdminsAndIsSilentWithoutADatabase(t *testing.T) {
	// A directory that holds no database answers nothing and exits 0: the
	// probe runs against boxes that have never had a server, and it must
	// leave nothing behind on one an install then abandons.
	empty := t.TempDir()
	exit := -1
	out, errOut := captureOutput(t, func() { exit = runAdmins(empty, nil) })
	if exit != 0 || out != "" || errOut != "" {
		t.Fatalf("empty dir: exit %d, stdout %q, stderr %q", exit, out, errOut)
	}
	if _, err := os.Stat(filepath.Join(empty, metadb.FileName)); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("the probe created a database: %v", err)
	}

	// One administrator beside an ordinary account: the admin alone.
	dir := t.TempDir()
	db, err := metadb.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.EnsureAdmin("dana", "pw"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := db.CreateUser("bob", "pw", metadb.RoleUser, metadb.Settings{}); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	out, errOut = captureOutput(t, func() { exit = runAdmins(dir, nil) })
	if exit != 0 || out != "dana\n" || errOut != "" {
		t.Fatalf("one admin: exit %d, stdout %q, stderr %q", exit, out, errOut)
	}

	// Two administrators: one name per line, sorted.
	db, err = metadb.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := db.CreateUser("carol", "pw", metadb.RoleAdmin, metadb.Settings{}); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	out, errOut = captureOutput(t, func() { exit = runAdmins(dir, nil) })
	if exit != 0 || out != "carol\ndana\n" || errOut != "" {
		t.Fatalf("two admins: exit %d, stdout %q, stderr %q", exit, out, errOut)
	}
}

// --standing adds whether each administrator can sign in: the DSM page's
// admin rescue labels the ones that cannot.
func TestRunAdminsStandingNamesAdminsThatCannotSignIn(t *testing.T) {
	dir := t.TempDir()
	db, err := metadb.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.EnsureAdmin("dana", "pw"); err != nil {
		t.Fatal(err)
	}
	yes, past := true, time.Now().Add(-time.Hour)
	for name, s := range map[string]metadb.Settings{
		"carol": {Disabled: &yes},
		"erin":  {AccountExpiresAt: &past},
		"frank": {Disabled: &yes, AccountExpiresAt: &past},
	} {
		if _, _, err := db.CreateUser(name, "pw", metadb.RoleAdmin, s); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, err := db.CreateUser("bob", "pw", metadb.RoleUser, metadb.Settings{}); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	exit := -1
	out, errOut := captureOutput(t, func() { exit = runAdmins(dir, []string{"--standing"}) })
	if want := "carol\tsuspended\ndana\tactive\nerin\texpired\nfrank\tsuspended\n"; exit != 0 || out != want || errOut != "" {
		t.Fatalf("exit %d, stdout %q, stderr %q", exit, out, errOut)
	}
	out, _ = captureOutput(t, func() { exit = runAdmins(dir, []string{"--nope"}) })
	if exit != 2 || out != "" {
		t.Fatalf("unknown flag: exit %d, stdout %q", exit, out)
	}
}

func TestRunReset2FADisablesAFactorAndReportsAlreadyOff(t *testing.T) {
	dir := t.TempDir()
	db, err := metadb.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.EnsureAdmin("dana", "pw"); err != nil {
		t.Fatal(err)
	}
	secret, err := db.StartTOTP("dana")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	otp, err := totp.Code(secret, totp.StepAt(now))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.ConfirmTOTP("dana", otp, now); err != nil {
		t.Fatal(err)
	}
	u, err := db.User("dana")
	if err != nil {
		t.Fatal(err)
	}
	if !u.TwoFactorEnabled() || u.RecoveryCodesLeft == 0 {
		t.Fatalf("the enrolment did not take: enabled=%v codes=%d", u.TwoFactorEnabled(), u.RecoveryCodesLeft)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	exit := -1
	out, errOut := captureOutput(t, func() { exit = runReset2FA(dir, "dana") })
	if exit != 0 || out != "RESET2FA-DONE\n" || errOut != "" {
		t.Fatalf("reset: exit %d, stdout %q, stderr %q", exit, out, errOut)
	}
	db, err = metadb.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if u, err = db.User("dana"); err != nil {
		t.Fatal(err)
	}
	if u.TwoFactorEnabled() || u.TOTPStored != "" || u.RecoveryCodesLeft != 0 {
		t.Fatalf("the factor survived: enabled=%v secret=%q codes=%d", u.TwoFactorEnabled(), u.TOTPStored, u.RecoveryCodesLeft)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	// A second run answers the marker the client maps onto "already off".
	out, errOut = captureOutput(t, func() { exit = runReset2FA(dir, "dana") })
	if exit != 0 || out != "RESET2FA-ALREADY-OFF\n" || errOut != "" {
		t.Fatalf("second run: exit %d, stdout %q, stderr %q", exit, out, errOut)
	}

	// An account the volume does not hold gets its own exit code, so the
	// client can name it rather than reporting a failure.
	out, errOut = captureOutput(t, func() { exit = runReset2FA(dir, "nobody") })
	if exit != 4 || out != "" {
		t.Fatalf("unknown account: exit %d, stdout %q", exit, out)
	}
	if !strings.Contains(errOut, "no account nobody") {
		t.Errorf("stderr does not name the account: %q", errOut)
	}

	// A missing or malformed account is refused before anything is opened.
	fresh := t.TempDir()
	for _, bad := range []string{"", "../x"} {
		out, errOut = captureOutput(t, func() { exit = runReset2FA(fresh, bad) })
		if exit != 2 || out != "" {
			t.Fatalf("account %q: exit %d, stdout %q", bad, exit, out)
		}
		if !strings.Contains(errOut, "usage") {
			t.Errorf("account %q: stderr does not carry the usage line: %q", bad, errOut)
		}
	}
	if _, err := os.Stat(filepath.Join(fresh, metadb.FileName)); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("a refused account opened a database: %v", err)
	}
}

func TestRunCheckDBAnswersOkAndFailsOnACorruptFile(t *testing.T) {
	exit := -1
	out, errOut := captureOutput(t, func() { exit = runCheck("checkdb", t.TempDir(), true) })
	if exit != 0 || out != "ok\n" || errOut != "" {
		t.Fatalf("fresh dir: exit %d, stdout %q, stderr %q", exit, out, errOut)
	}

	// A database whose pages are gone is what an operator suspecting the
	// volume runs this for.
	dir := t.TempDir()
	db, err := metadb.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, metadb.FileName), make([]byte, 4096), 0o644); err != nil {
		t.Fatal(err)
	}
	out, errOut = captureOutput(t, func() { exit = runCheck("checkdb", dir, true) })
	if exit != 1 || out != "" {
		t.Fatalf("corrupt file: exit %d, stdout %q", exit, out)
	}
	if errOut == "" {
		t.Error("a corrupt database was refused without a message")
	}
}

// checkdb's finding damage leaves the marker that makes the next start
// check the file rather than trust a clean close's record; a volume that
// passes leaves none.
func TestRunCheckDBLeavesACheckOwedOnDamage(t *testing.T) {
	dir := t.TempDir()
	db, err := metadb.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if recorded, err := db.CloseClean(nil); err != nil || !recorded {
		t.Fatalf("CloseClean = %v, %v", recorded, err)
	}
	owed := filepath.Join(dir, metadb.CheckOwedFile)
	exit := -1
	captureOutput(t, func() { exit = runCheck("checkdb", dir, true) })
	if _, err := os.Stat(owed); exit != 0 || !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("healthy volume: exit %d, %s: %v", exit, metadb.CheckOwedFile, err)
	}

	// The last page holds junk, kept at its modification time: the volume
	// opens, and only the integrity check sees the damage.
	path := filepath.Join(dir, metadb.FileName)
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	header := make([]byte, 100)
	if _, err := f.ReadAt(header, 0); err != nil {
		t.Fatal(err)
	}
	pageSize := int64(header[16])<<8 | int64(header[17])
	if pageSize == 1 {
		pageSize = 65536
	}
	if _, err := f.WriteAt(bytes.Repeat([]byte{0xFF}, int(pageSize)), fi.Size()-pageSize); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(path, fi.ModTime(), fi.ModTime()); err != nil {
		t.Fatal(err)
	}
	_, errOut := captureOutput(t, func() { exit = runCheck("checkdb", dir, true) })
	if exit != 1 || !strings.Contains(errOut, "integrity_check") {
		t.Fatalf("damaged volume: exit %d, stderr %q", exit, errOut)
	}
	if _, err := os.Stat(owed); err != nil {
		t.Fatalf("checkdb found damage and left no %s: %v", metadb.CheckOwedFile, err)
	}
}

func TestResolveBoot(t *testing.T) {
	env := lookupIn
	t.Run("overrides", func(t *testing.T) {
		bc, err := resolveBoot(env(map[string]string{
			"HYPERDROP_DOMAIN": "share.example.com", "HYPERDROP_IP": "203.0.113.7",
			"HYPERDROP_PLATFORM": "dsm7", "HYPERDROP_LIVE_SHARE_GRACE": "3s",
			"HYPERDROP_ABANDONED_UPLOAD_TTL": "45m"}))
		if err != nil {
			t.Fatal(err)
		}
		if bc.Platform != "dsm7" || bc.LiveShareGrace != 3*time.Second || bc.AbandonedWindow != 45*time.Minute {
			t.Fatalf("overrides = %q %v %v", bc.Platform, bc.LiveShareGrace, bc.AbandonedWindow)
		}
	})
	t.Run("a bad duration keeps the default", func(t *testing.T) {
		for _, v := range []string{"", "nonsense", "-1h", "0s"} {
			if d := positiveDuration(v); d != 0 {
				t.Errorf("positiveDuration(%q) = %v, want 0", v, d)
			}
		}
	})
	t.Run("defaults", func(t *testing.T) {
		bc, err := resolveBoot(env(map[string]string{
			"HYPERDROP_DOMAIN": "share.example.com", "HYPERDROP_IP": "203.0.113.7"}))
		if err != nil {
			t.Fatal(err)
		}
		if bc.HTTPAddr != ":80" || bc.HTTPSAddr != ":443" {
			t.Fatalf("default addrs = %q %q", bc.HTTPAddr, bc.HTTPSAddr)
		}
	})
	t.Run("alternate ports", func(t *testing.T) {
		bc, err := resolveBoot(env(map[string]string{
			"HYPERDROP_DOMAIN": "share.example.com", "HYPERDROP_IP": "203.0.113.7",
			"HYPERDROP_HTTP_ADDR": ":5080", "HYPERDROP_HTTPS_ADDR": ":5443"}))
		if err != nil {
			t.Fatal(err)
		}
		if bc.HTTPAddr != ":5080" || bc.HTTPSAddr != ":5443" {
			t.Fatalf("addrs = %q %q", bc.HTTPAddr, bc.HTTPSAddr)
		}
	})
	t.Run("behind NAT needs no IP", func(t *testing.T) {
		bc, err := resolveBoot(env(map[string]string{
			"HYPERDROP_DOMAIN": "share.example.com", "HYPERDROP_BEHIND_NAT": "1"}))
		if err != nil {
			t.Fatal(err)
		}
		if bc.PublicIP != "" || bc.Domain != "share.example.com" {
			t.Fatalf("bc = %+v", bc)
		}
	})
	t.Run("domain without IP and without NAT flag is refused", func(t *testing.T) {
		if _, err := resolveBoot(env(map[string]string{
			"HYPERDROP_DOMAIN": "share.example.com"})); err == nil {
			t.Fatal("want error")
		}
	})
	t.Run("no domain and no allow-private is refused", func(t *testing.T) {
		if _, err := resolveBoot(env(map[string]string{})); err == nil {
			t.Fatal("want error")
		}
	})
	t.Run("invalid domain is refused even behind NAT", func(t *testing.T) {
		if _, err := resolveBoot(env(map[string]string{
			"HYPERDROP_DOMAIN": "not a domain", "HYPERDROP_BEHIND_NAT": "1"})); err == nil {
			t.Fatal("want error")
		}
	})
	t.Run("the names service URL", func(t *testing.T) {
		for _, tc := range []struct {
			raw, want    string
			allowPrivate bool
		}{
			{"", ddns.DefaultBaseURL, false},
			{"https://names.example.com/", "https://names.example.com", false},
			{"https://names.example.com/base", "https://names.example.com/base", false},
			{"http://127.0.0.1:8090", "http://127.0.0.1:8090", false},
			{"http://localhost:8090", "http://localhost:8090", false},
			{"http://names.lan:8090", "http://names.lan:8090", true},
			{"http://names.example.com", "", false},
			{"ftp://names.example.com", "", false},
			{"https://user:pw@names.example.com", "", false},
			{"https://names.example.com/?a=b", "", false},
			{"names.example.com", "", false},
		} {
			m := map[string]string{"HYPERDROP_DOMAIN": "share.example.com", "HYPERDROP_IP": "203.0.113.7",
				"HYPERDROP_NAMES_URL": tc.raw}
			if tc.allowPrivate {
				m["HYPERDROP_ALLOW_PRIVATE"] = "1"
			}
			bc, err := resolveBoot(env(m))
			if tc.want == "" {
				if err == nil {
					t.Errorf("HYPERDROP_NAMES_URL=%q accepted as %q, want a refusal", tc.raw, bc.NamesURL)
				}
				continue
			}
			if err != nil || bc.NamesURL != tc.want {
				t.Errorf("HYPERDROP_NAMES_URL=%q = %q, %v; want %q", tc.raw, bc.NamesURL, err, tc.want)
			}
		}
	})
	t.Run("a private HYPERDROP_IP is refused with a domain", func(t *testing.T) {
		if _, err := resolveBoot(env(map[string]string{
			"HYPERDROP_DOMAIN": "share.example.com", "HYPERDROP_IP": "192.168.1.5"})); err == nil {
			t.Fatal("want error")
		}
	})
}

func TestCertSubjects(t *testing.T) {
	got := certSubjects("share.example.com", "203.0.113.7")
	want := []string{"share.example.com", "203.0.113.7"}
	if len(got) != 2 || got[0] != want[0] || got[1] != want[1] {
		t.Fatalf("got %v", got)
	}
	got = certSubjects("share.example.com", "")
	if len(got) != 1 {
		t.Fatalf("behind NAT: got %v, want the domain alone", got)
	}
}

func TestIsPublicIPv4Boundaries(t *testing.T) {
	for ip, want := range map[string]bool{
		"203.0.113.7":     true, // TEST-NET-3, which the check counts as public
		"8.8.8.8":         true,
		"100.63.255.255":  true,  // just below CGNAT
		"100.64.0.0":      false, // CGNAT start
		"100.127.255.255": false, // CGNAT end
		"100.128.0.0":     true,  // just above CGNAT
		"172.15.0.1":      true,  // below 172.16/12
		"172.16.0.1":      false,
		"172.31.255.255":  false,
		"172.32.0.1":      true, // above 172.16/12
		"0.0.0.0":         false,
		"0.1.2.3":         false, // 0/8 this-network
		"223.255.255.255": true,  // top of unicast space
		"240.0.0.1":       false, // class E reserved
		"255.255.255.255": false, // broadcast
	} {
		if got := isPublicIPv4(ip); got != want {
			t.Errorf("isPublicIPv4(%q) = %v, want %v", ip, got, want)
		}
	}
}

func TestAFreeNameSuppliesTheDomain(t *testing.T) {
	env := map[string]string{
		"HYPERDROP_DDNS_NAME":  "alice",
		"HYPERDROP_BEHIND_NAT": "1",
	}
	bc, err := resolveBoot(lookupIn(env))
	if err != nil {
		t.Fatalf("resolveBoot: %v", err)
	}
	if bc.DDNSName != "alice" {
		t.Errorf("DDNSName = %q, want alice", bc.DDNSName)
	}
	// Everything downstream reads Domain, so the free name has to supply it
	// rather than being a second source of truth beside it.
	if bc.Domain != "alice.hyperdrop.link" {
		t.Errorf("Domain = %q, want alice.hyperdrop.link", bc.Domain)
	}
}

// Two sources of truth for one domain is a configuration that cannot be
// obeyed, so it is refused rather than silently preferring one.
func TestAFreeNameAndADomainTogetherAreRefused(t *testing.T) {
	env := map[string]string{
		"HYPERDROP_DDNS_NAME":  "alice",
		"HYPERDROP_DOMAIN":     "share.example.com",
		"HYPERDROP_BEHIND_NAT": "1",
	}
	_, err := resolveBoot(lookupIn(env))
	if err == nil {
		t.Fatal("a name and a domain together were accepted")
	}
	if !strings.Contains(err.Error(), "HYPERDROP_DDNS_NAME") {
		t.Errorf("error does not name the conflicting variable: %v", err)
	}
}

func TestAMalformedFreeNameIsRefusedAtBoot(t *testing.T) {
	for _, name := range []string{"bob", "Alice", "al_ice", "-alice", "alice-", "al--ice",
		"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"} {
		env := map[string]string{"HYPERDROP_DDNS_NAME": name, "HYPERDROP_BEHIND_NAT": "1"}
		if _, err := resolveBoot(lookupIn(env)); err == nil {
			t.Errorf("name %q was accepted", name)
		}
	}
}

func TestNoFreeNameLeavesTheDomainAlone(t *testing.T) {
	env := map[string]string{"HYPERDROP_DOMAIN": "share.example.com", "HYPERDROP_BEHIND_NAT": "1"}
	bc, err := resolveBoot(lookupIn(env))
	if err != nil {
		t.Fatalf("resolveBoot: %v", err)
	}
	if bc.DDNSName != "" || bc.Domain != "share.example.com" {
		t.Fatalf("got DDNSName=%q Domain=%q", bc.DDNSName, bc.Domain)
	}
}

// A free name with no IP and no HYPERDROP_BEHIND_NAT is refused for needing
// HYPERDROP_IP, and the error must name the variable the operator actually
// set rather than the HYPERDROP_DOMAIN they never touched.
func TestAFreeNameNeedingIPNamesItselfNotDomain(t *testing.T) {
	env := map[string]string{"HYPERDROP_DDNS_NAME": "alice"}
	_, err := resolveBoot(lookupIn(env))
	if err == nil {
		t.Fatal("want error")
	}
	if !strings.Contains(err.Error(), "HYPERDROP_DDNS_NAME=alice") {
		t.Errorf("error does not name HYPERDROP_DDNS_NAME: %v", err)
	}
	if strings.Contains(err.Error(), "HYPERDROP_DOMAIN=") {
		t.Errorf("error names HYPERDROP_DOMAIN, which this operator never set: %v", err)
	}
}

// checkschema refuses a volume stamped by an older major version: the
// provisioner stops an update there instead of starting a server that cannot
// open the data.
func TestRunCheckSchemaRefusesAnOlderMajorVolume(t *testing.T) {
	dir := t.TempDir()
	db, err := metadb.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	db.Close()
	raw, err := sql.Open("sqlite", filepath.Join(dir, metadb.FileName))
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	if _, err := raw.Exec(`PRAGMA user_version = 6`); err != nil {
		t.Fatal(err)
	}
	if code := runCheck("checkschema", dir, false); code == 0 {
		t.Fatal("checkschema accepted a stamp-6 volume")
	}
}

func TestTheHTTPSListenerRefusesTLSBelow12(t *testing.T) {
	cfg := httpsTLSConfig(&tls.Config{NextProtos: []string{"acme-tls/1"}}, nil)
	if cfg.MinVersion != tls.VersionTLS12 {
		t.Fatalf("MinVersion = %#x, want TLS 1.2", cfg.MinVersion)
	}
	if want := []string{"h2", "http/1.1", "acme-tls/1"}; !slices.Equal(cfg.NextProtos, want) {
		t.Fatalf("NextProtos = %v, want %v", cfg.NextProtos, want)
	}
}

// The HTTPS listener keeps Go's default key exchange groups, which put the
// hybrid post-quantum X25519MLKEM768 first: a client that offers it gets it.
func TestTheHTTPSListenerAgreesHybridPostQuantumKeyExchange(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		DNSNames:     []string{"pq.example.com"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	leaf := &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}

	cache := certmagic.NewCache(certmagic.CacheOptions{
		GetConfigForCert: func(certmagic.Certificate) (*certmagic.Config, error) { return &certmagic.Config{}, nil },
	})
	defer cache.Stop()
	serverConfig := httpsTLSConfig(certmagic.New(cache, certmagic.Config{}).TLSConfig(),
		func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return leaf, nil })

	clientConn, serverConn := net.Pipe()
	defer clientConn.Close()
	defer serverConn.Close()
	serverDone := make(chan error, 1)
	go func() { serverDone <- tls.Server(serverConn, serverConfig).Handshake() }()
	client := tls.Client(clientConn, &tls.Config{ServerName: "pq.example.com", InsecureSkipVerify: true})
	if err := client.Handshake(); err != nil {
		t.Fatalf("client handshake: %v", err)
	}
	if err := <-serverDone; err != nil {
		t.Fatalf("server handshake: %v", err)
	}
	if got := client.ConnectionState().CurveID; got != tls.X25519MLKEM768 {
		t.Fatalf("key exchange group = %v, want X25519MLKEM768", got)
	}
}

// Port 80 sends a request to the domain the server holds when it arrives: a domain set at
// runtime replaces the boot domain as the target, its own two names keep
// their host in any spelling with a permanent redirect, the old address goes
// to the current origin of the same kind, and nothing else is ever a target.
// Every redirect from a host that is not current is temporary and not
// stored.
func TestPort80RedirectsToTheCurrentDomain(t *testing.T) {
	dir := t.TempDir()
	dom, err := domain.Load(filepath.Join(dir, "domain"), "203.0.113.7")
	if err != nil {
		t.Fatal(err)
	}
	fwd, err := forward.Load(filepath.Join(dir, "forwards"))
	if err != nil {
		t.Fatal(err)
	}
	pending := false
	h := redirectToHTTPS(dom, fwd, "boot.example.com", func(w http.ResponseWriter, _ *http.Request, domain string) bool {
		if domain != dom.Current() && dom.Current() != "" {
			t.Errorf("the page is asked about %q, and the domain is %q", domain, dom.Current())
		}
		if pending {
			w.WriteHeader(http.StatusServiceUnavailable)
		}
		return pending
	})
	redirect := func(host string, permanent bool) string {
		t.Helper()
		r := httptest.NewRequest("GET", "/share/abc?x=1", nil)
		r.Host = host
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		wantCode, wantCache := http.StatusTemporaryRedirect, "no-store"
		if permanent {
			wantCode, wantCache = http.StatusPermanentRedirect, ""
		}
		if w.Code != wantCode || w.Header().Get("Cache-Control") != wantCache {
			t.Fatalf("Host %q: status %d, Cache-Control %q; want %d, %q", host, w.Code, w.Header().Get("Cache-Control"), wantCode, wantCache)
		}
		return w.Header().Get("Location")
	}
	if got := redirect("203.0.113.7", false); got != "https://boot.example.com/share/abc?x=1" {
		t.Fatalf("no current domain: %q, want the boot domain", got)
	}
	if err := dom.Adopt("new.example.com"); err != nil {
		t.Fatal(err)
	}
	if err := fwd.Put(forward.Entry{Domain: "old.example.com", Kind: forward.KindOwn}); err != nil {
		t.Fatal(err)
	}
	for host, want := range map[string]string{
		"203.0.113.7":              "https://new.example.com/share/abc?x=1",
		"203.0.113.7:80":           "https://new.example.com/share/abc?x=1",
		"boot.example.com":         "https://new.example.com/share/abc?x=1",
		"evil.example":             "https://new.example.com/share/abc?x=1",
		"files.boot.example.com":   "https://new.example.com/share/abc?x=1",
		"old.example.com":          "https://new.example.com/share/abc?x=1",
		"OLD.example.com.:80":      "https://new.example.com/share/abc?x=1",
		"files.old.example.com":    "https://files.new.example.com/share/abc?x=1",
		"Files.Old.Example.com:80": "https://files.new.example.com/share/abc?x=1",
	} {
		if got := redirect(host, false); got != want {
			t.Errorf("Host %q: %q, want %q", host, got, want)
		}
	}
	for host, want := range map[string]string{
		"new.example.com":          "https://new.example.com/share/abc?x=1",
		"New.Example.COM.":         "https://new.example.com/share/abc?x=1",
		"files.new.example.com":    "https://files.new.example.com/share/abc?x=1",
		"FILES.new.example.com:80": "https://files.new.example.com/share/abc?x=1",
	} {
		if got := redirect(host, true); got != want {
			t.Errorf("Host %q: %q, want %q", host, got, want)
		}
	}
	// A free name that is not connected yet resolves nowhere: another host
	// gets its page, and the name's own hosts still go to https.
	pending = true
	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/app/", nil)
	r.Host = "203.0.113.7"
	h.ServeHTTP(w, r)
	if w.Code != http.StatusServiceUnavailable || w.Header().Get("Location") != "" {
		t.Errorf("a pending address: status %d, Location %q", w.Code, w.Header().Get("Location"))
	}
	if got := redirect("new.example.com", true); got != "https://new.example.com/share/abc?x=1" {
		t.Errorf("the pending name itself: %q", got)
	}
}

// Port 80 asks the real server: the page while the free name is claimed, and
// the redirect once it is published.
func TestPort80ShowsThePageOfAPendingFreeName(t *testing.T) {
	approved := false
	names := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path != "/v1/claim":
			_, _ = w.Write([]byte(`{"name":"alice","ip":"203.0.113.7","state":"active"}`))
		case approved:
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"name":"alice"}`))
		default:
			w.WriteHeader(http.StatusPreconditionRequired)
			_, _ = fmt.Fprintf(w, `{"code":"account-required","approvalURL":"https://gethyperdrop.com/account/#code=test","challenge":"nonce","expiresAt":%d}`, time.Now().Add(10*time.Minute).Unix())
		}
	}))
	t.Cleanup(names.Close)
	dir := t.TempDir()
	db, store := openTestVolume(t, dir)
	t.Cleanup(func() { _ = db.Close() })
	dom, err := domain.Load(filepath.Join(dir, "domain"), "203.0.113.7")
	if err != nil {
		t.Fatal(err)
	}
	fwd, err := forward.Load(filepath.Join(dir, "forwards"))
	if err != nil {
		t.Fatal(err)
	}
	dstore, err := ddns.Load(filepath.Join(dir, "ddns"))
	if err != nil {
		t.Fatal(err)
	}
	upd := ddns.NewUpdater(dstore, &ddns.Client{BaseURL: names.URL}, func(context.Context) (string, bool) { return "", false })
	_ = upd.Take(context.Background(), "alice", "1111111111111111")
	if err := dom.Adopt("alice.hyperdrop.link"); err != nil {
		t.Fatal(err)
	}
	mux := api.NewServer(api.Backend{DB: db, FS: store}, version, dom, upd, api.Deployment{DataDir: dir})
	t.Cleanup(mux.Drain)
	h := redirectToHTTPS(dom, fwd, "", mux.ServeAddressPending)
	open := func() *httptest.ResponseRecorder {
		r := httptest.NewRequest("GET", "/app/", nil)
		r.Host = "203.0.113.7"
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	if w := open(); w.Code != http.StatusServiceUnavailable || !strings.Contains(w.Body.String(), "the approval link is in its log") {
		t.Errorf("before the approval: status %d, Location %q", w.Code, w.Header().Get("Location"))
	}
	approved = true
	if err := upd.Choose(context.Background(), "alice", "1111111111111111"); err != nil {
		t.Fatal(err)
	}
	if w := open(); w.Code != http.StatusTemporaryRedirect || w.Header().Get("Location") != "https://alice.hyperdrop.link/app/" {
		t.Errorf("after the approval: status %d, Location %q", w.Code, w.Header().Get("Location"))
	}
}

// A names service that never answers holds the boot for the limit at most,
// and the claim it cut short stays pending for the update loop to finish.
func TestTheBootClaimIsBounded(t *testing.T) {
	release := make(chan struct{})
	names := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}))
	defer names.Close()
	defer close(release)
	store, err := ddns.Load(filepath.Join(t.TempDir(), "ddns"))
	if err != nil {
		t.Fatal(err)
	}
	client := &ddns.Client{BaseURL: names.URL}
	updater := ddns.NewUpdater(store, client, func(context.Context) (string, bool) { return "", false })
	start := time.Now()
	err = bootTake(context.Background(), updater, "alice", "server-id", 200*time.Millisecond)
	if err == nil {
		t.Fatal("a claim the names service never answered succeeded")
	}
	if took := time.Since(start); took > 5*time.Second {
		t.Fatalf("the boot claim took %v, want about the 200 ms limit", took)
	}
	if st := store.Snapshot(); !st.Pending || st.Name != "alice" {
		t.Fatalf("state after the cut-short claim = %+v, want alice pending", st)
	}
}

// A new volume records its install's automatic-update choice with its first
// administrator; a volume that already has one keeps its switch, so a box
// installed before the choice existed keeps updating itself.
func TestOnlyANewVolumeRecordsTheAutomaticUpdateChoice(t *testing.T) {
	t.Setenv("HYPERDROP_ADMIN_USER", "owner")
	for _, on := range []bool{false, true} {
		t.Setenv("HYPERDROP_ADMIN_PASSWORD", "pw")
		db, err := metadb.Open(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		if _, err := seedAdmin(db, on, false); err != nil {
			t.Fatal(err)
		}
		if got, err := selfupdate.AutoIn(db); err != nil || got != on {
			t.Errorf("a new volume installed with %v: automatic updates %v, %v", on, got, err)
		}
		db.Close()
	}
	db, err := metadb.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.EnsureAdmin("owner", "pw"); err != nil {
		t.Fatal(err)
	}
	if _, err := seedAdmin(db, false, false); err != nil {
		t.Fatal(err)
	}
	if got, err := selfupdate.AutoIn(db); err != nil || !got {
		t.Errorf("a volume that already had an administrator: automatic updates %v, %v; want on", got, err)
	}
}

// A new volume booted as main boots it starts with automatic updates on when
// its install chose nothing and off when it chose 0; a volume that already
// stored off keeps it whatever a later boot's environment says.
func TestANewVolumeStartsWithAutomaticUpdatesOnUnlessItsInstallChoseOff(t *testing.T) {
	t.Setenv("HYPERDROP_ADMIN_USER", "owner")
	boot := func(dir string, env map[string]string) {
		t.Helper()
		// The bootstrap unsets the password once it has read it.
		t.Setenv("HYPERDROP_ADMIN_PASSWORD", "pw")
		env["HYPERDROP_ALLOW_PRIVATE"] = "1"
		bc, err := resolveBoot(func(k string) (string, bool) { v, ok := env[k]; return v, ok })
		if err != nil {
			t.Fatal(err)
		}
		bc.DataDir = dir
		vol, _, l := openServingVolume(bc)
		l.Close()
		if err := vol.DB.Close(); err != nil {
			t.Fatal(err)
		}
	}
	auto := func(dir string) bool {
		t.Helper()
		db, err := metadb.Open(dir)
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		on, err := selfupdate.AutoIn(db)
		if err != nil {
			t.Fatal(err)
		}
		return on
	}
	unset := t.TempDir()
	boot(unset, map[string]string{})
	if !auto(unset) {
		t.Fatal("a new volume whose install chose nothing started with automatic updates off")
	}
	off := t.TempDir()
	boot(off, map[string]string{"HYPERDROP_AUTO_UPDATE": "0"})
	if auto(off) {
		t.Fatal("a new volume installed with HYPERDROP_AUTO_UPDATE=0 started with automatic updates on")
	}
	boot(off, map[string]string{})
	if auto(off) {
		t.Fatal("a later boot with HYPERDROP_AUTO_UPDATE unset turned on a volume's stored off")
	}
}

// auto-update prints the switch, turns it on or off, and never creates a
// database.
func TestRunAutoUpdateReadsAndTurnsTheSwitch(t *testing.T) {
	was := official
	official = "true"
	t.Cleanup(func() { official = was })
	empty := t.TempDir()
	exit := -1
	_, errOut := captureOutput(t, func() { exit = runAutoUpdate(empty, nil) })
	if exit != 1 || !strings.Contains(errOut, "no HyperDrop database") {
		t.Fatalf("no database: exit %d, stderr %q", exit, errOut)
	}
	if _, err := os.Stat(filepath.Join(empty, metadb.FileName)); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("the command created a database: %v", err)
	}
	dir := t.TempDir()
	db, err := metadb.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.EnsureAdmin("owner", "pw"); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	for _, step := range []struct {
		args []string
		want string
	}{{nil, "on\n"}, {[]string{"off"}, "off\n"}, {nil, "off\n"}, {[]string{"on"}, "on\n"}, {nil, "on\n"}} {
		out, errOut := captureOutput(t, func() { exit = runAutoUpdate(dir, step.args) })
		if exit != 0 || out != step.want || errOut != "" {
			t.Fatalf("%v: exit %d, stdout %q, stderr %q; want %q", step.args, exit, out, errOut, step.want)
		}
	}
	for _, args := range [][]string{{"yes"}, {"on", "off"}} {
		_, errOut := captureOutput(t, func() { exit = runAutoUpdate(dir, args) })
		if exit != 2 || !strings.Contains(errOut, "usage") {
			t.Errorf("%v: exit %d, stderr %q", args, exit, errOut)
		}
	}

	// A build that is not official says why and turns nothing.
	official = ""
	out, _ := captureOutput(t, func() { exit = runAutoUpdate(dir, nil) })
	if exit != 0 || out != "on\nunavailable: "+notOfficialUpdates+"\n" {
		t.Fatalf("not official: exit %d, stdout %q", exit, out)
	}
	_, errOut = captureOutput(t, func() { exit = runAutoUpdate(dir, []string{"off"}) })
	if exit != 3 || !strings.Contains(errOut, "not an official") {
		t.Fatalf("not official, off: exit %d, stderr %q", exit, errOut)
	}
	if out, _ := captureOutput(t, func() { exit = runAutoUpdate(dir, nil) }); !strings.HasPrefix(out, "on\n") {
		t.Fatalf("a refused switch changed the volume: %q", out)
	}
}

// The first admin is seeded from the environment once, and the password
// leaves the environment with it.
func TestSeedingTheAdminDropsThePasswordFromTheEnvironment(t *testing.T) {
	db, err := metadb.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	t.Setenv("HYPERDROP_ADMIN_USER", "owner")
	t.Setenv("HYPERDROP_ADMIN_PASSWORD", `a\b"c `)
	if _, err := seedAdmin(db, true, false); err != nil {
		t.Fatal(err)
	}
	if v, set := os.LookupEnv("HYPERDROP_ADMIN_PASSWORD"); set {
		t.Fatalf("HYPERDROP_ADMIN_PASSWORD is still %q", v)
	}
	if names, err := db.AdminNames(); err != nil || len(names) != 1 || names[0] != "owner" {
		t.Fatalf("admins = %v, %v", names, err)
	}
}

// A seed file is the password the first boot reads and then removes, so the
// password never enters the server's environment; a seed meeting a volume
// that already has an administrator changes nothing and is removed too.
func TestTheAdminSeedFileIsReadOnceAndRemoved(t *testing.T) {
	dir := t.TempDir()
	db, err := metadb.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	seed := filepath.Join(dir, "admin-password.seed")
	if err := os.WriteFile(seed, []byte(`p a\ss"`), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HYPERDROP_ADMIN_USER", "owner")
	t.Setenv("HYPERDROP_ADMIN_PASSWORD", "")
	t.Setenv("HYPERDROP_ADMIN_PASSWORD_FILE", seed)
	if _, err := seedAdmin(db, true, false); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(seed); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("the seed is still on disk: %v", err)
	}
	if _, err := db.Authenticate("owner", `p a\ss"`); err != nil {
		t.Fatalf("the seeded password does not sign in: %v", err)
	}
	// A reinstall over kept data: the new seed is ignored and removed.
	if err := os.WriteFile(seed, []byte("another"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := seedAdmin(db, true, false); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(seed); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("the ignored seed is still on disk: %v", err)
	}
	if _, err := db.Authenticate("owner", "another"); err == nil {
		t.Fatal("a seed over an existing administrator changed the password")
	}
	// No seed file at all: the password comes from the environment.
	if _, err := seedAdmin(db, true, false); err != nil {
		t.Fatalf("no seed file: %v", err)
	}
}

// A seed the server cannot read stops no boot of a volume that already has
// an administrator, which never needs it: the boot goes on and removes it.
// The first boot of an empty volume, whose admin it would create, refuses
// with the reason.
func TestAnUnreadableSeedStopsOnlyTheFirstBoot(t *testing.T) {
	dir := t.TempDir()
	db, err := metadb.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	seed := filepath.Join(dir, "admin-password.seed")
	if err := os.Mkdir(seed, 0o700); err != nil { // a directory reads as an error
		t.Fatal(err)
	}
	t.Setenv("HYPERDROP_ADMIN_USER", "owner")
	t.Setenv("HYPERDROP_ADMIN_PASSWORD", "from-the-environment")
	t.Setenv("HYPERDROP_ADMIN_PASSWORD_FILE", seed)
	if _, err := seedAdmin(db, true, false); err == nil || !strings.Contains(err.Error(), "admin password seed") {
		t.Fatalf("the first boot with an unreadable seed: %v, want the seed named", err)
	}
	if names, _ := db.AdminNames(); len(names) != 0 {
		t.Fatalf("an admin was created around the seed: %v", names)
	}
	if err := db.EnsureAdmin("owner", "kept-password"); err != nil {
		t.Fatal(err)
	}
	if _, err := seedAdmin(db, true, false); err != nil {
		t.Fatalf("a boot with an administrator stopped on the seed: %v", err)
	}
	if _, err := os.Stat(seed); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("the ignored seed is still on disk: %v", err)
	}
}

// totpVolumeShapes are the two volumes a release before this one may have
// left: the frozen older release's own, with the totp_pending column, and
// the shape the releases before it left, without it.
var totpVolumeShapes = []struct {
	name        string
	withPending bool
}{
	{"with totp_pending", true},
	{"without totp_pending", false},
}

// enrolInOlderRelease creates a volume with the older release's metadb
// (olderrelease.Version) holding the admin dana with a confirmed second
// factor. With withPending false the totp_pending column is dropped
// afterwards, leaving the shape the releases before it wrote.
func enrolInOlderRelease(t *testing.T, dir string, withPending bool) {
	t.Helper()
	prev, err := olderrelease.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := prev.EnsureAdmin("dana", "pw"); err != nil {
		t.Fatal(err)
	}
	secret, err := prev.StartTOTP("dana")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	otp, err := totp.Code(secret, totp.StepAt(now))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := prev.ConfirmTOTP("dana", otp, now); err != nil {
		t.Fatal(err)
	}
	if err := prev.Close(); err != nil {
		t.Fatal(err)
	}
	var has int
	db, err := sql.Open("sqlite", filepath.Join(dir, metadb.FileName))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if !withPending {
		if _, err := db.Exec(`ALTER TABLE users DROP COLUMN totp_pending`); err != nil {
			t.Fatal(err)
		}
	}
	want := 0
	if withPending {
		want = 1
	}
	if err := db.QueryRow(`SELECT count(*) FROM pragma_table_info('users') WHERE name = 'totp_pending'`).Scan(&has); err != nil || has != want {
		t.Fatalf("server %s's volume has totp_pending: %d, want %d, %v", olderrelease.Version, has, want, err)
	}
}

// wantFactorCleared fails unless dana's factor and recovery codes are
// gone, read through the older release's metadb so the volume is not altered.
func wantFactorCleared(t *testing.T, dir string) {
	t.Helper()
	prev, err := olderrelease.OpenAsIs(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer prev.Close()
	u, err := prev.User("dana")
	if err != nil {
		t.Fatal(err)
	}
	if u.TwoFactorEnabled() || u.TOTPStored != "" || u.RecoveryCodesLeft != 0 {
		t.Fatalf("the factor survived: enabled=%v secret=%q codes=%d", u.TwoFactorEnabled(), u.TOTPStored, u.RecoveryCodesLeft)
	}
}

// reset2fa is the operator's last way back in, so it clears a factor on a
// volume the older release made, which lacks every column this tree
// added since, and on one older still, which also lacks totp_pending.
func TestReset2FAClearsAFactorOnAnOlderReleaseVolume(t *testing.T) {
	for _, shape := range totpVolumeShapes {
		t.Run(shape.name, func(t *testing.T) {
			dir := t.TempDir()
			enrolInOlderRelease(t, dir, shape.withPending)
			exit := -1
			out, errOut := captureOutput(t, func() { exit = runReset2FA(dir, "dana") })
			if exit != 0 || out != "RESET2FA-DONE\n" || errOut != "" {
				t.Fatalf("reset: exit %d, stdout %q, stderr %q", exit, out, errOut)
			}
			wantFactorCleared(t, dir)
		})
	}
}

// DisableTOTP on a volume opened as is clears the factor whether or not
// the volume has the totp_pending column.
func TestDisableTOTPOnAnOlderReleaseVolumeOpenedAsIs(t *testing.T) {
	for _, shape := range totpVolumeShapes {
		t.Run(shape.name, func(t *testing.T) {
			dir := t.TempDir()
			enrolInOlderRelease(t, dir, shape.withPending)
			db, err := metadb.OpenAsIs(dir)
			if err != nil {
				t.Fatal(err)
			}
			if err := db.DisableTOTP("dana"); err != nil {
				t.Fatalf("DisableTOTP: %v", err)
			}
			if err := db.Close(); err != nil {
				t.Fatal(err)
			}
			wantFactorCleared(t, dir)
		})
	}
}

// enrolTOTP confirms a second factor for name on db.
func enrolTOTP(t *testing.T, db *metadb.DB, name string) {
	t.Helper()
	secret, err := db.StartTOTP(name)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	otp, err := totp.Code(secret, totp.StepAt(now))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.ConfirmTOTP(name, otp, now); err != nil {
		t.Fatal(err)
	}
}

// accounts lists every account, administrators and users alike, with what
// a rescue needs to show before anything is chosen: role, whether it can
// sign in and whether a second factor is on. Like admins it is silent on a
// directory with no database and leaves none behind.
func TestRunAccountsListsEveryAccount(t *testing.T) {
	empty := t.TempDir()
	exit := -1
	out, errOut := captureOutput(t, func() { exit = runAccounts(empty, nil) })
	if exit != 0 || out != "" || errOut != "" {
		t.Fatalf("empty dir: exit %d, stdout %q, stderr %q", exit, out, errOut)
	}
	if _, err := os.Stat(filepath.Join(empty, metadb.FileName)); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("accounts created a database: %v", err)
	}

	dir := t.TempDir()
	db, err := metadb.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.EnsureAdmin("dana", "pw"); err != nil {
		t.Fatal(err)
	}
	enrolTOTP(t, db, "dana")
	yes, past := true, time.Now().Add(-time.Hour)
	for name, s := range map[string]metadb.Settings{
		"bob":   {},
		"carol": {Disabled: &yes},
		"erin":  {AccountExpiresAt: &past},
	} {
		if _, _, err := db.CreateUser(name, "pw", metadb.RoleUser, s); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	out, errOut = captureOutput(t, func() { exit = runAccounts(dir, nil) })
	want := "bob\tuser\tactive\toff\ncarol\tuser\tsuspended\toff\ndana\tadmin\tactive\ton\nerin\tuser\texpired\toff\n"
	if exit != 0 || out != want || errOut != "" {
		t.Fatalf("exit %d, stdout %q, stderr %q", exit, out, errOut)
	}
	out, _ = captureOutput(t, func() { exit = runAccounts(dir, []string{"--standing"}) })
	if exit != 2 || out != "" {
		t.Fatalf("an argument: exit %d, stdout %q", exit, out)
	}
}

// writeSeed writes password into a fresh seed file and answers its path.
func writeSeed(t *testing.T, password string) string {
	t.Helper()
	seed := filepath.Join(t.TempDir(), "password.seed")
	if err := os.WriteFile(seed, []byte(password), 0o600); err != nil {
		t.Fatal(err)
	}
	return seed
}

// wantSeedGone fails while the seed is still on disk: the password must not
// outlive the command, whatever its outcome.
func wantSeedGone(t *testing.T, seed string) {
	t.Helper()
	if _, err := os.Lstat(seed); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("the seed is still on disk: %v", err)
	}
}

// setpassword sets an ordinary account's password, removes the seed and
// signs the account out everywhere: its device tokens and its live device
// links go with the old password.
func TestRunSetPasswordSetsAnyAccountsPasswordAndSignsItOut(t *testing.T) {
	dir := t.TempDir()
	db, err := metadb.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.EnsureAdmin("dana", "first-password"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := db.CreateUser("bob", "first-password", metadb.RoleUser, metadb.Settings{}); err != nil {
		t.Fatal(err)
	}
	raw, err := db.MintToken("bob", "laptop")
	if err != nil {
		t.Fatal(err)
	}
	u, err := db.User("bob")
	if err != nil || len(u.Tokens) != 1 {
		t.Fatalf("bob's tokens: %v %v", u.Tokens, err)
	}
	if _, _, err := db.MintDeviceLink("bob", u.Tokens[0].ID, "mark", true, time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	seed := writeSeed(t, "a-new-password")
	exit := -1
	out, errOut := captureOutput(t, func() { exit = runSetPassword(dir, []string{"bob"}, seed) })
	if exit != 0 || out != "SETPASSWORD-DONE\n" || errOut != "" {
		t.Fatalf("exit %d, stdout %q, stderr %q", exit, out, errOut)
	}
	wantSeedGone(t, seed)

	db, err = metadb.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Authenticate("bob", "a-new-password"); err != nil {
		t.Fatalf("the new password does not sign in: %v", err)
	}
	if _, err := db.Authenticate("bob", "first-password"); err == nil {
		t.Fatal("the replaced password still signs in")
	}
	if _, err := db.UserByToken(raw, metadb.ClientInfo{}); err == nil {
		t.Fatal("bob's device token survived the new password")
	}
	if _, err := db.Authenticate("dana", "first-password"); err != nil {
		t.Fatalf("another account's password changed: %v", err)
	}
	sqlDB, err := sql.Open("sqlite", filepath.Join(dir, metadb.FileName))
	if err != nil {
		t.Fatal(err)
	}
	defer sqlDB.Close()
	var links int
	if err := sqlDB.QueryRow(`SELECT count(*) FROM device_links WHERE username = 'bob'`).Scan(&links); err != nil || links != 0 {
		t.Fatalf("bob's live device links: %d, %v", links, err)
	}
}

// setpassword never creates an account: a name the volume does not hold
// exits 4 and leaves the accounts as they were.
func TestRunSetPasswordNeverCreatesAnAccount(t *testing.T) {
	dir := t.TempDir()
	db, err := metadb.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.EnsureAdmin("dana", "pw"); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	seed := writeSeed(t, "a-new-password")
	exit := -1
	out, errOut := captureOutput(t, func() { exit = runSetPassword(dir, []string{"mallory"}, seed) })
	if exit != 4 || out != "" || !strings.Contains(errOut, "no account mallory") {
		t.Fatalf("exit %d, stdout %q, stderr %q", exit, out, errOut)
	}
	wantSeedGone(t, seed)
	db, err = metadb.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.User("mallory"); !errors.Is(err, metadb.ErrUserNotFound) {
		t.Fatalf("mallory: %v, want ErrUserNotFound", err)
	}
}

// A password the server's own rule refuses exits 5 with the API's code on
// stderr, changes nothing and still removes the seed.
func TestRunSetPasswordRefusesWhatTheServerRefuses(t *testing.T) {
	dir := t.TempDir()
	db, err := metadb.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := db.CreateUser("bob", "first-password", metadb.RoleUser, metadb.Settings{}); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	for code, password := range map[string]string{
		"password-too-short": "x7q",
		"password-too-long":  strings.Repeat("x", metadb.MaxPasswordBytes+1),
		"password-common":    "password1",
	} {
		seed := writeSeed(t, password)
		exit := -1
		out, errOut := captureOutput(t, func() { exit = runSetPassword(dir, []string{"bob"}, seed) })
		if exit != 5 || out != "" || !strings.Contains(errOut, code) {
			t.Errorf("%s: exit %d, stdout %q, stderr %q", code, exit, out, errOut)
		}
		if strings.Contains(errOut, password) {
			t.Errorf("%s: stderr quotes the password: %q", code, errOut)
		}
		wantSeedGone(t, seed)
	}
	db, err = metadb.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Authenticate("bob", "first-password"); err != nil {
		t.Fatalf("a refused password changed bob's: %v", err)
	}
}

// No seed named, a missing seed and a bad account name exit 2; the seed a
// bad name came with is still removed.
func TestRunSetPasswordUsage(t *testing.T) {
	dir := t.TempDir()
	for name, seed := range map[string]string{
		"no seed named":  "",
		"a missing seed": filepath.Join(t.TempDir(), "absent.seed"),
	} {
		exit := -1
		captureOutput(t, func() { exit = runSetPassword(dir, []string{"bob"}, seed) })
		if exit != 2 {
			t.Errorf("%s: exit = %d, want 2", name, exit)
		}
	}
	for name, args := range map[string][]string{
		"no account":   nil,
		"a bad name":   {"Bob Smith"},
		"two accounts": {"bob", "carol"},
	} {
		seed := writeSeed(t, "a-new-password")
		exit := -1
		captureOutput(t, func() { exit = runSetPassword(dir, args, seed) })
		if exit != 2 {
			t.Errorf("%s: exit = %d, want 2", name, exit)
		}
		wantSeedGone(t, seed)
	}
	if _, err := os.Lstat(filepath.Join(dir, metadb.FileName)); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("a refused run created a database: %v", err)
	}
}

// accounts and setpassword run on a volume the older release made, the
// one a rescue meets on a box that rolled back, and leave it readable by
// that release.
func TestAccountsAndSetPasswordOnAnOlderReleaseVolume(t *testing.T) {
	for _, shape := range totpVolumeShapes {
		t.Run(shape.name, func(t *testing.T) {
			dir := t.TempDir()
			enrolInOlderRelease(t, dir, shape.withPending)
			prev, err := olderrelease.Open(dir)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := prev.CreateUser("bob", "first-password", olderrelease.RoleUser, olderrelease.Settings{}); err != nil {
				t.Fatal(err)
			}
			if err := prev.Close(); err != nil {
				t.Fatal(err)
			}
			exit := -1
			out, errOut := captureOutput(t, func() { exit = runAccounts(dir, nil) })
			if want := "bob\tuser\tactive\toff\ndana\tadmin\tactive\ton\n"; exit != 0 || out != want || errOut != "" {
				t.Fatalf("accounts: exit %d, stdout %q, stderr %q", exit, out, errOut)
			}
			seed := writeSeed(t, "a-new-password")
			out, errOut = captureOutput(t, func() { exit = runSetPassword(dir, []string{"bob"}, seed) })
			if exit != 0 || out != "SETPASSWORD-DONE\n" || errOut != "" {
				t.Fatalf("setpassword: exit %d, stdout %q, stderr %q", exit, out, errOut)
			}
			prev, err = olderrelease.OpenAsIs(dir)
			if err != nil {
				t.Fatal(err)
			}
			defer prev.Close()
			if _, err := prev.Authenticate("bob", "a-new-password"); err != nil {
				t.Fatalf("the older release does not take the new password: %v", err)
			}
		})
	}
}

// An argument the binary does not know exits 2 and never serves, so a
// client asking for a subcommand never opens the volume in serving mode;
// no argument at all serves.
func TestAnUnknownCommandExitsInsteadOfServing(t *testing.T) {
	dir := t.TempDir()
	exit, serve := -1, true
	_, errOut := captureOutput(t, func() { exit, serve = operatorCommand(dir, []string{"no-such-command"}) })
	if serve || exit != 2 || !strings.Contains(errOut, "no-such-command") {
		t.Fatalf("exit %d, serve %v, stderr %q", exit, serve, errOut)
	}
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
		t.Fatalf("the data directory was touched: %v %v", entries, err)
	}
	if _, serve := operatorCommand(dir, nil); !serve {
		t.Fatal("no argument does not serve")
	}
	out, _ := captureOutput(t, func() { exit, serve = operatorCommand(dir, []string{"version"}) })
	if serve || exit != 0 || strings.TrimSpace(out) != version {
		t.Fatalf("version: exit %d, serve %v, stdout %q", exit, serve, out)
	}
}

// The company login's test hook: HYPERDROP_SLACK_ENDPOINTS places every Slack
// endpoint and the ID tokens' issuer under one base URL, with
// HYPERDROP_SLACK_REDIRECT_BASE and HYPERDROP_ROSTER_RECHECK_EVERY beside it.

// A server started with the override says so at startup, naming the base.
func TestSlackEndpointsOverrideIsLogged(t *testing.T) {
	bc := resolveDev(t, map[string]string{"HYPERDROP_SLACK_ENDPOINTS": "http://fake-slack:18086/", "HYPERDROP_DATA": t.TempDir()})
	var logged bytes.Buffer
	log.SetOutput(&logged)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	prepareServices(bc)
	if !strings.Contains(logged.String(), "Slack endpoints overridden for testing: http://fake-slack:18086\n") {
		t.Fatalf("the startup log does not name the override:\n%s", logged.String())
	}

	bc = resolveDev(t, map[string]string{"HYPERDROP_DATA": t.TempDir()})
	logged.Reset()
	prepareServices(bc)
	if strings.Contains(logged.String(), "Slack") {
		t.Fatalf("a server without the override logs about Slack:\n%s", logged.String())
	}
}

// Every endpoint is the fake's own path under the base, and the issuer is the
// base itself; the base's trailing slash is dropped. Without the variable the
// server reaches Slack itself (the zero Endpoints, which the API reads as
// slack.Production()).
func TestSlackEndpointsOverridePointsEveryEndpointUnderTheBase(t *testing.T) {
	bc := resolveDev(t, map[string]string{
		"HYPERDROP_SLACK_ENDPOINTS":      "http://fake-slack:18086/",
		"HYPERDROP_SLACK_REDIRECT_BASE":  "http://localhost:18085",
		"HYPERDROP_ROSTER_RECHECK_EVERY": "2s",
	})
	want := slack.Endpoints{
		AuthURL:  "http://fake-slack:18086/openid/connect/authorize",
		TokenURL: "http://fake-slack:18086/api/openid.connect.token",
		JWKSURL:  "http://fake-slack:18086/openid/connect/keys",
		Issuer:   "http://fake-slack:18086",
		APIBase:  "http://fake-slack:18086/api/",
	}
	if got := bc.Slack.Endpoints(); got != want {
		t.Fatalf("endpoints %+v, want %+v", got, want)
	}
	if bc.Slack.RedirectBase != "http://localhost:18085" || bc.Slack.RecheckEvery != 2*time.Second {
		t.Fatalf("redirect base %q, recheck every %v", bc.Slack.RedirectBase, bc.Slack.RecheckEvery)
	}
	if got := resolveDev(t, nil).Slack; got != (slackHook{}) || got.Endpoints() != (slack.Endpoints{}) {
		t.Fatalf("unset, the hook is %+v", got)
	}
}

// The endpoints the override names are the ones the fake serves: the bot
// token check of the setup answers the fake's workspace through them.
func TestSlackEndpointsOverrideReachesTheFake(t *testing.T) {
	f := slacktest.New(t)
	bc := resolveDev(t, map[string]string{"HYPERDROP_SLACK_ENDPOINTS": f.URL()})
	ws, _, err := slack.Verify(context.Background(), bc.Slack.Endpoints(), slacktest.BotToken)
	if err != nil {
		t.Fatal(err)
	}
	if ws.TeamID != slacktest.Team || ws.Name != slacktest.TeamName {
		t.Fatalf("verified %+v", ws)
	}
}

// The override points the company login at a Slack of the caller's choosing,
// so it is refused, naming both variables, on a server without the
// development switch.
func TestSlackEndpointsNeedTheDevelopmentSwitch(t *testing.T) {
	_, err := resolveBoot(lookupIn(map[string]string{
		"HYPERDROP_DOMAIN": "hd.example.com", "HYPERDROP_IP": "203.0.113.7",
		"HYPERDROP_SLACK_ENDPOINTS": "http://fake-slack:18086",
	}))
	if err == nil || !strings.Contains(err.Error(), "HYPERDROP_SLACK_ENDPOINTS") || !strings.Contains(err.Error(), "HYPERDROP_ALLOW_PRIVATE=1") {
		t.Fatalf("the override without HYPERDROP_ALLOW_PRIVATE: %v", err)
	}
	_, err = resolveBoot(lookupIn(map[string]string{
		"HYPERDROP_DOMAIN": "hd.example.com", "HYPERDROP_IP": "203.0.113.7",
	}))
	if err != nil {
		t.Fatalf("a public server without the override: %v", err)
	}
}

// The recheck interval and the redirect base are parts of the hook: either
// one without HYPERDROP_SLACK_ENDPOINTS is refused, naming both variables,
// with or without the development switch.
func TestSlackEndpointsAreNeededByTheRedirectBaseAndTheRosterRecheck(t *testing.T) {
	for _, name := range []string{"HYPERDROP_ROSTER_RECHECK_EVERY", "HYPERDROP_SLACK_REDIRECT_BASE"} {
		value := map[string]string{"HYPERDROP_ROSTER_RECHECK_EVERY": "2s", "HYPERDROP_SLACK_REDIRECT_BASE": "http://localhost:18085"}[name]
		for _, env := range []map[string]string{
			{"HYPERDROP_ALLOW_PRIVATE": "1", name: value},
			{"HYPERDROP_DOMAIN": "hd.example.com", "HYPERDROP_IP": "203.0.113.7", name: value},
		} {
			_, err := resolveBoot(lookupIn(env))
			if err == nil || !strings.Contains(err.Error(), name) || !strings.Contains(err.Error(), "HYPERDROP_SLACK_ENDPOINTS") {
				t.Errorf("%v: %v", env, err)
			}
		}
	}
}

// A value the hook cannot use is refused rather than ignored: a test that
// set it would otherwise run against something else.
func TestSlackEndpointsHookRefusesMalformedValues(t *testing.T) {
	for _, env := range []map[string]string{
		{"HYPERDROP_SLACK_ENDPOINTS": "fake-slack:18086"},
		{"HYPERDROP_SLACK_ENDPOINTS": "ftp://fake-slack"},
		{"HYPERDROP_SLACK_ENDPOINTS": "http://fake-slack/?x=1"},
		{"HYPERDROP_SLACK_ENDPOINTS": "http://user@fake-slack"},
		{"HYPERDROP_SLACK_ENDPOINTS": "http://fake-slack", "HYPERDROP_SLACK_REDIRECT_BASE": "localhost:18085"},
		{"HYPERDROP_SLACK_ENDPOINTS": "http://fake-slack", "HYPERDROP_SLACK_REDIRECT_BASE": "http://localhost:18085/app"},
		{"HYPERDROP_SLACK_ENDPOINTS": "http://fake-slack", "HYPERDROP_ROSTER_RECHECK_EVERY": "soon"},
		{"HYPERDROP_SLACK_ENDPOINTS": "http://fake-slack", "HYPERDROP_ROSTER_RECHECK_EVERY": "0s"},
		{"HYPERDROP_SLACK_ENDPOINTS": "http://fake-slack", "HYPERDROP_ROSTER_RECHECK_EVERY": "-2s"},
		{"HYPERDROP_SLACK_ENDPOINTS": "http://fake-slack", "HYPERDROP_ROSTER_RECHECK_EVERY": "999ms"},
	} {
		if _, err := resolveBoot(devEnv(env)); err == nil {
			t.Errorf("%v resolved", env)
		}
	}
}

// The interval is at least a second, which a pass's own calls take: a
// smaller one is refused, naming the variable, and a second is taken.
func TestSlackEndpointsHookRefusesARecheckUnderASecond(t *testing.T) {
	_, err := resolveBoot(devEnv(map[string]string{"HYPERDROP_SLACK_ENDPOINTS": "http://fake-slack", "HYPERDROP_ROSTER_RECHECK_EVERY": "10ms"}))
	if err == nil || !strings.Contains(err.Error(), "HYPERDROP_ROSTER_RECHECK_EVERY") || !strings.Contains(err.Error(), "1s") {
		t.Fatalf("a 10ms interval: %v", err)
	}
	if bc := resolveDev(t, map[string]string{"HYPERDROP_SLACK_ENDPOINTS": "http://fake-slack", "HYPERDROP_ROSTER_RECHECK_EVERY": "1s"}); bc.Slack.RecheckEvery != time.Second {
		t.Fatalf("a 1s interval read as %v", bc.Slack.RecheckEvery)
	}
}

// The hook's URLs are used as parsed: scheme and host in lower case, with no
// trailing slash, so the issuer the server checks is spelt one way.
func TestSlackEndpointsHookNormalisesItsURLs(t *testing.T) {
	bc := resolveDev(t, map[string]string{
		"HYPERDROP_SLACK_ENDPOINTS":     "HTTP://Fake-Slack/",
		"HYPERDROP_SLACK_REDIRECT_BASE": "HTTP://LocalHost:18085/",
	})
	if bc.Slack.Base != "http://fake-slack" || bc.Slack.Endpoints().Issuer != "http://fake-slack" {
		t.Fatalf("base %q, issuer %q", bc.Slack.Base, bc.Slack.Endpoints().Issuer)
	}
	if bc.Slack.RedirectBase != "http://localhost:18085" {
		t.Fatalf("redirect base %q", bc.Slack.RedirectBase)
	}
	if bc := resolveDev(t, map[string]string{"HYPERDROP_SLACK_ENDPOINTS": "http://fake-slack:18086/prefix/"}); bc.Slack.Base != "http://fake-slack:18086/prefix" {
		t.Fatalf("a base with a path read as %q", bc.Slack.Base)
	}
}
