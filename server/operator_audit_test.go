package main

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"hyperdrop/server/internal/api"
	"hyperdrop/server/internal/auditlog"
	"hyperdrop/server/internal/totp"
)

// operatorRun is one operator command against the volume in dir and the
// entry it owes when the audit log records.
type operatorRun struct {
	name string
	run  func(t *testing.T, dir string) int
	want auditlog.Entry
}

// operatorRuns are the commands an operator runs on the box that change an
// account or the company login, each run on a company volume
// (companyVolume) whose administrator dana has a second factor and whose
// anna has two sign-ins.
func operatorRuns(t *testing.T) []operatorRun {
	t.Helper()
	priv := unlockKey(t)
	op := func(action, target string, d auditlog.Detail) auditlog.Entry {
		return auditlog.Entry{ActorKind: auditlog.KindOperator, Via: auditlog.ViaCLI, Action: action, Result: "ok",
			Target: target, Detail: d}
	}
	return []operatorRun{
		{"setpassword", func(t *testing.T, dir string) int {
			return runSetPassword(dir, []string{"dana"}, writeSeed(t, "MARK-a-new-password"))
		}, op(auditlog.ActPasswordReset, "dana", nil)},
		{"reset2fa", func(t *testing.T, dir string) int {
			return runReset2FA(dir, "dana")
		}, op(auditlog.ActTwoFactorReset, "dana", nil)},
		{"resetadmin", func(t *testing.T, dir string) int {
			return runResetAdmin(dir, "dana", writeSeed(t, "MARK-another-password"))
		}, op(auditlog.ActPasswordReset, "dana", nil)},
		{"company-login sign-out-all", func(t *testing.T, dir string) int {
			exit, _, _ := companyLogin(t, dir, "sign-out-all")
			return exit
		}, op(auditlog.ActCompanySignOutAll, "", auditlog.SignedOut{N: 2})},
		{"company-login unlock", func(t *testing.T, dir string) int {
			exit, _, _ := companyLogin(t, dir, "unlock", unlockCode(t, priv, "demo.example.com"))
			return exit
		}, op(auditlog.ActLoginUnlocked, "", nil)},
		{"auto-update off", func(t *testing.T, dir string) int {
			defer officialBuild(t)()
			return runAutoUpdate(dir, []string{"off"})
		}, op(auditlog.ActSettingChanged, "", auditlog.SettingChanged{Field: "autoUpdate", Old: "true", New: "false"})},
		{"company-login lock", func(t *testing.T, dir string) int {
			exit, _, _ := companyLogin(t, dir, "lock")
			return exit
		}, op(auditlog.ActLoginLocked, "", nil)},
	}
}

// operatorVolume is a company volume for one operator command: dana with a
// confirmed second factor, anna signed in on a device and a browser, the
// audit log's switch set to on, and its file present when file.
func operatorVolume(t *testing.T, on, file bool) string {
	t.Helper()
	dir, db := companyVolume(t)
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
	signIns(t, db, "anna")
	if err := api.SetAuditLogSwitch(db, on, now); err != nil {
		t.Fatal(err)
	}
	if file {
		s, err := auditlog.Open(dir)
		if err != nil {
			t.Fatal(err)
		}
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// Each operator command that changes an account or the company login is an
// entry of the operator's, by the command line, once the change is made:
// only while the audit log's switch is on and its file exists. Off, or on
// with no file, the command runs as it does without the log and the data
// directory gains no audit.db.
func TestAnOperatorCommandIsRecorded(t *testing.T) {
	for _, c := range []struct {
		name     string
		on, file bool
	}{{"on", true, true}, {"off", false, true}, {"on with no file", true, false}, {"off with no file", false, false}} {
		t.Run(c.name, func(t *testing.T) {
			for _, r := range operatorRuns(t) {
				t.Run(r.name, func(t *testing.T) {
					dir := operatorVolume(t, c.on, c.file)
					exit := -1
					captureOutput(t, func() { exit = r.run(t, dir) })
					if exit != 0 {
						t.Fatalf("%s: exit %d", r.name, exit)
					}
					if !c.file {
						noAuditFile(t, dir)
						for _, side := range []string{"-wal", "-shm"} {
							if _, err := os.Stat(filepath.Join(dir, auditlog.FileName+side)); err == nil {
								t.Fatalf("%s%s created", auditlog.FileName, side)
							}
						}
						return
					}
					got := auditEntriesIn(t, dir)
					if !c.on {
						if len(got) != 0 {
							t.Fatalf("entries with the switch off: %+v", got)
						}
						return
					}
					if len(got) != 1 {
						t.Fatalf("entries = %+v, want one", got)
					}
					e := got[0]
					if e.At.IsZero() {
						t.Errorf("the entry has no time")
					}
					e.Seq, e.At = 0, time.Time{}
					if !reflect.DeepEqual(e, r.want) {
						t.Errorf("entry:\n got %+v\nwant %+v", e, r.want)
					}
					if strings.Contains(e.Target, "MARK-") {
						t.Errorf("the entry names a password: %+v", e)
					}
				})
			}
		})
	}
}

// officialBuild makes the build an official one until the function it
// returns runs.
func officialBuild(t *testing.T) func() {
	t.Helper()
	was := official
	official = "true"
	return func() { official = was }
}

// Turning automatic updates to the state they are in changes nothing, so it
// is no entry.
func TestAutoUpdateToTheSameStateIsNotRecorded(t *testing.T) {
	defer officialBuild(t)()
	dir := operatorVolume(t, true, true)
	exit := -1
	captureOutput(t, func() { exit = runAutoUpdate(dir, []string{"on"}) })
	if exit != 0 {
		t.Fatalf("exit %d", exit)
	}
	if got := auditEntriesIn(t, dir); len(got) != 0 {
		t.Fatalf("entries = %+v", got)
	}
}
