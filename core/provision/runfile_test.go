package provision

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The run file holds the admin password in cleartext, and so does the
// settings file a sudo run reads. Both are removed before the provisioner
// starts, so no outcome of the run (a failure, a cancel, a connection that
// never comes back to clean up) leaves the password in the staging directory.
func TestTheRunFileRemovesItselfBeforeTheProvisionerStarts(t *testing.T) {
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("no sh")
	}
	for _, user := range []string{"root", "ubuntu"} {
		for _, exit := range []string{"0", "7"} {
			dir := t.TempDir()
			script := runScript(Request{Host: "203.0.113.9", AdminPassword: "s3cr3t-pw", User: user})
			script = strings.ReplaceAll(script, RemoteDir, dir)
			// The test has no sudo; the root shell is this one. A run file
			// that reached root another way would run the real sudo here.
			if user != "root" && !strings.Contains(script, "sudo -n sh -c") {
				t.Fatalf("the %s run file has no sudo -n sh -c to stand in for", user)
			}
			script = strings.ReplaceAll(script, "sudo -n sh -c", "sh -c")
			if strings.Contains(script, "sudo") {
				t.Fatalf("the %s run file still calls sudo:\n%s", user, script)
			}
			run := filepath.Join(dir, filepath.Base(RemoteRunPath))
			if err := os.WriteFile(run, []byte(script), 0o600); err != nil {
				t.Fatal(err)
			}
			// The provisioner's stand-in records whether the run file is
			// still there while it runs, and what it was handed.
			env := filepath.Join(dir, filepath.Base(RemoteEnvPath))
			stub := "if [ -e '" + run + "' ] || [ -e '" + env + "' ]; then echo present; else echo gone; fi >'" + dir + "/seen'\n" +
				"echo \"$HYPERDROP_ADMIN_PASSWORD\" >'" + dir + "/handed'\nexit " + exit + "\n"
			if err := os.WriteFile(filepath.Join(dir, filepath.Base(RemoteScriptPath)), []byte(stub), 0o600); err != nil {
				t.Fatal(err)
			}
			if out, err := exec.Command("sh", run).CombinedOutput(); err != nil {
				t.Fatalf("%s, exit %s: the run file failed: %v\n%s", user, exit, err, out)
			}
			read := func(name string) string {
				b, err := os.ReadFile(filepath.Join(dir, name))
				if err != nil {
					t.Fatalf("%s, exit %s: %v", user, exit, err)
				}
				return strings.TrimSpace(string(b))
			}
			if got := read("seen"); got != "gone" {
				t.Errorf("%s, exit %s: a file holding the password was %s while the provisioner ran", user, exit, got)
			}
			if got := read("handed"); got != "s3cr3t-pw" {
				t.Errorf("%s, exit %s: the provisioner was handed %q", user, exit, got)
			}
			if got := read(filepath.Base(RemoteExitPath)); got != exit {
				t.Errorf("%s, exit %s: the exit file says %q", user, exit, got)
			}
			left, _ := filepath.Glob(filepath.Join(dir, "*"))
			for _, f := range left {
				if b, err := os.ReadFile(f); err == nil && strings.Contains(string(b), "s3cr3t-pw") && filepath.Base(f) != "handed" {
					t.Errorf("%s, exit %s: %s still holds the password after the run", user, exit, filepath.Base(f))
				}
			}
		}
	}
}
