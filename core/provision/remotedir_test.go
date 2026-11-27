package provision

import (
	"errors"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"strings"
	"testing"
)

// Everything the installer stages on the target used to sit at a fixed,
// world-predictable path directly in /tmp, uploaded with no O_EXCL and no
// mode. A local unprivileged user could pre-create those names, keep
// ownership through the launcher's `mv` (rename preserves the inode), and
// then rewrite a script the target runs as root. The staging directory also
// carried HYPERDROP_ADMIN_PASSWORD in cleartext.

func TestRemoteArtifactsLiveInOneOwnedDirectory(t *testing.T) {
	paths := map[string]string{
		"binary": RemoteBinaryPath, "script": RemoteScriptPath, "run": RemoteRunPath,
		"env": RemoteEnvPath, "log": RemoteLogPath, "exit": RemoteExitPath, "pid": RemotePIDPath,
	}
	for name, p := range paths {
		if dir := path.Dir(p); dir != RemoteDir {
			t.Errorf("%s path %q is in %q, want %q", name, p, dir, RemoteDir)
		}
	}
	if path.Dir(RemoteDir) != "/tmp" {
		t.Errorf("RemoteDir = %q, want a directory under /tmp", RemoteDir)
	}
}

// The preflight has to REFUSE a squatted directory rather than adopt it —
// adopting is exactly how the attacker keeps ownership of files we then
// execute as root.
func TestPrepareRemoteDirCommandRefusesWhatItDoesNotOwn(t *testing.T) {
	cmd := PrepareRemoteDirCommand()
	for _, want := range []string{
		RemoteDir,
		"pwd -P", // judged from inside: a symlink at that path lands elsewhere and is refused
		"-O",     // must be owned by the connecting user
		"700",
	} {
		if !strings.Contains(cmd, want) {
			t.Errorf("prepare command does not test %q:\n%s", want, cmd)
		}
	}
	if !strings.Contains(cmd, "UNSAFE") {
		t.Error("prepare command has no distinct failure marker for a squatted path")
	}
}

// A staging directory somebody else owns must abort the install with nothing
// uploaded. Proceeding is how the squatter ends up owning a file the target
// then runs as root.
func TestProvisionRefusesASquattedStagingDirectory(t *testing.T) {
	v := &fakeVPS{uploads: map[string][]byte{}, dirSquatted: true, exitAfter: 1,
		log: []string{"HYPERDROP-DONE"}}
	err := newProv(v).Provision(Request{Host: "203.0.113.9", User: "root",
		Auth: Auth{Password: "pw"}, AdminPassword: "seed"}, func(Event) {})
	if !errors.Is(err, ErrRemoteDirUnsafe) {
		t.Fatalf("err = %v, want ErrRemoteDirUnsafe", err)
	}
	if len(v.uploadOrder) != 0 {
		t.Errorf("uploaded %v despite refusing the directory", v.uploadOrder)
	}
}

// The directory must exist and be private BEFORE the first byte of the
// payload — most of all before the run wrapper, which holds the admin
// password.
func TestProvisionPreparesTheDirectoryBeforeUploadingAnything(t *testing.T) {
	v := &fakeVPS{uploads: map[string][]byte{}, exitAfter: 1, exitCode: 0,
		log: []string{"HYPERDROP-STEP:1:preflight", "HYPERDROP-DONE"}}
	if err := newProv(v).Provision(Request{Host: "203.0.113.9", User: "root",
		Auth: Auth{Password: "pw"}, AdminPassword: "seed"}, func(Event) {}); err != nil {
		t.Fatal(err)
	}
	if len(v.uploadOrder) == 0 {
		t.Fatal("nothing was uploaded")
	}
	prepareAt := -1
	for i, cmd := range v.execs {
		if strings.Contains(cmd, RemoteDir) && strings.Contains(cmd, "UNSAFE") {
			prepareAt = i
			break
		}
	}
	if prepareAt < 0 {
		t.Fatalf("the staging directory was never prepared; commands: %v", v.execs)
	}
	if v.execsBeforeFirstUpload < 0 || prepareAt >= v.execsBeforeFirstUpload {
		t.Errorf("directory prepared after %d commands but the first upload came after %d",
			prepareAt, v.execsBeforeFirstUpload)
	}
}

// The client polls the log and exit files INSIDE the staging directory to
// learn how a run ended. A script that removed the directory on success was
// deleting the channel it reports through: the install completed, the poll
// then failed to read its own log, and a working install was reported as
// "the provisioning process was killed". Found on a real server, not in review.
func TestStagingDirIsRemovedByTheClientAfterTheOutcomeIsRead(t *testing.T) {
	v := &fakeVPS{uploads: map[string][]byte{}, exitAfter: 1, exitCode: 0,
		log: []string{"HYPERDROP-STEP:1:preflight", "HYPERDROP-DONE"}}
	if err := newProv(v).Provision(Request{Host: "203.0.113.9", User: "root",
		Auth: Auth{Password: "pw"}, AdminPassword: "seed"}, func(Event) {}); err != nil {
		t.Fatalf("Provision: %v", err)
	}
	cleanupAt := -1
	for i, cmd := range v.execs {
		if strings.Contains(cmd, "rm -rf "+RemoteDir) {
			cleanupAt = i
		}
	}
	if cleanupAt < 0 {
		t.Fatalf("staging directory never cleaned up; commands: %v", v.execs)
	}
	// It must come AFTER the last poll, i.e. be the final command.
	if cleanupAt != len(v.execs)-1 {
		t.Errorf("cleanup ran at %d of %d commands — it must follow the last poll",
			cleanupAt, len(v.execs))
	}
}

// The script's own cleanup must leave the log/exit/pid markers alone.
func TestScriptCleanupKeepsTheFilesTheClientPolls(t *testing.T) {
	for _, keep := range []string{"hyperdrop-provision.log", "hyperdrop-provision.exit", "hyperdrop-provision.pid"} {
		if strings.Contains(Script, "rm -f \""+RemoteDir+"/"+keep) ||
			strings.Contains(Script, "rm -rf \"$STAGE_DIR\"") {
			t.Errorf("provision.sh removes %s, which the client is still polling", keep)
		}
	}
	// It MUST still remove the wrapper carrying the admin password.
	if !strings.Contains(Script, "hyperdrop-run.env") {
		t.Error("provision.sh no longer removes the env file holding the admin password")
	}
}

// runPrepare runs PrepareRemoteDirCommand against dir instead of RemoteDir.
func runPrepare(t *testing.T, dir string) string {
	t.Helper()
	cmd := strings.Replace(PrepareRemoteDirCommand(), RemoteDir, dir, 1)
	out, _ := exec.Command("sh", "-c", cmd).CombinedOutput()
	return strings.TrimSpace(string(out))
}

// The check follows the creation: only the owner of an existing directory can
// make it ours, so a directory that passes the check after mkdir cannot be
// swapped for someone else's.
func TestPrepareRemoteDirCommandChecksOwnershipAfterCreating(t *testing.T) {
	cmd := PrepareRemoteDirCommand()
	if mk, own := strings.Index(cmd, "mkdir -p"), strings.Index(cmd, "-O"); mk < 0 || own < 0 || mk > own {
		t.Fatalf("mkdir -p must precede the -O check:\n%s", cmd)
	}
	base := t.TempDir()

	fresh := filepath.Join(base, "fresh")
	if got := runPrepare(t, fresh); got != "READY" {
		t.Errorf("absent directory: %q, want READY", got)
	}
	if fi, err := os.Stat(fresh); err != nil || fi.Mode().Perm() != 0o700 {
		t.Errorf("absent directory: %v %v, want a 0700 directory", fi, err)
	}

	target := filepath.Join(base, "target")
	if err := os.Mkdir(target, 0o755); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(base, "link")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if got := runPrepare(t, link); !strings.Contains(got, "UNSAFE") {
		t.Errorf("symlink: %q, want UNSAFE", got)
	}

	file := filepath.Join(base, "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if got := runPrepare(t, file); !strings.Contains(got, "UNSAFE") {
		t.Errorf("plain file: %q, want UNSAFE", got)
	}
}
