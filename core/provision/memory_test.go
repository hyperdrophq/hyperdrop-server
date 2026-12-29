package provision

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// unitLine answers the value of key= in the unit an install writes on a box of
// memKB, "" when the unit has no such line.
func unitLine(t *testing.T, memKB, key string) string {
	t.Helper()
	dir := t.TempDir()
	installSystemFiles(t, Script, dir, "000001ffffffffff", memKB)
	unit, err := os.ReadFile(filepath.Join(dir, "systemd", "hyperdrop.service"))
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range strings.Split(string(unit), "\n") {
		if v, ok := strings.CutPrefix(l, key+"="); ok {
			return v
		}
	}
	return ""
}

// The service gets a hard cap below the machine's memory, leaving what the system
// and SSH need, so a server that grows past it is killed and restarted rather than
// left to take the box with it.
func TestTheServiceIsCappedBelowTheMachine(t *testing.T) {
	for name, c := range map[string]struct{ memKB, want string }{
		// 500 MiB: a tenth is 50, a quarter 125, so 96 MiB stays free.
		"a 0.5 GB box": {"512000", "404M"},
		// 2000 MiB: a tenth, 200 MiB, stays free.
		"a 2 GB box": {"2048000", "1800M"},
		// 97 MiB: what is left is below the soft limit's 128 MiB floor, so the cap
		// sits 64 MiB above that limit instead of under it.
		"a tiny box": {"100000", "192M"},
	} {
		t.Run(name, func(t *testing.T) {
			if got := unitLine(t, c.memKB, "MemoryMax"); got != c.want {
				t.Fatalf("MemoryMax=%q, want %q", got, c.want)
			}
		})
	}
}

// A box whose unit predates the cap gets it at its next refresh, sized as an install
// on that box would size it.
func TestARefreshAddsTheCapToAnOlderUnit(t *testing.T) {
	dir := t.TempDir()
	installSystemFiles(t, Script, dir, "000001ffffffffff", "512000")
	unitPath := filepath.Join(dir, "systemd", "hyperdrop.service")
	unit, err := os.ReadFile(unitPath)
	if err != nil {
		t.Fatal(err)
	}
	older := strings.Replace(string(unit), "MemoryMax=404M\n", "", 1)
	if older == string(unit) {
		t.Fatal("the install wrote no MemoryMax=404M line")
	}
	if err := os.WriteFile(unitPath, []byte(older), 0o644); err != nil {
		t.Fatal(err)
	}
	meminfo := filepath.Join(dir, "meminfo")
	out := filepath.Join(t.TempDir(), "out")
	if err := os.Mkdir(out, 0o700); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("sh", "-c", strings.ReplaceAll(boxPaths(Script, dir), "/proc/meminfo", meminfo))
	cmd.Env = append(os.Environ(), "HYPERDROP_SYSTEM_FILES="+out,
		"PATH="+probeTools(t, dir, sandboxRunStub)+":"+os.Getenv("PATH"))
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("the render mode failed: %v\n%s", err, b)
	}
	got, err := os.ReadFile(filepath.Join(out, "hyperdrop.service"))
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(unit) {
		t.Fatalf("the refresh renders\n%s\nan install writes\n%s", got, unit)
	}
}

// swapBox is a box for add_swapfile and remove_swapfile: its /proc/swaps holds
// swaps, df reports availKB free, the filesystem is fsType, swapon answers
// swaponExit, and its fstab and /swapfile are as given.
type swapBox struct {
	swaps      string
	availKB    string
	fsType     string
	swaponExit string
	fstab      string
	swapfile   bool
}

// run runs call on the box and answers its directory and the output.
func (b swapBox) run(t *testing.T, call string) (string, string) {
	t.Helper()
	dir := t.TempDir()
	tools := filepath.Join(dir, "tools")
	if err := os.MkdirAll(tools, 0o755); err != nil {
		t.Fatal(err)
	}
	log := filepath.Join(dir, "calls")
	stub := func(name, body string) {
		if err := os.WriteFile(filepath.Join(tools, name), []byte("#!/bin/sh\necho \""+name+" $*\" >> "+shellQuote(log)+"\n"+body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	stub("df", "printf 'Filesystem 1024-blocks Used Available Capacity Mounted\\n/dev/x 1 1 "+b.availKB+" 1%% /\\n'\n")
	stub("stat", "echo "+b.fsType+"\n")
	stub("dd", "for a; do case $a in of=*) : > \"${a#of=}\";; esac; done\n")
	stub("mkswap", "exit 0\n")
	stub("swapon", "exit "+b.swaponExit+"\n")
	stub("swapoff", "exit 0\n")
	// SWAP in fstab stands for the box's swap file path.
	files := map[string]string{"swaps": "Filename Type Size Used Priority\n" + b.swaps,
		"fstab": strings.ReplaceAll(b.fstab, "SWAP", filepath.Join(dir, "swapfile"))}
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if b.swapfile {
		if err := os.WriteFile(filepath.Join(dir, "swapfile"), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	program := prelude(t, Script) + call + "\n"
	program = strings.ReplaceAll(program, "/proc/swaps", filepath.Join(dir, "swaps"))
	program = strings.ReplaceAll(program, "SWAPFILE=/swapfile", "SWAPFILE="+filepath.Join(dir, "swapfile"))
	program = strings.ReplaceAll(program, "FSTAB=/etc/fstab", "FSTAB="+filepath.Join(dir, "fstab"))
	cmd := exec.Command("sh", "-c", program)
	cmd.Env = append(os.Environ(), "PATH="+tools+":"+os.Getenv("PATH"))
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%s failed: %v\n%s", call, err, out)
	}
	return dir, string(out)
}

func readOr(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if os.IsNotExist(err) {
		return ""
	}
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

const enoughDisk = "8000000"

// A box with no swap gets a 512 MiB swap file, on and in fstab under HyperDrop's mark.
func TestABoxWithoutSwapGetsAFile(t *testing.T) {
	dir, _ := swapBox{availKB: enoughDisk, fsType: "ext2/ext3", swaponExit: "0", fstab: "UUID=x / ext4 defaults 0 1\n"}.run(t, "add_swapfile")
	if _, err := os.Stat(filepath.Join(dir, "swapfile")); err != nil {
		t.Fatalf("no swap file: %v", err)
	}
	calls := readOr(t, filepath.Join(dir, "calls"))
	if !strings.Contains(calls, "count=512") || !strings.Contains(calls, "mkswap ") || !strings.Contains(calls, "swapon ") {
		t.Fatalf("calls:\n%s", calls)
	}
	fstab := readOr(t, filepath.Join(dir, "fstab"))
	want := "UUID=x / ext4 defaults 0 1\n# HyperDrop's swap file, removed when HyperDrop is uninstalled\n" + filepath.Join(dir, "swapfile") + " none swap sw 0 0\n"
	if fstab != want {
		t.Fatalf("fstab:\n%s\nwant:\n%s", fstab, want)
	}
}

// Anything the box already has, or anything that would not hold, leaves it alone.
func TestASwapFileIsAddedOnlyWhereItHolds(t *testing.T) {
	for name, b := range map[string]swapBox{
		"swap already on":             {swaps: "/dev/sda2 partition 1000 0 -2\n", availKB: enoughDisk, fsType: "ext2/ext3", swaponExit: "0"},
		"a /swapfile already there":   {availKB: enoughDisk, fsType: "ext2/ext3", swaponExit: "0", swapfile: true},
		"too little disk":             {availKB: "1000000", fsType: "ext2/ext3", swaponExit: "0"},
		"btrfs":                       {availKB: enoughDisk, fsType: "btrfs", swaponExit: "0"},
		"a container refusing swapon": {availKB: enoughDisk, fsType: "ext2/ext3", swaponExit: "1"},
	} {
		t.Run(name, func(t *testing.T) {
			dir, out := b.run(t, "add_swapfile")
			if fstab := readOr(t, filepath.Join(dir, "fstab")); fstab != b.fstab {
				t.Fatalf("fstab changed:\n%s", fstab)
			}
			_, err := os.Stat(filepath.Join(dir, "swapfile"))
			if b.swapfile != (err == nil) {
				t.Fatalf("swap file present %v, want %v", err == nil, b.swapfile)
			}
			if !strings.Contains(out, "swap") {
				t.Fatalf("said nothing about swap: %q", out)
			}
		})
	}
}

// The uninstall turns off and removes the swap file HyperDrop added, and nothing else.
func TestTheUninstallRemovesOnlyItsOwnSwapFile(t *testing.T) {
	mark := "# HyperDrop's swap file, removed when HyperDrop is uninstalled\n"
	ours := swapBox{swapfile: true, fstab: "UUID=x / ext4 defaults 0 1\n" + mark + "SWAP none swap sw 0 0\n/dev/sdb1 /data ext4 defaults 0 2\n"}
	dir, _ := ours.run(t, "remove_swapfile")
	if fstab := readOr(t, filepath.Join(dir, "fstab")); fstab != "UUID=x / ext4 defaults 0 1\n/dev/sdb1 /data ext4 defaults 0 2\n" {
		t.Fatalf("fstab after:\n%s", fstab)
	}
	if _, err := os.Stat(filepath.Join(dir, "swapfile")); err == nil {
		t.Fatal("the swap file stayed")
	}
	if calls := readOr(t, filepath.Join(dir, "calls")); !strings.Contains(calls, "swapoff ") {
		t.Fatalf("calls:\n%s", calls)
	}

	theirs := swapBox{swapfile: true, fstab: "UUID=x / ext4 defaults 0 1\nSWAP none swap sw 0 0\n"}
	dir, _ = theirs.run(t, "remove_swapfile")
	if fstab := readOr(t, filepath.Join(dir, "fstab")); fstab != strings.ReplaceAll(theirs.fstab, "SWAP", filepath.Join(dir, "swapfile")) {
		t.Fatalf("changed a swap entry it did not add:\n%s", fstab)
	}
	if _, err := os.Stat(filepath.Join(dir, "swapfile")); err != nil {
		t.Fatal("removed a swap file it did not add")
	}
	if calls := readOr(t, filepath.Join(dir, "calls")); strings.Contains(calls, "swapoff") {
		t.Fatalf("turned off a swap it did not add: %s", calls)
	}
}
