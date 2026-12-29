package provision

import (
	"strings"
	"testing"
)

func TestUninstallRunsTheScriptInReverseAsRoot(t *testing.T) {
	s := &resetSession{}
	s.answer("hyperdrop-uninstall.sh", 0, "HYPERDROP-STEP:1:uninstall", "HYPERDROP-DONE")
	var steps []string
	err := Uninstall(resetDialer{s}, UninstallOptions{Host: "h", Port: 22, User: "root", Auth: Auth{Password: "p"},
		OnStep: func(l string) { steps = append(steps, l) }})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := s.uploads["/tmp/hyperdrop-uninstall.sh"]; !ok {
		t.Fatalf("script not uploaded: %v", s.uploads)
	}
	run := s.execs[s.indexOf(t, "hyperdrop-uninstall.sh")]
	if !strings.HasPrefix(run, "HYPERDROP_UNINSTALL=1 sh /tmp/hyperdrop-uninstall.sh") || strings.Contains(run, "PURGE") {
		t.Fatalf("command %q", run)
	}
	if strings.Join(steps, ",") != "connect,remove" {
		t.Fatalf("steps %v", steps)
	}
}

func TestUninstallPutsTheVariablesInsideSudo(t *testing.T) {
	s := &resetSession{}
	s.answer("hyperdrop-uninstall.sh", 0, "HYPERDROP-DONE")
	if err := Uninstall(resetDialer{s}, UninstallOptions{Host: "h", Port: 22, User: "ubuntu", Auth: Auth{Agent: true}, Purge: true}); err != nil {
		t.Fatal(err)
	}
	run := s.execs[s.indexOf(t, "hyperdrop-uninstall.sh")]
	want := "sudo -n sh -c 'HYPERDROP_UNINSTALL=1 HYPERDROP_PURGE=1 sh /tmp/hyperdrop-uninstall.sh'"
	if run != want {
		t.Fatalf("command %q, want %q", run, want)
	}
}

func TestUninstallFailsWithoutTheDoneMarker(t *testing.T) {
	s := &resetSession{}
	s.answer("hyperdrop-uninstall.sh", 1, "must run as root")
	err := Uninstall(resetDialer{s}, UninstallOptions{Host: "h", Port: 22, User: "root", Auth: Auth{Password: "p"}})
	if err == nil || !strings.Contains(err.Error(), "must run as root") {
		t.Fatalf("err %v", err)
	}
}
