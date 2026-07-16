package provision

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type fakeSession struct {
	uploads map[string][]byte
	lines   []string
	exit    int
	execCmd string
}

func (f *fakeSession) Upload(data []byte, p string) error { f.uploads[p] = data; return nil }
func (f *fakeSession) Execute(cmd string, onLine func(string)) (int, error) {
	f.execCmd = cmd
	for _, l := range f.lines {
		onLine(l)
	}
	return f.exit, nil
}
func (f *fakeSession) Close() {}

type fakeDialer struct{ s *fakeSession }

func (d fakeDialer) Connect(host string, port int, user string, auth Auth) (Session, error) {
	return d.s, nil
}

func TestProvisionSuccess(t *testing.T) {
	s := &fakeSession{uploads: map[string][]byte{}, lines: []string{
		"HYPERDROP-STEP:1:docker", "installing…", "HYPERDROP-STEP:6:health", "HYPERDROP-DONE"}}
	p := &Provisioner{Dialer: fakeDialer{s}, Tarball: []byte("tgz")}
	var events []Event
	err := p.Provision(Request{Host: "203.0.113.9", Port: 22, User: "root", Auth: Auth{Password: "pw"}, Token: "tok"},
		func(e Event) { events = append(events, e) })
	if err != nil {
		t.Fatal(err)
	}
	if string(s.uploads[RemoteTarballPath]) != "tgz" || !strings.Contains(string(s.uploads[RemoteScriptPath]), "HYPERDROP-STEP") {
		t.Fatal("uploads wrong (embed missing?)")
	}
	kinds := ""
	for _, e := range events {
		kinds += e.Kind + " "
	}
	if kinds != "step output step done " {
		t.Fatalf("events %q", kinds)
	}
	if !strings.Contains(s.execCmd, "HYPERDROP_TOKEN='tok'") || !strings.Contains(s.execCmd, "HYPERDROP_IP='203.0.113.9'") {
		t.Fatalf("cmd %q", s.execCmd)
	}
}

func TestProvisionPrivateOmitsIP(t *testing.T) {
	if strings.Contains(Command(Request{Host: "192.168.1.53", Token: "t"}), "HYPERDROP_IP") {
		t.Fatal("private host should omit IP")
	}
}

func TestProvisionFailure(t *testing.T) {
	s := &fakeSession{uploads: map[string][]byte{}, exit: 1, lines: []string{"HYPERDROP-STEP:3:build", "boom", "HYPERDROP-FAIL:build"}}
	p := &Provisioner{Dialer: fakeDialer{s}, Tarball: []byte("x")}
	err := p.Provision(Request{Host: "h", Token: "t", Auth: Auth{Password: "p"}}, func(Event) {})
	se, ok := err.(*ScriptError)
	if !ok || se.Label != "build" || len(se.Tail) == 0 {
		t.Fatalf("err %v", err)
	}
}

func TestExitZeroWithoutDoneFails(t *testing.T) {
	s := &fakeSession{uploads: map[string][]byte{}, lines: []string{"hi"}}
	p := &Provisioner{Dialer: fakeDialer{s}, Tarball: []byte("x")}
	if err := p.Provision(Request{Host: "h", Token: "t"}, func(Event) {}); err == nil {
		t.Fatal("want error")
	}
}

func TestShellQuote(t *testing.T) {
	if !strings.Contains(Command(Request{Host: "h", Token: "a'b"}), `HYPERDROP_TOKEN='a'\''b'`) {
		t.Fatal("bad quoting")
	}
}

func TestIsPublicIPv4(t *testing.T) {
	for host, want := range map[string]bool{
		"203.0.113.9": true, "8.8.8.8": true, "192.168.1.1": false, "10.0.0.1": false,
		"172.16.0.1": false, "127.0.0.1": false, "169.254.1.1": false, "100.64.0.1": false,
		"example.com": false, "::1": false, "": false} {
		if IsPublicIPv4(host) != want {
			t.Errorf("IsPublicIPv4(%q)=%v want %v", host, IsPublicIPv4(host), want)
		}
	}
}

func TestBuildTarballExcludesGit(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "main.go"), []byte("package main"), 0o644)
	os.MkdirAll(filepath.Join(dir, ".git"), 0o755)
	os.WriteFile(filepath.Join(dir, ".git", "HEAD"), []byte("ref"), 0o644)
	data, err := BuildTarball(dir)
	if err != nil {
		t.Fatal(err)
	}
	gz, _ := gzip.NewReader(bytes.NewReader(data))
	tr := tar.NewReader(gz)
	var names []string
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		names = append(names, h.Name)
	}
	j := strings.Join(names, " ")
	if !strings.Contains(j, "main.go") || strings.Contains(j, ".git") {
		t.Fatalf("names %v", names)
	}
}
