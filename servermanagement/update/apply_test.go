package update

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"hyperdrop/core/serversig"
	"hyperdrop/servermanagement"
)

func TestPlanForPicksTheNewestSignedArchiveForThePlatform(t *testing.T) {
	signed := func(name string) Archive {
		return Archive{Archive: name, Length: 10, SHA256: strings.Repeat("a", 64), Signature: "c2ln\n"}
	}
	m := Manifest{
		URL: "https://example.com/downloads/server-management/releases.json",
		Releases: []Release{
			{Version: "0.5.0", Build: 12, Archives: map[string]Archive{
				"macos":         signed("HyperDropServerManagement-0.5.0-12.dmg"),
				"linux-amd64":   {Archive: "server-management-0.5.0-12-linux-amd64.zip", Length: 10, SHA256: strings.Repeat("a", 64)},
				"linux-arm64":   signed("../server-management-0.5.0-12-linux-arm64.zip"),
				"windows-amd64": signed("server-management-0.5.0-12-windows-amd64.zip"),
			}},
			{Version: "0.4.1", Build: 11, Archives: map[string]Archive{
				"macos-update": signed("HyperDropServerManagement-0.4.1-11-macos.zip"),
			}},
			{Version: "0.4.0", Build: 10, Archives: map[string]Archive{
				"macos-update":  signed("HyperDropServerManagement-0.4.0-10-macos.zip"),
				"linux-amd64":   signed("server-management-0.4.0-10-linux-amd64.zip"),
				"linux-arm64":   signed("server-management-0.4.0-10-linux-arm64.zip"),
				"windows-amd64": signed("server-management-0.4.0-10-windows-amd64.zip"),
			}},
			{Version: "0.3.4", Build: 9, Archives: map[string]Archive{
				"linux-amd64": {Archive: "server-management-0.3.4-9-linux-amd64.zip", Length: 10, SHA256: strings.Repeat("a", 64)},
			}},
		},
	}
	for _, c := range []struct {
		goos, goarch string
		running      int
		want         string
		build        int
	}{
		{"darwin", "arm64", 9, "HyperDropServerManagement-0.4.1-11-macos.zip", 11},
		{"darwin", "amd64", 10, "HyperDropServerManagement-0.4.1-11-macos.zip", 11},
		{"windows", "amd64", 9, "server-management-0.5.0-12-windows-amd64.zip", 12},
		{"linux", "amd64", 9, "server-management-0.4.0-10-linux-amd64.zip", 10},
		{"linux", "arm64", 9, "server-management-0.4.0-10-linux-arm64.zip", 10},
	} {
		p, ok := PlanFor(m, c.goos, c.goarch, c.running)
		if !ok || p.Archive != c.want || p.Build != c.build {
			t.Errorf("%s/%s from %d: %+v %v, want %s (%d)", c.goos, c.goarch, c.running, p, ok, c.want, c.build)
			continue
		}
		if p.URL != "https://example.com/downloads/server-management/"+c.want {
			t.Errorf("%s/%s: URL %q", c.goos, c.goarch, p.URL)
		}
		if p.Length != 10 || p.Signature != "c2ln\n" || p.SHA256 == "" || p.Version == "" {
			t.Errorf("%s/%s: %+v", c.goos, c.goarch, p)
		}
	}
	for _, c := range []struct {
		goos, goarch string
		running      int
	}{
		{"darwin", "arm64", 11},  // nothing newer
		{"linux", "amd64", 10},   // the newer entry is unsigned for linux-amd64
		{"windows", "arm64", 9},  // no archive for the platform
		{"freebsd", "amd64", 9},  // no archive for the platform
		{"windows", "amd64", 12}, // current
	} {
		if p, ok := PlanFor(m, c.goos, c.goarch, c.running); ok {
			t.Errorf("%s/%s from %d: %+v", c.goos, c.goarch, c.running, p)
		}
	}
	// A disk image is never an update: only macos-update is.
	dmgOnly := Manifest{URL: m.URL, Releases: []Release{{Version: "0.5.0", Build: 12, Archives: map[string]Archive{"macos": signed("HyperDropServerManagement-0.5.0-12.dmg")}}}}
	if p, ok := PlanFor(dmgOnly, "darwin", "arm64", 9); ok {
		t.Errorf("a DMG is a plan: %+v", p)
	}
	// A manifest without a URL resolves against the published one.
	noURL := Manifest{Releases: m.Releases}
	if p, ok := PlanFor(noURL, "linux", "amd64", 9); !ok || p.URL != "https://gethyperdrop.com/downloads/server-management/server-management-0.4.0-10-linux-amd64.zip" {
		t.Errorf("no URL: %+v %v", p, ok)
	}
}

// An archive is planned only under its own platform's canonical name with
// its entry's version and build, so a signed archive listed under another
// platform, or under another release, is never installed.
func TestPlanForTakesAnArchiveOnlyUnderItsCanonicalName(t *testing.T) {
	signed := func(name string) Archive {
		return Archive{Archive: name, Length: 10, SHA256: strings.Repeat("a", 64), Signature: "c2ln\n"}
	}
	plan := func(key, name, version string, build int) (Plan, bool) {
		m := Manifest{URL: "https://example.com/d/releases.json", Releases: []Release{
			{Version: version, Build: build, Archives: map[string]Archive{key: signed(name)}}}}
		platform := map[string][2]string{
			"macos-update": {"darwin", "arm64"}, "windows-amd64": {"windows", "amd64"},
			"linux-amd64": {"linux", "amd64"}, "linux-arm64": {"linux", "arm64"},
		}[key]
		return PlanFor(m, platform[0], platform[1], 9)
	}
	for _, c := range []struct{ key, name string }{
		{"linux-arm64", "server-management-0.4.1-11-linux-amd64.zip"},
		{"linux-amd64", "server-management-0.4.1-11-linux-arm64.zip"},
		{"windows-amd64", "server-management-0.4.1-11-linux-amd64.zip"},
		{"macos-update", "server-management-0.4.1-11-linux-arm64.zip"},
		{"macos-update", "HyperDropServerManagement-0.4.1-11.dmg"},
		{"linux-amd64", "HyperDropServerManagement-0.4.1-11-macos.zip"},
		{"linux-amd64", "server-management-0.4.0-11-linux-amd64.zip"},
		{"linux-amd64", "server-management-0.4.1-10-linux-amd64.zip"},
		{"macos-update", "HyperDropServerManagement-0.4.0-11-macos.zip"},
		{"macos-update", "HyperDropServerManagement-0.4.1-12-macos.zip"},
		{"windows-amd64", "setup.zip"},
	} {
		if p, ok := plan(c.key, c.name, "0.4.1", 11); ok {
			t.Errorf("%s listed under %s is planned: %+v", c.name, c.key, p)
		}
	}
	for key, name := range map[string]string{
		"macos-update":  "HyperDropServerManagement-0.4.1-11-macos.zip",
		"windows-amd64": "server-management-0.4.1-11-windows-amd64.zip",
		"linux-amd64":   "server-management-0.4.1-11-linux-amd64.zip",
		"linux-arm64":   "server-management-0.4.1-11-linux-arm64.zip",
	} {
		if p, ok := plan(key, name, "0.4.1", 11); !ok || p.Archive != name {
			t.Errorf("%s under %s is not planned: %+v %v", name, key, p, ok)
		}
	}
}

func TestFetchReadsTheWholeManifest(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"releases":[{"version":"0.4.0","build":10,"notes":["A"],"archives":{"linux-amd64":{"archive":"server-management-0.4.0-10-linux-amd64.zip","length":3,"sha256":"ab","signature":"c2ln"}}}]}`))
	}))
	defer srv.Close()
	m, ok := Fetch(context.Background(), srv.Client(), srv.URL+"/d/releases.json")
	if !ok || m.URL != srv.URL+"/d/releases.json" || len(m.Releases) != 1 {
		t.Fatalf("%+v %v", m, ok)
	}
	a := m.Releases[0].Archives["linux-amd64"]
	if m.Releases[0].Build != 10 || a.Archive != "server-management-0.4.0-10-linux-amd64.zip" || a.Length != 3 || a.SHA256 != "ab" || a.Signature != "c2ln" {
		t.Fatalf("%+v", m.Releases[0])
	}
	p, ok := PlanFor(m, "linux", "amd64", 9)
	if !ok || p.URL != srv.URL+"/d/server-management-0.4.0-10-linux-amd64.zip" {
		t.Fatalf("%+v %v", p, ok)
	}
}

// fixture is an installed Server Management in a temp directory, a signing key
// trusted for the test, and a server that hands out archives.
type fixture struct {
	t      *testing.T
	dir    string // the directory Apply replaces something in
	exe    string // the running executable
	target string // what Apply replaces
	key    ed25519.PrivateKey
	files  map[string][]byte
	hits   atomic.Int32
	srv    *httptest.Server
}

const oldContent = "old program"

func newFixture(t *testing.T) *fixture {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	f := &fixture{t: t, dir: dir, key: newKey(t), files: map[string][]byte{}}
	switch runtime.GOOS {
	case "darwin":
		f.target = filepath.Join(f.dir, "Server Management.app")
		f.exe = filepath.Join(f.target, "Contents", "MacOS", "hyperdrop-server-management")
	case "windows":
		f.exe = filepath.Join(f.dir, "hyperdrop-server-management.exe")
		f.target = f.exe
	default:
		f.exe = filepath.Join(f.dir, "hyperdrop-server-management")
		f.target = f.exe
	}
	writeFile(t, f.exe, oldContent, 0o755)

	savedKeys, savedBuild, savedApple, savedRelaunch, savedInstalled := TrustedKeys, runningBuild, appleSignature, relaunch, installedRelease
	TrustedKeys = []string{serversig.PublicKey(f.key)}
	runningBuild = 10
	appleSignature = func(string) error { return nil }
	relaunch = func(string, ...string) error { t.Error("Apply relaunched"); return nil }
	t.Cleanup(func() {
		TrustedKeys, runningBuild, appleSignature, relaunch, installedRelease = savedKeys, savedBuild, savedApple, savedRelaunch, savedInstalled
	})
	f.installed("0.4.0", 10)

	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.hits.Add(1)
		data, ok := f.files[strings.TrimPrefix(r.URL.Path, "/")]
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Write(data)
	}))
	t.Cleanup(f.srv.Close)
	return f
}

// infoPlist is the bundle's Info.plist template (macos/Info.plist) filled
// in for version and build, as bundle.sh fills it.
func infoPlist(t *testing.T, version string, build int) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "macos", "Info.plist"))
	if err != nil {
		t.Fatal(err)
	}
	return strings.NewReplacer("@VERSION@", version, "@BUILD@", strconv.Itoa(build)).Replace(string(data))
}

// installed makes the copy at the target report version and build: on
// macOS its Info.plist, elsewhere the answer of its --version, which the
// fixture's program (not a real executable) cannot give itself.
func (f *fixture) installed(version string, build int) {
	f.t.Helper()
	if runtime.GOOS == "darwin" {
		writeFile(f.t, filepath.Join(f.target, "Contents", "Info.plist"), infoPlist(f.t, version, build), 0o644)
		return
	}
	installedRelease = func(target string) (string, int, error) {
		if target != f.target {
			f.t.Errorf("read the installed build of %s, want %s", target, f.target)
		}
		return version, build, nil
	}
}

// unreadable makes the copy at the target unable to report its build.
func (f *fixture) unreadable() {
	f.t.Helper()
	if runtime.GOOS == "darwin" {
		writeFile(f.t, filepath.Join(f.target, "Contents", "Info.plist"), "not a plist", 0o644)
		return
	}
	installedRelease = func(string) (string, int, error) { return "", 0, errors.New("exit status 2") }
}

func writeFile(t *testing.T, path, content string, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
}

// archive is a release archive for this platform holding a program whose
// content is program: the bundle zip on macOS (with the AppleDouble entry
// ditto writes), the flat program plus README elsewhere.
func archive(t *testing.T, program string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	add := func(name, content string, mode os.FileMode) {
		h := &zip.FileHeader{Name: name, Method: zip.Deflate}
		h.SetMode(mode)
		w, err := zw.CreateHeader(h)
		if err != nil {
			t.Fatal(err)
		}
		w.Write([]byte(content))
	}
	switch runtime.GOOS {
	case "darwin":
		add("HyperDrop Server Management.app/", "", os.ModeDir|0o755)
		add("HyperDrop Server Management.app/Contents/Info.plist", "new plist", 0o644)
		add("HyperDrop Server Management.app/Contents/MacOS/hyperdrop-server-management", program, 0o755)
		add("__MACOSX/HyperDrop Server Management.app/Contents/._Info.plist", "appledouble", 0o644)
	case "windows":
		add("hyperdrop-server-management.exe", program, 0o755)
		add("README.txt", "readme", 0o644)
	default:
		add("hyperdrop-server-management", program, 0o755)
		add("README.txt", "readme", 0o644)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// publish serves data as name and answers the plan a manifest entry for
// build would produce, signed for name and build.
func (f *fixture) publish(name string, build int, data []byte) Plan {
	f.t.Helper()
	f.files[name] = data
	sig, err := serversig.SignManagement(f.key, name, build, data)
	if err != nil {
		f.t.Fatal(err)
	}
	sum := sha256.Sum256(data)
	return Plan{Version: "0.4.0", Build: build, Archive: name, URL: f.srv.URL + "/" + name,
		SHA256: hex.EncodeToString(sum[:]), Signature: string(sig), Length: int64(len(data))}
}

// listing is every path under the fixture's directory with its content, so
// a refusal can prove nothing on disk changed.
func (f *fixture) listing() map[string]string {
	f.t.Helper()
	out := map[string]string{}
	filepath.WalkDir(f.dir, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(f.dir, p)
		if d.IsDir() {
			out[rel] = "/"
			return nil
		}
		data, _ := os.ReadFile(p)
		out[rel] = string(data)
		return nil
	})
	return out
}

func codeOf(err error) string {
	var ce *CodedError
	if errors.As(err, &ce) {
		return ce.Code
	}
	return ""
}

func TestApplyInstallsASignedArchive(t *testing.T) {
	f := newFixture(t)
	p := f.publish("setup-0.4.0-11.zip", 11, archive(t, "new program"))
	var steps []string
	if err := Apply(context.Background(), f.srv.Client(), p, f.exe, func(s string) { steps = append(steps, s) }); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if got, _ := os.ReadFile(f.exe); string(got) != "new program" {
		t.Fatalf("the program is %q", got)
	}
	if info, err := os.Stat(f.exe); err != nil || info.Mode().Perm()&0o100 == 0 {
		t.Fatalf("the program is not executable: %v %v", info, err)
	}
	// Only the target remains: no .old, no download, no unpack directory.
	entries, _ := os.ReadDir(f.dir)
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	if !slices.Equal(names, []string{filepath.Base(f.target)}) {
		t.Fatalf("the directory holds %v", names)
	}
	if runtime.GOOS == "darwin" {
		if got, _ := os.ReadFile(filepath.Join(f.target, "Contents", "Info.plist")); string(got) != "new plist" {
			t.Fatalf("the plist is %q", got)
		}
		if _, err := os.Stat(filepath.Join(f.target, "Contents", "._Info.plist")); !os.IsNotExist(err) {
			t.Fatalf("an AppleDouble entry was unpacked into the bundle: %v", err)
		}
	}
	if len(steps) == 0 {
		t.Fatal("no progress was reported")
	}
}

func TestApplyAcceptsANilProgress(t *testing.T) {
	f := newFixture(t)
	p := f.publish("setup-0.4.0-11.zip", 11, archive(t, "new program"))
	if err := Apply(context.Background(), f.srv.Client(), p, f.exe, nil); err != nil {
		t.Fatalf("Apply: %v", err)
	}
}

// Review Focus 1: a tampered or replayed archive is refused before anything
// on disk changes.
func TestApplyRefusesBeforeAnythingOnDiskChanges(t *testing.T) {
	cases := []struct {
		label string
		plan  func(f *fixture) Plan
		apple error
		code  string
		// hits is the number of requests the refusal may make: the archive,
		// then its ML-DSA signature once the Ed25519 one verifies.
		hits int32
	}{
		{"a wrong hash", func(f *fixture) Plan {
			p := f.publish("s-11.zip", 11, archive(t, "new"))
			p.SHA256 = strings.Repeat("0", 64)
			return p
		}, nil, "bad-hash", 1},
		{"a shorter download than the manifest says", func(f *fixture) Plan {
			p := f.publish("s-11.zip", 11, archive(t, "new"))
			p.Length++
			return p
		}, nil, "bad-length", 1},
		{"a longer download than the manifest says", func(f *fixture) Plan {
			p := f.publish("s-11.zip", 11, archive(t, "new"))
			p.Length--
			return p
		}, nil, "bad-length", 1},
		{"a length past the hard cap", func(f *fixture) Plan {
			p := f.publish("s-11.zip", 11, archive(t, "new"))
			p.Length = maxArchive + 1
			return p
		}, nil, "bad-length", 0},
		{"a valid signature over another archive", func(f *fixture) Plan {
			other := f.publish("s-11.zip", 11, archive(t, "genuine"))
			p := f.publish("s-11.zip", 11, archive(t, "tampered"))
			p.Signature = other.Signature
			return p
		}, nil, "bad-signature", 1},
		{"a signed archive replayed under a newer build", func(f *fixture) Plan {
			p := f.publish("s-11.zip", 9, archive(t, "older"))
			p.Build = 11
			return p
		}, nil, "bad-signature", 1},
		{"a signed archive served under another name", func(f *fixture) Plan {
			p := f.publish("s-11.zip", 11, archive(t, "new"))
			f.files["other.zip"] = f.files["s-11.zip"]
			p.Archive, p.URL = "other.zip", f.srv.URL+"/other.zip"
			return p
		}, nil, "bad-signature", 1},
		{"a key not trusted", func(f *fixture) Plan {
			p := f.publish("s-11.zip", 11, archive(t, "new"))
			sig, _ := serversig.SignManagement(newKey(t), "s-11.zip", 11, f.files["s-11.zip"])
			p.Signature = string(sig)
			return p
		}, nil, "bad-signature", 1},
		{"no signature", func(f *fixture) Plan {
			p := f.publish("s-11.zip", 11, archive(t, "new"))
			p.Signature = ""
			return p
		}, nil, "bad-signature", 1},
		{"an older signed build", func(f *fixture) Plan {
			return f.publish("s-9.zip", 9, archive(t, "older"))
		}, nil, "not-newer", 0},
		{"the running build", func(f *fixture) Plan {
			return f.publish("s-10.zip", 10, archive(t, "same"))
		}, nil, "not-newer", 0},
		{"a missing download", func(f *fixture) Plan {
			p := f.publish("s-11.zip", 11, archive(t, "new"))
			delete(f.files, "s-11.zip")
			return p
		}, nil, "download-failed", 1},
		{"an archive without the program", func(f *fixture) Plan {
			var buf bytes.Buffer
			zw := zip.NewWriter(&buf)
			w, _ := zw.Create("README.txt")
			w.Write([]byte("readme"))
			zw.Close()
			return f.publish("s-11.zip", 11, buf.Bytes())
		}, nil, "bad-archive", 2},
		{"an archive escaping its directory", func(f *fixture) Plan {
			var buf bytes.Buffer
			zw := zip.NewWriter(&buf)
			w, _ := zw.Create("../escaped")
			w.Write([]byte("x"))
			zw.Close()
			return f.publish("s-11.zip", 11, buf.Bytes())
		}, nil, "bad-archive", 2},
	}
	if runtime.GOOS == "darwin" {
		cases = append(cases, struct {
			label string
			plan  func(f *fixture) Plan
			apple error
			code  string
			hits  int32
		}{"a bundle signed by another team", func(f *fixture) Plan {
			return f.publish("s-11.zip", 11, archive(t, "new"))
		}, errors.New("code failed to satisfy specified code requirement(s)"), "bad-apple-signature", 2})
	}
	for _, c := range cases {
		t.Run(c.label, func(t *testing.T) {
			f := newFixture(t)
			p := c.plan(f)
			if c.apple != nil {
				appleSignature = func(string) error { return c.apple }
			}
			before := f.listing()
			err := Apply(context.Background(), f.srv.Client(), p, f.exe, nil)
			if codeOf(err) != c.code {
				t.Fatalf("err = %v (code %q), want %s", err, codeOf(err), c.code)
			}
			if after := f.listing(); !mapsEqual(before, after) {
				t.Fatalf("the disk changed:\nbefore %v\nafter  %v", before, after)
			}
			if got := f.hits.Load(); got != c.hits {
				t.Fatalf("%d requests, want %d", got, c.hits)
			}
		})
	}
}

func mapsEqual(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if w, ok := b[k]; !ok || w != v {
			return false
		}
	}
	return true
}

// Review Focus 3: a directory Server Management cannot write is refused before
// any download, and the refusal names the download page.
func TestApplyRefusesADirectoryItCannotWrite(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("directory permissions do not bind here")
	}
	f := newFixture(t)
	p := f.publish("s-11.zip", 11, archive(t, "new"))
	if err := os.Chmod(f.dir, 0o555); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(f.dir, 0o755)
	before := f.listing()
	err := Apply(context.Background(), f.srv.Client(), p, f.exe, nil)
	if codeOf(err) != "not-writable" || !strings.Contains(err.Error(), "https://gethyperdrop.com/downloads/server-management/") {
		t.Fatalf("err = %v", err)
	}
	if f.hits.Load() != 0 {
		t.Fatal("a directory it cannot write was downloaded into")
	}
	if !mapsEqual(before, f.listing()) {
		t.Fatal("the disk changed")
	}
}

// A copy installed since this process started (another window's or the
// command line's update) that is as new as the plan, or newer, is never
// replaced: refused not-newer, naming it, before any download.
func TestApplyRefusesWhenTheInstalledCopyIsAsNew(t *testing.T) {
	for _, installed := range []int{11, 12} {
		f := newFixture(t)
		f.installed("0.4.1", installed)
		p := f.publish("s-11.zip", 11, archive(t, "new"))
		before := f.listing()
		err := Apply(context.Background(), f.srv.Client(), p, f.exe, nil)
		want := fmt.Sprintf("Server Management 0.4.1 (%d) is already installed: restart Server Management", installed)
		if codeOf(err) != "not-newer" || err.Error() != want {
			t.Fatalf("installed %d: err = %v, want not-newer %q", installed, err, want)
		}
		if f.hits.Load() != 0 || !mapsEqual(before, f.listing()) {
			t.Fatalf("installed %d: downloaded or changed the disk", installed)
		}
	}
}

// A copy whose build cannot be read is not replaced: refused
// installed-unknown before any download.
func TestApplyRefusesWhenTheInstalledBuildIsUnknown(t *testing.T) {
	f := newFixture(t)
	f.unreadable()
	p := f.publish("s-11.zip", 11, archive(t, "new"))
	before := f.listing()
	err := Apply(context.Background(), f.srv.Client(), p, f.exe, nil)
	if codeOf(err) != "installed-unknown" || !strings.Contains(err.Error(), servermanagement.DownloadPage) {
		t.Fatalf("err = %v", err)
	}
	if f.hits.Load() != 0 || !mapsEqual(before, f.listing()) {
		t.Fatal("downloaded or changed the disk")
	}
}

// Review Focus 4: when the new program cannot be moved into place by the
// renames (on macOS, a filesystem that cannot exchange), the old one is
// put back, so there is never no program.
func TestApplyPutsTheOldProgramBackWhenTheSwapFails(t *testing.T) {
	f := newFixture(t)
	p := f.publish("s-11.zip", 11, archive(t, "new"))
	cannotExchange(t)
	calls := 0
	rename = func(from, to string) error {
		calls++
		if to == f.target && !strings.HasSuffix(from, ".old") {
			return errors.New("injected")
		}
		return os.Rename(from, to)
	}
	defer func() { rename = os.Rename }()
	err := Apply(context.Background(), f.srv.Client(), p, f.exe, nil)
	if codeOf(err) != "swap-failed" {
		t.Fatalf("err = %v", err)
	}
	if got, _ := os.ReadFile(f.exe); string(got) != oldContent {
		t.Fatalf("the program is %q", got)
	}
	entries, _ := os.ReadDir(f.dir)
	if len(entries) != 1 {
		t.Fatalf("the directory holds %d entries", len(entries))
	}
}

func TestSwapStrategies(t *testing.T) {
	t.Run("aside, removing the old copy", func(t *testing.T) {
		dir := t.TempDir()
		target, next := filepath.Join(dir, "A.app"), filepath.Join(dir, "stage", "B.app")
		writeFile(t, filepath.Join(target, "x"), "old", 0o644)
		writeFile(t, filepath.Join(next, "x"), "new", 0o644)
		writeFile(t, filepath.Join(target+".old", "x"), "stale", 0o644)
		if err := swapAside(next, target, true); err != nil {
			t.Fatal(err)
		}
		if got, _ := os.ReadFile(filepath.Join(target, "x")); string(got) != "new" {
			t.Fatalf("%q", got)
		}
		if _, err := os.Stat(target + ".old"); !os.IsNotExist(err) {
			t.Fatalf(".old: %v", err)
		}
	})
	t.Run("aside, keeping the old copy for the next start", func(t *testing.T) {
		dir := t.TempDir()
		target, next := filepath.Join(dir, "s.exe"), filepath.Join(dir, "new.exe")
		writeFile(t, target, "old", 0o755)
		writeFile(t, next, "new", 0o755)
		if err := swapAside(next, target, false); err != nil {
			t.Fatal(err)
		}
		if got, _ := os.ReadFile(target); string(got) != "new" {
			t.Fatalf("%q", got)
		}
		if got, _ := os.ReadFile(target + ".old"); string(got) != "old" {
			t.Fatalf(".old: %q", got)
		}
	})
	t.Run("over", func(t *testing.T) {
		dir := t.TempDir()
		target, next := filepath.Join(dir, "s"), filepath.Join(dir, "new")
		writeFile(t, target, "old", 0o755)
		writeFile(t, next, "new", 0o600)
		if err := swapOver(next, target); err != nil {
			t.Fatal(err)
		}
		info, err := os.Stat(target)
		if got, _ := os.ReadFile(target); string(got) != "new" || err != nil || (runtime.GOOS != "windows" && info.Mode().Perm() != 0o755) {
			t.Fatalf("%q %v %v", got, info.Mode(), err)
		}
		if _, err := os.Stat(target + ".old"); !os.IsNotExist(err) {
			t.Fatalf(".old: %v", err)
		}
	})
}

// A leftover .old copy the swap cannot remove is its own error, naming the
// copy, and nothing is swapped.
func TestSwapAsideNamesALeftoverItCannotRemove(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("a read-only directory stops removal only for a user other than root, and not on Windows")
	}
	dir := t.TempDir()
	target, next := filepath.Join(dir, "s.exe"), filepath.Join(dir, "new.exe")
	writeFile(t, target, "old", 0o755)
	writeFile(t, next, "new", 0o755)
	writeFile(t, filepath.Join(target+".old", "held"), "held", 0o644)
	if err := os.Chmod(target+".old", 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(target+".old", 0o755) })
	err := swapAside(next, target, false)
	var le *leftoverError
	if !errors.As(err, &le) || le.path != target+".old" {
		t.Fatalf("err = %v", err)
	}
	if got, _ := os.ReadFile(target); string(got) != "old" {
		t.Fatalf("the program is %q", got)
	}
}

// A Windows swap that cannot remove the previous .exe.old (an MCP server
// started before the last update still runs from it) says to quit Server
// Management and any agent using its MCP server, then update again; any other
// failure, or the same one elsewhere, keeps the plain message.
func TestSwapFailedNamesTheMCPHoldingTheOldCopyOnWindows(t *testing.T) {
	held := &leftoverError{path: `C:\Tools\hyperdrop-server-management.exe.old`, err: errors.New("Access is denied.")}
	e := swapFailed("windows", held)
	if e.Code != "swap-failed" || !errors.Is(e, held) {
		t.Fatalf("%+v", e)
	}
	for _, want := range []string{`hyperdrop-server-management.exe.old`, "still in use", "quit Server Management and any agent using its MCP server", "run the update again", "the running version is unchanged"} {
		if !strings.Contains(e.Message, want) {
			t.Errorf("the message lacks %q: %s", want, e.Message)
		}
	}
	for _, c := range []struct {
		goos string
		err  error
	}{{"windows", errors.New("rename failed")}, {"darwin", held}, {"linux", held}} {
		e := swapFailed(c.goos, c.err)
		if e.Code != "swap-failed" || strings.Contains(e.Message, "MCP") || !strings.Contains(e.Message, "the running version is unchanged") {
			t.Errorf("%s %v: %s", c.goos, c.err, e.Message)
		}
	}
}

func TestBundleDir(t *testing.T) {
	for exe, want := range map[string]string{
		"/Applications/HyperDrop Server Management.app/Contents/MacOS/hyperdrop-server-management":     "/Applications/HyperDrop Server Management.app",
		"/Applications/HyperDrop Server Management.app.old/Contents/MacOS/hyperdrop-server-management": "/Applications/HyperDrop Server Management.app.old",
		"/Users/me/dev/hyperdrop-server-management":                                                    "",
		"/Users/me/Contents/MacOS/hyperdrop-server-management":                                         "",
		"/Users/me/X.app/MacOS/hyperdrop-server-management":                                            "",
	} {
		if got := bundleDir(exe); got != want {
			t.Errorf("bundleDir(%q) = %q, want %q", exe, got, want)
		}
	}
}
