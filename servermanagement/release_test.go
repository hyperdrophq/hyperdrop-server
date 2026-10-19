package servermanagement_test

import (
	"archive/zip"
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"hyperdrop/core/serversig"
	"hyperdrop/servermanagement"
	"hyperdrop/servermanagement/update"
)

// managementArchiveKeys are the downloads every release measures besides
// the Linux packages (servermanagement.PackageKeys): the disk image and the
// three standalone archives. A signed release adds macos-update, the zipped
// bundle a Mac installs as its update.
var managementArchiveKeys = []string{"macos", "windows-amd64", "linux-amd64", "linux-arm64"}

// releaseSiteEnv names the directory the release guard reads in place of
// the website's; servermanagement/release.sh points it at its staging copy.
const releaseSiteEnv = "HYPERDROP_SERVER_MANAGEMENT_RELEASE_SITE"

// The website's Server Management manifest leads with this module's version and
// build. Once servermanagement/release.sh has filled the entry, every download is
// measured and present, the disk image is notarized and each download, the
// macOS update zip among them, carries its release name and a signature
// that verifies under update.TrustedKeys over the committed bytes. An entry the script has not filled yet (the bump
// before the release run) is skipped. With
// HYPERDROP_SERVER_MANAGEMENT_RELEASE_SITE set it reads that directory instead.
func TestWebsiteReleaseMatchesServerManagement(t *testing.T) {
	dir := "../website/downloads/server-management"
	if v := os.Getenv(releaseSiteEnv); v != "" {
		dir = v
	}
	skip, err := checkManagementRelease(dir, servermanagement.Version, servermanagement.Build, update.TrustedKeys)
	if err != nil {
		t.Fatal(err)
	}
	if skip != "" {
		t.Skip(skip)
	}
	fmt.Println("website carries Server Management", servermanagement.Version, "build", servermanagement.Build)
}

// releaseArchiveName is the name release.sh gives the download under key:
// the disk image for macos, servermanagement.PackageName for a Linux
// package, update.ArchiveName for the others.
func releaseArchiveName(key, version string, build int) string {
	if key == "macos" {
		return fmt.Sprintf("HyperDropServerManagement-%s-%d.dmg", version, build)
	}
	if name := servermanagement.PackageName(key, version, build); name != "" {
		return name
	}
	return update.ArchiveName(key, version, build)
}

// checkManagementRelease is the release guard over the site directory dir for
// version and build, verifying signatures under keys. A non-empty skip
// means the newest entry has no archives yet.
func checkManagementRelease(dir, version string, build int, keys []string) (skip string, err error) {
	data, err := os.ReadFile(filepath.Join(dir, "releases.json"))
	if err != nil {
		return "", err
	}
	var m update.Manifest
	if err := json.Unmarshal(data, &m); err != nil || len(m.Releases) == 0 {
		return "", fmt.Errorf("manifest: %v", err)
	}
	newest := m.Releases[0]
	if newest.Version != version || newest.Build != build || len(newest.Notes) == 0 {
		return "", fmt.Errorf("manifest leads with %s (%d); version.go says %s (%d); add the entry with its notes", newest.Version, newest.Build, version, build)
	}
	if len(newest.Archives) == 0 {
		return fmt.Sprintf("Server Management %s (%d) has no archives yet; servermanagement/release.sh measures and signs them", newest.Version, newest.Build), nil
	}
	{
		var raw struct {
			Releases []struct {
				Archives map[string]map[string]any `json:"archives"`
			} `json:"releases"`
		}
		if err := json.Unmarshal(data, &raw); err != nil {
			return "", fmt.Errorf("manifest: %v", err)
		}
		if raw.Releases[0].Archives["macos"]["notarized"] != true {
			return "", fmt.Errorf("Server Management %s (%d) is not notarized: an ad hoc run's macOS update fails every Mac's Apple signature check; release from a Mac with the Developer ID identity and the hyperdrop-notary profile", newest.Version, newest.Build)
		}
	}
	archiveKeys := append(append(append([]string(nil), managementArchiveKeys...), "macos-update"), servermanagement.PackageKeys...)
	for _, key := range archiveKeys {
		a, ok := newest.Archives[key]
		if !ok || a.Archive == "" || a.Length == 0 || a.SHA256 == "" {
			return "", fmt.Errorf("%s is not measured; run servermanagement/release.sh", key)
		}
		if a.Archive != filepath.Base(a.Archive) {
			return "", fmt.Errorf("%s names a path: %s", key, a.Archive)
		}
		if strings.TrimSpace(a.Signature) == "" {
			return "", fmt.Errorf("%s (%s) carries no signature; run servermanagement/release.sh", key, a.Archive)
		}
		if want := releaseArchiveName(key, newest.Version, newest.Build); a.Archive != want {
			return "", fmt.Errorf("%s lists %s, not its release name %s, so no Server Management would install it", key, a.Archive, want)
		}
		b, err := os.ReadFile(filepath.Join(dir, a.Archive))
		if err != nil {
			return "", fmt.Errorf("%s: %v", key, err)
		}
		if bytes.Contains(b[:min(len(b), 64)], []byte("git-lfs.github.com/spec")) {
			return "", fmt.Errorf("%s is a Git LFS pointer, so neither its size nor its signature can be checked; brew install git-lfs && git lfs pull", a.Archive)
		}
		if int64(len(b)) != a.Length {
			return "", fmt.Errorf("%s is %d bytes, the manifest says %d", a.Archive, len(b), a.Length)
		}
		sum := sha256.Sum256(b)
		if got := hex.EncodeToString(sum[:]); got != a.SHA256 {
			return "", fmt.Errorf("%s digests to %s, the manifest says %s", a.Archive, got, a.SHA256)
		}
		if err := update.Verify(keys, []byte(a.Signature), b, a.Archive, newest.Build); err != nil {
			return "", fmt.Errorf("%s: %v", a.Archive, err)
		}
		sig, err := os.ReadFile(filepath.Join(dir, a.Archive+".sig"))
		if err != nil {
			return "", fmt.Errorf("%s.sig is not committed beside the archive: %v", a.Archive, err)
		}
		if strings.TrimSpace(string(sig)) != a.Signature {
			return "", fmt.Errorf("%s.sig differs from the manifest's signature", a.Archive)
		}
		if key == "windows-amd64" {
			if err := checkWindowsProgram(b, keys, newest.Build); err != nil {
				return "", fmt.Errorf("%s: %v", a.Archive, err)
			}
		}
	}
	return "", nil
}

// firstSignedProgramBuild is the first build whose Windows archive carries
// the program's own signature beside it, which the HyperDrop app checks
// before it opens Server Management's scheme.
const firstSignedProgramBuild = 14

// checkWindowsProgram requires a Windows archive's hyperdrop-server-management.exe.sig
// to verify over the program beside it under keys
// (serversig.VerifyManagementProgram), and its presence from
// firstSignedProgramBuild on.
func checkWindowsProgram(archive []byte, keys []string, build int) error {
	zr, err := zip.NewReader(bytes.NewReader(archive), int64(len(archive)))
	if err != nil {
		return fmt.Errorf("not a zip: %v", err)
	}
	read := func(name string) ([]byte, bool, error) {
		for _, f := range zr.File {
			if f.Name != name {
				continue
			}
			rc, err := f.Open()
			if err != nil {
				return nil, true, err
			}
			defer rc.Close()
			b, err := io.ReadAll(rc)
			return b, true, err
		}
		return nil, false, nil
	}
	program, ok, err := read("hyperdrop-server-management.exe")
	if err != nil || !ok {
		return fmt.Errorf("holds no hyperdrop-server-management.exe: %v", err)
	}
	sig, ok, err := read("hyperdrop-server-management.exe.sig")
	if err != nil {
		return err
	}
	if !ok {
		if build >= firstSignedProgramBuild {
			return errors.New("holds no hyperdrop-server-management.exe.sig; release.sh signs the program with -management -sign <exe> -program")
		}
		return nil
	}
	return serversig.VerifyManagementProgram(keys, sig, program)
}

// record-archives.py is the release's manifest writer: every archive it
// records carries the length, the SHA-256 and the .sig content beside it,
// the disk image carries notarized, and the result reads as update.Manifest
// with signatures that verify. An archive without its .sig is refused and
// the manifest is left as it was.
func TestTheReleaseManifestWriterRecordsSignatures(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 is not installed")
	}
	site := t.TempDir()
	unfilled, manifest := unfilledManifest, filepath.Join(site, "releases.json")
	keys, archives := writeSignedArchives(t, site, releaseNames)
	names := releaseNames
	args := append([]string{"record-archives.py", site, "true"}, archives...)

	missing := append(append([]string(nil), args...), "extra", "absent.zip")
	if err := os.WriteFile(filepath.Join(site, "absent.zip"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("python3", missing...).CombinedOutput(); err == nil {
		t.Fatalf("an archive without its .sig was recorded: %s", out)
	}
	if got, _ := os.ReadFile(manifest); string(got) != unfilled {
		t.Fatalf("a refused run rewrote the manifest: %s", got)
	}

	if out, err := exec.Command("python3", args...).CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	data, err := os.ReadFile(manifest)
	if err != nil {
		t.Fatal(err)
	}
	var m update.Manifest
	if err := json.Unmarshal(data, &m); err != nil || len(m.Releases) != 2 {
		t.Fatalf("manifest: %v %s", err, data)
	}
	newest := m.Releases[0]
	if len(newest.Archives) != len(names) || m.Releases[1].Archives != nil {
		t.Fatalf("archives recorded: %+v", m.Releases)
	}
	for key, name := range names {
		a := newest.Archives[key]
		body, err := os.ReadFile(filepath.Join(site, name))
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(body)
		if a.Archive != name || a.Length != int64(len(body)) || a.SHA256 != hex.EncodeToString(sum[:]) {
			t.Fatalf("%s recorded as %+v", key, a)
		}
		if err := update.Verify(keys, []byte(a.Signature), body, name, 99); err != nil {
			t.Fatalf("%s: %v", key, err)
		}
		if strings.ContainsAny(a.Signature, "\n ") {
			t.Fatalf("%s: the signature keeps the .sig file's whitespace: %q", key, a.Signature)
		}
	}
	var raw struct {
		Releases []struct {
			Archives map[string]map[string]any `json:"archives"`
		} `json:"releases"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		t.Fatal(err)
	}
	if raw.Releases[0].Archives["macos"]["notarized"] != true {
		t.Fatalf("the disk image does not record notarized: %v", raw.Releases[0].Archives["macos"])
	}
}

// unfilledManifest is a site manifest whose newest entry, 9.9.9 (99), has
// no archives yet.
const unfilledManifest = `{"releases":[{"version":"9.9.9","build":99,"date":"2026-09-28","notes":["n"]},{"version":"9.9.8","build":98,"notes":["o"]}]}`

// releaseNames are the release's archive names for 9.9.9 (99), by key.
var releaseNames = map[string]string{
	"macos":           "HyperDropServerManagement-9.9.9-99.dmg",
	"macos-update":    "HyperDropServerManagement-9.9.9-99-macos.zip",
	"windows-amd64":   "server-management-9.9.9-99-windows-amd64.zip",
	"linux-amd64":     "server-management-9.9.9-99-linux-amd64.zip",
	"linux-arm64":     "server-management-9.9.9-99-linux-arm64.zip",
	"linux-amd64-deb": "hyperdrop-server-management_9.9.9-99_amd64.deb",
	"linux-arm64-deb": "hyperdrop-server-management_9.9.9-99_arm64.deb",
	"linux-amd64-rpm": "hyperdrop-server-management-9.9.9-99.x86_64.rpm",
	"linux-arm64-rpm": "hyperdrop-server-management-9.9.9-99.aarch64.rpm",
}

// writeSignedArchives writes unfilledManifest and, for each release key
// names lists, the archive and its .sig for build 99 under a fresh key into
// site. It
// answers that key's public half and the KEY NAME pairs record-archives.py
// takes, in release order.
func writeSignedArchives(t *testing.T, site string, names map[string]string) (keys, archives []string) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(site, "releases.json"), []byte(unfilledManifest), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, key := range append([]string{"macos", "macos-update", "windows-amd64", "linux-amd64", "linux-arm64"}, servermanagement.PackageKeys...) {
		name, ok := names[key]
		if !ok {
			continue
		}
		body := []byte("archive " + name)
		if key == "windows-amd64" {
			body = windowsArchive(t, priv)
		}
		if err := os.WriteFile(filepath.Join(site, name), body, 0o644); err != nil {
			t.Fatal(err)
		}
		sig, err := serversig.SignManagement(priv, name, 99, body)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(site, name+".sig"), sig, 0o644); err != nil {
			t.Fatal(err)
		}
		archives = append(archives, key, name)
	}
	return []string{base64.StdEncoding.EncodeToString(pub)}, archives
}

// The release guard passes a notarized release whose archives carry their
// canonical names, and refuses one recorded from an ad hoc run
// (notarized: false), whose macOS update would fail every Mac's Apple
// signature check, and one whose archive is listed under another
// platform's name, which no Server Management would plan.
func TestTheReleaseGuardRefusesAnUnnotarizedOrMisnamedRelease(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 is not installed")
	}
	record := func(t *testing.T, notarized string, names map[string]string) (string, []string) {
		site := t.TempDir()
		keys, archives := writeSignedArchives(t, site, names)
		args := append([]string{"record-archives.py", site, notarized}, archives...)
		if out, err := exec.Command("python3", args...).CombinedOutput(); err != nil {
			t.Fatalf("%v: %s", err, out)
		}
		return site, keys
	}
	site, keys := record(t, "true", releaseNames)
	if skip, err := checkManagementRelease(site, "9.9.9", 99, keys); err != nil || skip != "" {
		t.Fatalf("a notarized release: %q %v", skip, err)
	}
	site, keys = record(t, "false", releaseNames)
	if _, err := checkManagementRelease(site, "9.9.9", 99, keys); err == nil || !strings.Contains(err.Error(), "notarized") {
		t.Fatalf("an ad hoc release passed the guard: %v", err)
	}
	for key, name := range map[string]string{
		"linux-arm64":     "server-management-9.9.9-99-linux-amd64.zip",
		"macos-update":    "HyperDropServerManagement-9.9.8-99-macos.zip",
		"macos":           "HyperDropServerManagement-9.9.9-98.dmg",
		"linux-arm64-rpm": "hyperdrop-server-management-9.9.9-99.x86_64.rpm",
	} {
		names := maps.Clone(releaseNames)
		names[key] = name
		if key == "linux-arm64" {
			delete(names, "linux-amd64")
			names["linux-amd64"] = "server-management-9.9.9-99-linux-arm64.zip"
		}
		site, keys = record(t, "true", names)
		if _, err := checkManagementRelease(site, "9.9.9", 99, keys); err == nil || !strings.Contains(err.Error(), name) {
			t.Errorf("%s listed under %s passed the guard: %v", name, key, err)
		}
	}
}

// Every release carries every Linux package: one left out is refused by
// its key.
func TestTheReleaseGuardRequiresTheLinuxPackages(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 is not installed")
	}
	for _, missing := range servermanagement.PackageKeys {
		site := t.TempDir()
		names := maps.Clone(releaseNames)
		delete(names, missing)
		keys, archives := writeSignedArchives(t, site, names)
		args := append([]string{"record-archives.py", site, "true"}, archives...)
		if out, err := exec.Command("python3", args...).CombinedOutput(); err != nil {
			t.Fatalf("%v: %s", err, out)
		}
		if _, err := checkManagementRelease(site, "9.9.9", 99, keys); err == nil || !strings.Contains(err.Error(), missing) {
			t.Errorf("a release without %s passed the guard: %v", missing, err)
		}
	}
}

// Every release is a signed, notarized release, the first build included:
// a build-1 entry whose archives are measured but unsigned and whose image
// is not notarized is refused like any other.
func TestTheReleaseGuardHoldsTheFirstBuildToTheSameRules(t *testing.T) {
	site := t.TempDir()
	names := map[string]string{
		"macos":         "HyperDropServerManagement-1.0.0-1.dmg",
		"macos-update":  "HyperDropServerManagement-1.0.0-1-macos.zip",
		"windows-amd64": "server-management-1.0.0-1-windows-amd64.zip",
		"linux-amd64":   "server-management-1.0.0-1-linux-amd64.zip",
		"linux-arm64":   "server-management-1.0.0-1-linux-arm64.zip",
	}
	archives := map[string]map[string]any{}
	for key, name := range names {
		data := []byte("archive " + name)
		if err := os.WriteFile(filepath.Join(site, name), data, 0o644); err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(data)
		archives[key] = map[string]any{"archive": name, "length": len(data), "sha256": hex.EncodeToString(sum[:])}
	}
	archives["macos"]["notarized"] = false
	manifest, _ := json.Marshal(map[string]any{"releases": []map[string]any{{
		"version": "1.0.0", "build": 1, "date": "2026-10-01", "notes": []string{"Initial release."}, "archives": archives}}})
	if err := os.WriteFile(filepath.Join(site, "releases.json"), manifest, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := checkManagementRelease(site, "1.0.0", 1, []string{}); err == nil {
		t.Fatal("an unnotarized, unsigned build-1 release passed the guard")
	}
}

// windowsArchive is a Windows standalone archive whose program carries its
// own signature under priv, as release.sh packs it.
func windowsArchive(t *testing.T, priv ed25519.PrivateKey, skip ...string) []byte {
	t.Helper()
	program := []byte("program bytes")
	files := map[string][]byte{
		"hyperdrop-server-management.exe":     program,
		"hyperdrop-server-management.exe.sig": serversig.SignManagementProgram(priv, program),
		"README.txt":                          []byte("readme\r\n"),
	}
	for _, name := range skip {
		delete(files, name)
	}
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, b := range files {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		w.Write(b)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// A Windows archive from firstSignedProgramBuild on carries a program
// signature that verifies; one without it, or signed by another key, is
// refused, and an earlier build's archive without it passes.
func TestTheReleaseGuardChecksTheWindowsProgramSignature(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	keys := []string{base64.StdEncoding.EncodeToString(pub)}
	if err := checkWindowsProgram(windowsArchive(t, priv), keys, 99); err != nil {
		t.Fatalf("a signed program was refused: %v", err)
	}
	unsigned := windowsArchive(t, priv, "hyperdrop-server-management.exe.sig")
	if err := checkWindowsProgram(unsigned, keys, firstSignedProgramBuild); err == nil {
		t.Fatal("an unsigned program passed")
	}
	if err := checkWindowsProgram(unsigned, keys, firstSignedProgramBuild-1); err != nil {
		t.Fatalf("an earlier build's unsigned program was refused: %v", err)
	}
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	if err := checkWindowsProgram(windowsArchive(t, other), keys, 99); err == nil {
		t.Fatal("a program signed by another key passed")
	}
}
