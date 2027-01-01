package update

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strings"

	"hyperdrop/core/pqsig"
	"hyperdrop/core/serversig"
	"hyperdrop/servermanagement"
)

// Plan is one archive Apply installs: the release it belongs to and the
// manifest's facts about it.
type Plan struct {
	Version string
	Build   int
	// Archive is the archive's file name, the name its signature covers.
	Archive   string
	URL       string
	SHA256    string
	Signature string
	Length    int64
}

// CodedError is a refusal of Apply with its machine code: not-writable,
// not-bundled, not-newer, installed-unknown, download-failed, bad-length,
// bad-hash, bad-signature, bad-archive, bad-apple-signature or
// swap-failed.
type CodedError struct {
	Code    string `json:"code"`
	Message string `json:"message"`
	err     error
}

func (e *CodedError) Error() string { return e.Message }
func (e *CodedError) Unwrap() error { return e.err }

func refuse(code string, err error, format string, args ...any) *CodedError {
	return &CodedError{Code: code, Message: fmt.Sprintf(format, args...), err: err}
}

const (
	// maxArchive is the largest archive Apply downloads, whatever the
	// manifest says; a release archive is under 50 MB.
	maxArchive = 300 << 20
	// maxUnpacked bounds what one archive unpacks to.
	maxUnpacked = 1 << 30
	// stagingPrefix names every file and directory Apply creates beside
	// the target: the download, the unpacked archive and the write probe.
	stagingPrefix = ".hyperdrop-server-management-update-"
	// bundleProgram is the executable inside a Mac bundle.
	bundleProgram = "hyperdrop-server-management"
)

// runningBuild, installedRelease, appleSignature, rename and relaunch are
// the running build, the reader of the installed copy's version and build
// (installedAt), the macOS code signature check, the rename every swap goes
// through and the relaunch; tests replace them.
var (
	runningBuild     = servermanagement.Build
	installedRelease = installedAt
	appleSignature   = checkAppleSignature
	rename           = os.Rename
	relaunch         = startRelaunch
)

// platformKey is the manifest's archive key for a platform, or "" when no
// update archive is published for it. A Mac installs macos-update, the
// zipped bundle, never the disk image.
func platformKey(goos, goarch string) string {
	switch goos + "/" + goarch {
	case "darwin/arm64", "darwin/amd64":
		return "macos-update"
	case "windows/amd64":
		return "windows-amd64"
	case "linux/amd64", "linux/arm64":
		return "linux-" + goarch
	}
	return ""
}

// ArchiveName is the release's name for the archive under key, for the
// release version and build: HyperDropServerManagement-<version>-<build>-macos.zip
// for macos-update, server-management-<version>-<build>-<key>.zip for
// windows-amd64, linux-amd64 and linux-arm64, and "" for any other key.
// The signature covers the name, so the name binds an archive to its
// platform, version and build.
func ArchiveName(key, version string, build int) string {
	switch key {
	case "macos-update":
		return fmt.Sprintf("HyperDropServerManagement-%s-%d-macos.zip", version, build)
	case "windows-amd64", "linux-amd64", "linux-arm64":
		return fmt.Sprintf("server-management-%s-%d-%s.zip", version, build, key)
	}
	return ""
}

// PlanFor picks the release to install on goos/goarch over runningBuild:
// the highest build above it with a signed archive for the platform. An
// archive without a signature, a length or a hash, or listed under any name
// but ArchiveName for the platform and its entry's version and build (and
// that a plain file name), is skipped. The archive's URL is its name resolved against the manifest's
// directory (m.URL, or servermanagement.ManifestURL when m.URL is empty). False:
// nothing newer is published for this platform.
func PlanFor(m Manifest, goos, goarch string, runningBuild int) (Plan, bool) {
	key := platformKey(goos, goarch)
	if key == "" {
		return Plan{}, false
	}
	base := m.URL
	if base == "" {
		base = servermanagement.ManifestURL
	}
	baseURL, err := url.Parse(base)
	if err != nil || !baseURL.IsAbs() {
		return Plan{}, false
	}
	var best Plan
	found := false
	for _, r := range m.Releases {
		if r.Build <= runningBuild || (found && r.Build <= best.Build) {
			continue
		}
		a, ok := r.Archives[key]
		if !ok || strings.TrimSpace(a.Signature) == "" || a.SHA256 == "" || a.Length <= 0 || a.Archive != ArchiveName(key, r.Version, r.Build) || !plainName(a.Archive) {
			continue
		}
		best = Plan{Version: r.Version, Build: r.Build, Archive: a.Archive,
			URL:    baseURL.ResolveReference(&url.URL{Path: a.Archive}).String(),
			SHA256: a.SHA256, Signature: a.Signature, Length: a.Length}
		found = true
	}
	return best, found
}

// plainName reports whether name is one file name: no directory part, no
// dot segment, no control character.
func plainName(name string) bool {
	if name == "" || name == "." || name == ".." || strings.ContainsAny(name, `/\`) {
		return false
	}
	for _, r := range name {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

// Apply installs p over the running Server Management, whose executable is exe.
// The target is the bundle holding exe on macOS (a binary outside one is
// refused not-bundled) and exe itself elsewhere. In order: a build no newer
// than the running one is refused not-newer; so is a build no newer than
// the copy installed at the target now (installedAt), which another
// window or the command line may have updated since this process started,
// and a copy whose build cannot be read is refused installed-unknown; a
// directory that cannot be written is refused before any download, then the archive is downloaded beside the
// target (at most Length plus one byte, never past maxArchive), its length,
// SHA-256 and signature (TrustedKeys over its name and build) are checked, and
// so is the ML-DSA signature published beside it when there is one,
// it is unpacked beside the target, and on macOS the unpacked bundle must
// carry the release team's Apple signature. Every refusal leaves the disk
// as it was. The swap then puts the new copy in place (swap_<os>.go); a
// failed swap puts the old copy back. Apply does not relaunch: the caller
// reports the result and calls Relaunch. progress, when not nil, receives
// one line per step.
func Apply(ctx context.Context, client *http.Client, p Plan, exe string, progress func(string)) error {
	say := func(format string, args ...any) {
		if progress != nil {
			progress(fmt.Sprintf(format, args...))
		}
	}
	if resolved, err := filepath.EvalSymlinks(exe); err == nil {
		exe = resolved
	}
	target, err := installTarget(exe)
	if err != nil {
		return err
	}
	if p.Build <= runningBuild {
		return refuse("not-newer", nil, "build %d is not newer than the running build %d", p.Build, runningBuild)
	}
	if v, b, err := installedRelease(target); err != nil {
		return refuse("installed-unknown", err, "the build of the Server Management installed at %s cannot be read (%v), so it is not replaced: download the new version from %s", target, err, servermanagement.DownloadPage)
	} else if b >= p.Build {
		return refuse("not-newer", nil, "Server Management %s (%d) is already installed: restart Server Management", v, b)
	}
	if p.Length <= 0 || p.Length > maxArchive {
		return refuse("bad-length", nil, "the manifest gives %s a length of %d bytes, outside 1 to %d", p.Archive, p.Length, int64(maxArchive))
	}
	dir := filepath.Dir(target)
	if err := canReplace(target); err != nil {
		return notWritable(dir, err)
	}

	say("Downloading Server Management %s (%d)", p.Version, p.Build)
	archivePath, err := download(ctx, client, p, dir)
	if err != nil {
		return err
	}
	defer os.Remove(archivePath)

	say("Verifying the download")
	data, err := os.ReadFile(archivePath)
	if err != nil {
		return refuse("download-failed", err, "the download of %s could not be read back: %v", p.Archive, err)
	}
	if err := Verify(TrustedKeys, []byte(p.Signature), data, p.Archive, p.Build); err != nil {
		return refuse("bad-signature", err, "%v", err)
	}
	mldsa, err := secondSignature(ctx, client, p)
	if err == nil {
		_, err = serversig.CheckManagementMLDSA(TrustedKeysMLDSA, mldsa, p.Archive, p.Build, data)
	}
	if err != nil {
		return refuse("bad-signature", err, "%s: %v", p.Archive, err)
	}
	stage, err := os.MkdirTemp(dir, stagingPrefix+"*")
	if err != nil {
		return notWritable(dir, err)
	}
	defer os.RemoveAll(stage)
	if err := unzip(data, stage); err != nil {
		return refuse("bad-archive", err, "%s could not be unpacked: %v", p.Archive, err)
	}
	next, err := unpacked(stage)
	if err != nil {
		return err
	}

	say("Installing Server Management %s (%d)", p.Version, p.Build)
	if err := install(next, target); err != nil {
		return swapFailed(runtime.GOOS, err)
	}
	return nil
}

// leftoverError is a previous update's .old copy the swap could not remove
// before moving the running copy aside.
type leftoverError struct {
	path string
	err  error
}

func (e *leftoverError) Error() string {
	return fmt.Sprintf("the previous copy %s could not be removed: %v", e.path, e.err)
}
func (e *leftoverError) Unwrap() error { return e.err }

// swapFailed is the swap-failed refusal for err on goos. On Windows a
// leftover .exe.old that cannot be removed is still running, most likely as
// an MCP server an agent started before the last update, so the message
// says to quit Server Management and any agent using its MCP server and run the
// update again.
func swapFailed(goos string, err error) *CodedError {
	var le *leftoverError
	if goos == "windows" && errors.As(err, &le) {
		return refuse("swap-failed", err, "the previous version %s is still in use, most likely by an MCP server an agent started before the last update: quit Server Management and any agent using its MCP server, then run the update again; the running version is unchanged", le.path)
	}
	return refuse("swap-failed", err, "the new version could not be moved into place (%v); the running version is unchanged", err)
}

// canReplace answers why target's directory (and, where the platform needs
// it, target itself) cannot be written: a probe file is created and
// removed.
func canReplace(target string) error {
	f, err := os.CreateTemp(filepath.Dir(target), stagingPrefix+"*.probe")
	if err != nil {
		return err
	}
	name := f.Name()
	f.Close()
	os.Remove(name)
	return targetWritable(target)
}

func notWritable(dir string, err error) *CodedError {
	return refuse("not-writable", err, "Server Management cannot replace itself in %s (%v): download the new version from %s and install it in its place", dir, err, servermanagement.DownloadPage)
}

//lint:ignore U1000 only the Mac's swap refuses with it
func notBundled(exe string) *CodedError {
	return refuse("not-bundled", nil, "%s is not inside a Server Management app bundle, so it cannot replace itself: download the new version from %s", exe, servermanagement.DownloadPage)
}

// download GETs p.URL into a temp file in dir and answers its path once the
// length and SHA-256 match p; any refusal removes the file.
func download(ctx context.Context, client *http.Client, p Plan, dir string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, p.URL, nil)
	if err != nil {
		return "", refuse("download-failed", err, "the download of %s failed: %v", p.Archive, err)
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", refuse("download-failed", err, "the download of %s failed: %v", p.Archive, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", refuse("download-failed", nil, "the download of %s failed: %s", p.Archive, resp.Status)
	}
	f, err := os.CreateTemp(dir, stagingPrefix+"*.download")
	if err != nil {
		return "", notWritable(dir, err)
	}
	name := f.Name()
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, h), io.LimitReader(resp.Body, p.Length+1))
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	fail := func(e *CodedError) (string, error) {
		os.Remove(name)
		return "", e
	}
	if err != nil {
		return fail(refuse("download-failed", err, "the download of %s failed: %v", p.Archive, err))
	}
	if n != p.Length {
		return fail(refuse("bad-length", nil, "the download of %s is %d bytes, the manifest says %d", p.Archive, n, p.Length))
	}
	if !strings.EqualFold(hex.EncodeToString(h.Sum(nil)), p.SHA256) {
		return fail(refuse("bad-hash", nil, "the SHA-256 of %s does not match the manifest", p.Archive))
	}
	return name, nil
}

// secondSignature reads the raw ML-DSA signature published beside p's archive,
// nil when it cannot be had: a missing one, which CheckManagementMLDSA judges.
// What came and is not a signature is refused.
func secondSignature(ctx context.Context, client *http.Client, p Plan) ([]byte, error) {
	return serversig.FetchMLDSA(ctx, p.Archive, func(ctx context.Context) ([]byte, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, p.URL+pqsig.Suffix, nil)
		if err != nil {
			return nil, err
		}
		resp, err := client.Do(req)
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return nil, errors.New(resp.Status)
		}
		return io.ReadAll(io.LimitReader(resp.Body, pqsig.MaxFile))
	})
}

// unzip writes the archive data under dest. Entries under __MACOSX/ and
// AppleDouble ._ files (ditto's resource forks) are skipped; an entry that
// is not local to dest, not a regular file or directory, or past
// maxUnpacked in total is refused.
func unzip(data []byte, dest string) error {
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return err
	}
	var total int64
	for _, f := range zr.File {
		name := strings.TrimSuffix(f.Name, "/")
		if strings.HasPrefix(name, "__MACOSX/") || name == "__MACOSX" || strings.HasPrefix(path.Base(name), "._") {
			continue
		}
		if name == "" || strings.Contains(name, `\`) || !filepath.IsLocal(filepath.FromSlash(name)) || name == "." {
			return fmt.Errorf("the entry %q is outside the archive", f.Name)
		}
		out := filepath.Join(dest, filepath.FromSlash(name))
		mode := f.Mode()
		if mode.IsDir() {
			if err := os.MkdirAll(out, 0o755); err != nil {
				return err
			}
			continue
		}
		if !mode.IsRegular() {
			return fmt.Errorf("the entry %q is not a regular file", f.Name)
		}
		if err := os.MkdirAll(filepath.Dir(out), 0o755); err != nil {
			return err
		}
		perm := mode.Perm()
		if perm == 0 {
			perm = 0o644
		}
		perm = (perm | 0o600) &^ 0o022
		n, err := writeEntry(f, out, perm, maxUnpacked-total)
		if err != nil {
			return err
		}
		total += n
	}
	return nil
}

func writeEntry(f *zip.File, out string, perm os.FileMode, room int64) (int64, error) {
	rc, err := f.Open()
	if err != nil {
		return 0, err
	}
	defer rc.Close()
	w, err := os.OpenFile(out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm)
	if err != nil {
		return 0, err
	}
	n, err := io.Copy(w, io.LimitReader(rc, room+1))
	if cerr := w.Close(); err == nil {
		err = cerr
	}
	if err == nil && n > room {
		err = errors.New("the archive unpacks past its size bound")
	}
	return n, err
}

// unpackedProgram is the program name at the top of an unpacked standalone
// archive, refused bad-archive when it is missing or not a regular file.
//
//lint:ignore U1000 only the Windows and Linux swaps call it
func unpackedProgram(stage, name string) (string, error) {
	p := filepath.Join(stage, name)
	if info, err := os.Lstat(p); err != nil || !info.Mode().IsRegular() {
		return "", refuse("bad-archive", err, "the archive does not hold %s", name)
	}
	return p, nil
}

// bundleDir is the app bundle directory holding exe
// (<bundle>/Contents/MacOS/<exe>), or "" when exe is not laid out that way.
// The bundle's name is not checked; callers check its extension.
func bundleDir(exe string) string {
	macos := filepath.Dir(exe)
	contents := filepath.Dir(macos)
	if filepath.Base(macos) != "MacOS" || filepath.Base(contents) != "Contents" {
		return ""
	}
	b := filepath.Dir(contents)
	if !strings.HasSuffix(b, ".app") && !strings.HasSuffix(b, ".app.old") {
		return ""
	}
	return b
}

// swapAside moves target to target.old, next into target's place, and
// removes target.old when removeOld is set (otherwise Recover removes it at
// the next start). A leftover target.old is removed first; one that cannot
// be removed is a *leftoverError and nothing is moved. When next cannot be
// moved into place, target.old is moved back.
func swapAside(next, target string, removeOld bool) error {
	old := target + ".old"
	if err := os.RemoveAll(old); err != nil {
		return &leftoverError{path: old, err: err}
	}
	if err := rename(target, old); err != nil {
		return err
	}
	if err := rename(next, target); err != nil {
		if rerr := rename(old, target); rerr != nil {
			return fmt.Errorf("%v; the previous copy stays at %s (%v)", err, old, rerr)
		}
		return err
	}
	if removeOld {
		os.RemoveAll(old)
	}
	return nil
}

// swapOver makes next executable and renames it over target in one step.
func swapOver(next, target string) error {
	if err := os.Chmod(next, 0o755); err != nil {
		return err
	}
	return rename(next, target)
}

// Relaunch starts the Server Management that exe now holds, with args: on macOS
// a new instance of its bundle through open(1), elsewhere exe itself. It
// does not wait for it.
func Relaunch(exe string, args ...string) error {
	return relaunch(exe, args...)
}

func startRelaunch(exe string, args ...string) error {
	cmd, err := relaunchCommand(exe, args...)
	if err != nil {
		return err
	}
	return cmd.Start()
}
