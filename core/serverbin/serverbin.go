// Package serverbin finds the gzipped Linux server binary a client ships to
// a box (an explicit path, a repo checkout, or the copy next to the
// executable) and its release signature. It holds no SSH code, so the
// desktop client can update a server over the API without linking any.
package serverbin

import (
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"

	"hyperdrop/core/pqsig"
	"hyperdrop/core/serversig"
)

// The server ships as a PREBUILT static binary (CGO_ENABLED=0), gzipped for
// the wire. Nothing is compiled on the target: that is what makes the
// provisioner distro-independent: no package manager, no toolchain, no
// on-box RAM budget for a Go build.

// envBinKey is the per-arch override, e.g. HYPERDROP_SERVER_BIN_ARM64.
func envBinKey(goarch string) string {
	return "HYPERDROP_SERVER_BIN_" + strings.ToUpper(goarch)
}

// BundledBinaryName is what the build script writes next to the CLI (and
// into the app bundle's Resources) for each arch.
func BundledBinaryName(goarch string) string {
	return "hyperdrop-server-linux-" + goarch + ".gz"
}

// LocateServerBinary returns the GZIPPED static server binary for goarch:
//
//  1. $HYPERDROP_SERVER_BIN_<ARCH>: an explicit path (dev, tests). Raw or
//     gzipped; raw is compressed on the fly.
//  2. a repo checkout (./server holds go.mod and main.go): cross-compile with
//     the local Go toolchain. Ahead of the bundled copy on purpose: in a source
//     tree the source is what you mean, and preferring the bundle silently
//     deploys the previous build.
//  3. next to the executable: the app bundle's Resources and the
//     ~/.local/bin CLI install both keep the two .gz files there.
func LocateServerBinary(getenv func(string) string, goarch string) ([]byte, error) {
	if getenv == nil {
		getenv = os.Getenv
	}
	if p := getenv(envBinKey(goarch)); p != "" {
		data, err := os.ReadFile(p)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", envBinKey(goarch), err)
		}
		return ensureGzip(data)
	}
	// A repo checkout wins over the bundled binary, and the order matters.
	//
	// build-app-xcode.sh writes hyperdrop-server-linux-<arch>.gz next to the
	// CLI, so if the bundled binary won, anyone who edited server/ and ran
	// `hyperdrop server update` from their checkout would ship the PREVIOUS build,
	// with every symptom pointing at code that was never deployed. Standing in
	// the source tree is an unambiguous statement that the source tree is
	// what you mean.
	if looksLikeCheckout("server") {
		return BuildServerBinary("server", goarch)
	}
	if exe, err := os.Executable(); err == nil {
		p := filepath.Join(filepath.Dir(exe), BundledBinaryName(goarch))
		if data, err := os.ReadFile(p); err == nil {
			return ensureGzip(data)
		}
	}
	return nil, fmt.Errorf("no %s server binary found: pass --binary with hyperdrop-server-<version>-linux-%s.gz from https://gethyperdrop.com/downloads/server/ (its .sig beside it), set %s, run from a repo checkout, or reinstall the app, which keeps %s next to the hyperdrop binary",
		goarch, goarch, envBinKey(goarch), BundledBinaryName(goarch))
}

// looksLikeCheckout reports whether dir is really the server source tree, not
// just something called "server". A bare directory name would send an ordinary
// user in the wrong folder into a build failure instead of the binary that
// shipped with their app.
func looksLikeCheckout(dir string) bool {
	fi, err := os.Stat(dir)
	if err != nil || !fi.IsDir() {
		return false
	}
	for _, f := range []string{"go.mod", "main.go"} {
		if st, err := os.Stat(filepath.Join(dir, f)); err != nil || st.IsDir() {
			return false
		}
	}
	return true
}

// SignatureName is what the build writes beside each bundled binary: its
// release signature (core/serversig), over the RAW binary.
func SignatureName(goarch string) string {
	return BundledBinaryName(goarch) + ".sig"
}

// LocateServerSignature returns the release signatures of the binary
// LocateServerBinary returned (gz), found in the same order:
//
//  1. $HYPERDROP_SERVER_BIN_<ARCH> plus ".sig".
//  2. a repo checkout: signed here, with the release key (SignServerBinary).
//  3. next to the executable: SignatureName.
//
// The ML-DSA signature is beside the other (pqsig.Suffix) and may be missing.
// A binary without the first cannot be installed over the API: the route
// refuses it and so does the box's root installer.
func LocateServerSignature(getenv func(string) string, goarch string, gz []byte) (serversig.Signatures, error) {
	if getenv == nil {
		getenv = os.Getenv
	}
	if p := getenv(envBinKey(goarch)); p != "" {
		return readSignatures(p)
	}
	if looksLikeCheckout("server") {
		return SignServerBinary(getenv, "server", goarch, gz)
	}
	exe, err := os.Executable()
	if err != nil {
		return serversig.Signatures{}, err
	}
	return readSignatures(filepath.Join(filepath.Dir(exe), BundledBinaryName(goarch)))
}

// SignServerBinary signs a binary built from serverDir with the release keys,
// naming the version serverDir's main.go declares. Only the release Mac holds
// them, so anywhere else a server built from source cannot be installed
// over the API.
func SignServerBinary(getenv func(string) string, serverDir, goarch string, gz []byte) (serversig.Signatures, error) {
	var none serversig.Signatures
	key, err := serversig.LoadKey(getenv)
	if errors.Is(err, serversig.ErrNoKey) {
		return none, fmt.Errorf("a server built from source is unsigned: the release signing key (%s) is not on this machine", serversig.DefaultKeyPath())
	}
	if err != nil {
		return none, err
	}
	version, err := serversig.SourceVersion(serverDir)
	if err != nil {
		return none, err
	}
	raw, err := serversig.Raw(gz)
	if err != nil {
		return none, err
	}
	file, err := serversig.Sign(key, version, goarch, raw)
	if err != nil {
		return none, err
	}
	mldsa, err := serversig.SignMLDSA(serversig.KeyPath(getenv), key, serversig.TrustedKeys, serversig.TrustedKeysMLDSA, pqsig.ServerBinary, serversig.SignedStatement(file))
	if err != nil {
		return none, err
	}
	return serversig.Signatures{File: file, MLDSA: mldsa}, nil
}

// readSignatures reads the signatures beside the binary at path.
func readSignatures(path string) (serversig.Signatures, error) {
	file, err := os.ReadFile(path + ".sig")
	if errors.Is(err, os.ErrNotExist) {
		return serversig.Signatures{}, fmt.Errorf("the server binary has no release signature beside it (%s.sig)", path)
	}
	if err != nil {
		return serversig.Signatures{}, err
	}
	mldsa, err := serversig.ReadMLDSA(path)
	return serversig.Signatures{File: file, MLDSA: mldsa}, err
}

// ServerBinaryLoader adapts LocateServerBinary to Provisioner.ServerBinary,
// caching per arch so a create-then-adopt run doesn't compile twice.
func ServerBinaryLoader(getenv func(string) string) func(string) ([]byte, error) {
	var mu sync.Mutex
	cache := map[string][]byte{}
	return func(goarch string) ([]byte, error) {
		mu.Lock()
		defer mu.Unlock()
		if b, ok := cache[goarch]; ok {
			return b, nil
		}
		b, err := LocateServerBinary(getenv, goarch)
		if err != nil {
			return nil, err
		}
		cache[goarch] = b
		return b, nil
	}
}

// ReleaseBuildFlags and ReleaseBuildEnv are platforms/linux/build-server.sh's
// build, the one every published server binary comes from: no source path,
// no version-control stamp, every variable that changes the bytes fixed.
// That script also pins the toolchain to server/go.mod's go line; this build
// runs on the installed go.
var (
	ReleaseBuildFlags = []string{"-trimpath", "-buildvcs=false", "-ldflags", "-s -w -X main.official=true"}
	ReleaseBuildEnv   = []string{"GOWORK=off", "CGO_ENABLED=0", "GOOS=linux", "GOFLAGS=", "GOEXPERIMENT=", "GOFIPS140=off", "GOAMD64=v1", "GOARM64=v8.0"}
)

// BuildServerBinary cross-compiles dir for linux/goarch and returns the
// gzipped result. Static by construction: CGO off, so the binary does not
// care whether the target has glibc, musl, or a package manager at all. It
// stands in for a release binary (the e2e suite installs and self-updates
// boxes with it), so it is built as a release is, official stamp included
// (main.official).
func BuildServerBinary(dir, goarch string) ([]byte, error) {
	return BuildServerBinaryWithWebSource(dir, goarch, dir)
}

// BuildServerBinaryWithWebSource builds a temporary copy of the server
// using the original server checkout's web archive. The copy's own pin
// still determines the exact input.
func BuildServerBinaryWithWebSource(dir, goarch, sourceDir string) ([]byte, error) {
	out, err := os.CreateTemp("", "hyperdrop-server-"+goarch+"-")
	if err != nil {
		return nil, err
	}
	outPath := out.Name()
	out.Close()
	defer os.Remove(outPath)

	// cmd.Dir and the overlay must refer to the same absolute source path.
	// On macOS /tmp is a symlink. Go can silently ignore an overlay keyed
	// by /tmp/... when the compiler sees /private/tmp/... instead.
	dir, err = filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	dir, err = filepath.EvalSymlinks(dir)
	if err != nil {
		return nil, err
	}
	args := append([]string{"build"}, ReleaseBuildFlags...)
	var webInput string
	// Older release checkouts have no web input. Their original build
	// must remain usable for version-skew tests and recovery.
	if _, err := os.Stat(filepath.Join(dir, "internal", "webapp", "pin.json")); !errors.Is(err, os.ErrNotExist) {
		tmp, err := os.MkdirTemp("", "hyperdrop-web-input-")
		if err != nil {
			return nil, err
		}
		defer os.RemoveAll(tmp)
		if err := prepareWebInput(dir, sourceDir, tmp); err != nil {
			return nil, fmt.Errorf("preparing web client: %w", err)
		}
		webInput = filepath.Join(tmp, "web.archive")
		args = append(args, "-overlay="+filepath.Join(tmp, "overlay.json"))
	}
	args = append(args, "-o", outPath, ".")
	cmd := exec.Command("go", args...)
	cmd.Dir = dir
	cmd.Env = append(append(os.Environ(), ReleaseBuildEnv...), "GOARCH="+goarch)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = err.Error()
		}
		return nil, fmt.Errorf("building the server for linux/%s: %s", goarch, msg)
	}
	data, err := os.ReadFile(outPath)
	if err != nil {
		return nil, err
	}
	if webInput != "" {
		archive, err := os.ReadFile(webInput)
		if err != nil {
			return nil, err
		}
		if !bytes.Contains(data, archive) {
			return nil, errors.New("server build omitted its signed web archive")
		}
	}
	return gzipBytes(data)
}

// ensureGzip passes gzipped input through and compresses anything else, so
// an override can point at either form.
func ensureGzip(data []byte) ([]byte, error) {
	if len(data) >= 2 && data[0] == 0x1f && data[1] == 0x8b {
		return data, nil
	}
	return gzipBytes(data)
}

func gzipBytes(data []byte) ([]byte, error) {
	var buf bytes.Buffer
	zw, err := gzip.NewWriterLevel(&buf, gzip.BestCompression)
	if err != nil {
		return nil, err
	}
	if _, err := zw.Write(data); err != nil {
		return nil, err
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
