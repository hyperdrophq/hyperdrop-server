package provision

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
)

// The server ships as a PREBUILT static binary (CGO_ENABLED=0), gzipped for
// the wire. Nothing is compiled on the target: that is what makes the
// provisioner distro-independent — no package manager, no toolchain, no
// on-box RAM budget for a Go build.

// SupportedArches are the Linux GOARCH values we cross-compile and bundle.
var SupportedArches = []string{"amd64", "arm64"}

// ArchFor maps `uname -m` output to a Go GOARCH. The error names what the
// target reported, because "unsupported architecture" alone tells the user
// nothing they can act on.
func ArchFor(unameM string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(unameM)) {
	case "x86_64", "amd64":
		return "amd64", nil
	case "aarch64", "arm64", "armv8l":
		return "arm64", nil
	case "":
		return "", fmt.Errorf("could not read the server's CPU architecture (`uname -m` returned nothing)")
	default:
		return "", fmt.Errorf("unsupported CPU architecture %q — HyperDrop ships 64-bit x86 (x86_64) and ARM (aarch64) builds", strings.TrimSpace(unameM))
	}
}

// SHA256Hex is the integrity check the script re-runs on the uploaded file:
// a truncated transfer then fails loudly instead of producing a binary that
// won't exec for reasons nobody can read.
func SHA256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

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
//  1. $HYPERDROP_SERVER_BIN_<ARCH> — an explicit path (dev, tests). Raw or
//     gzipped; raw is compressed on the fly.
//  2. a repo checkout (./server holds go.mod and main.go) — cross-compile with
//     the local Go toolchain. Ahead of the bundled copy on purpose: in a source
//     tree the source is what you mean, and preferring the bundle silently
//     deploys the previous build.
//  3. next to the executable — the app bundle's Resources and the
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
	// CLI, so with the old precedence anyone who edited server/ and ran
	// `hyperdrop setup` from their checkout shipped the PREVIOUS build — every
	// symptom pointing at code that was never deployed. Observed live: two
	// consecutive deploys of a pre-fix server, caught only by comparing
	// SHA-256s by hand. Standing in the source tree is an unambiguous
	// statement that the source tree is what you mean.
	if looksLikeCheckout("server") {
		return BuildServerBinary("server", goarch)
	}
	if exe, err := os.Executable(); err == nil {
		p := filepath.Join(filepath.Dir(exe), BundledBinaryName(goarch))
		if data, err := os.ReadFile(p); err == nil {
			return ensureGzip(data)
		}
	}
	return nil, fmt.Errorf("no %s server binary found: set %s, run from a repo checkout, or reinstall the app (expected %s next to the hyperdrop binary)",
		goarch, envBinKey(goarch), BundledBinaryName(goarch))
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

// BuildServerBinary cross-compiles dir for linux/goarch and returns the
// gzipped result. Static by construction: CGO off, so the binary does not
// care whether the target has glibc, musl, or a package manager at all.
func BuildServerBinary(dir, goarch string) ([]byte, error) {
	out, err := os.CreateTemp("", "hyperdrop-server-"+goarch+"-")
	if err != nil {
		return nil, err
	}
	outPath := out.Name()
	out.Close()
	defer os.Remove(outPath)

	cmd := exec.Command("go", "build", "-trimpath", "-ldflags", "-s -w", "-o", outPath, ".")
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux", "GOARCH="+goarch)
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
