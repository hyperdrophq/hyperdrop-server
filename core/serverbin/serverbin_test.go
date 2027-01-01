package serverbin

import (
	"bytes"
	"compress/gzip"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"hyperdrop/core/pqsig"
	"hyperdrop/core/webbundle"
)

func gunzip(t *testing.T, b []byte) []byte {
	t.Helper()
	zr, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		t.Fatalf("not gzip: %v", err)
	}
	out, err := io.ReadAll(zr)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// The env override is the tests'/dev's way in, and it accepts a raw binary
// (what `go build` leaves you with) as readily as a .gz.
func TestLocateServerBinaryEnvOverrideAcceptsRawOrGzip(t *testing.T) {
	dir := t.TempDir()
	raw := filepath.Join(dir, "server")
	if err := os.WriteFile(raw, []byte("ELF-ish payload"), 0o755); err != nil {
		t.Fatal(err)
	}
	env := map[string]string{"HYPERDROP_SERVER_BIN_ARM64": raw}
	got, err := LocateServerBinary(func(k string) string { return env[k] }, "arm64")
	if err != nil {
		t.Fatal(err)
	}
	if string(gunzip(t, got)) != "ELF-ish payload" {
		t.Fatalf("payload round-trip failed")
	}

	// Already-gzipped input passes through untouched.
	gzipped, err := gzipBytes([]byte("already compressed"))
	if err != nil {
		t.Fatal(err)
	}
	gzPath := filepath.Join(dir, "server.gz")
	if err := os.WriteFile(gzPath, gzipped, 0o644); err != nil {
		t.Fatal(err)
	}
	env["HYPERDROP_SERVER_BIN_ARM64"] = gzPath
	got, err = LocateServerBinary(func(k string) string { return env[k] }, "arm64")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, gzipped) {
		t.Fatalf("gzipped input was re-compressed")
	}
}

// Each arch resolves independently: uploading the wrong one would produce
// an exec-format error on the box, which is exactly what the probe prevents.
func TestLocateServerBinaryIsPerArch(t *testing.T) {
	dir := t.TempDir()
	amd := filepath.Join(dir, "amd")
	arm := filepath.Join(dir, "arm")
	if err := os.WriteFile(amd, []byte("amd64-build"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(arm, []byte("arm64-build"), 0o755); err != nil {
		t.Fatal(err)
	}
	env := map[string]string{
		"HYPERDROP_SERVER_BIN_AMD64": amd,
		"HYPERDROP_SERVER_BIN_ARM64": arm,
	}
	getenv := func(k string) string { return env[k] }
	for arch, want := range map[string]string{"amd64": "amd64-build", "arm64": "arm64-build"} {
		got, err := LocateServerBinary(getenv, arch)
		if err != nil {
			t.Fatal(err)
		}
		if string(gunzip(t, got)) != want {
			t.Errorf("%s resolved to %q", arch, gunzip(t, got))
		}
	}
}

// With nothing to resolve, the error has to name all three routes, since this is
// the message someone sees when an install is packaged wrong.
func TestLocateServerBinaryMissingNamesEveryRoute(t *testing.T) {
	t.Chdir(t.TempDir()) // no ./server checkout here
	_, err := LocateServerBinary(func(string) string { return "" }, "amd64")
	if err == nil {
		t.Fatal("want an error")
	}
	// --binary with the published .gz is the route a packaged Linux CLI has,
	// so the message names it and where the file comes from.
	for _, want := range []string{"HYPERDROP_SERVER_BIN_AMD64", "repo checkout", BundledBinaryName("amd64"), "--binary", "https://gethyperdrop.com/downloads/server/"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q missing %q", err, want)
		}
	}
}

func TestServerBinaryLoaderCachesPerArch(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "b")
	if err := os.WriteFile(p, []byte("v1"), 0o755); err != nil {
		t.Fatal(err)
	}
	env := map[string]string{"HYPERDROP_SERVER_BIN_AMD64": p}
	load := ServerBinaryLoader(func(k string) string { return env[k] })
	first, err := load("amd64")
	if err != nil {
		t.Fatal(err)
	}
	// Change the file underneath: a cached loader must not re-read it.
	if err := os.WriteFile(p, []byte("v2-changed"), 0o755); err != nil {
		t.Fatal(err)
	}
	second, err := load("amd64")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(first, second) {
		t.Fatal("loader re-read the binary instead of caching")
	}
}

// A repo checkout must beat the binary bundled next to the executable.
//
// `build-app-xcode.sh` writes hyperdrop-server-linux-<arch>.gz next to the CLI,
// so with the other order, editing server/ and running `hyperdrop server
// update` from the checkout ships the previous build while every symptom points
// at the new code.
func TestCheckoutBeatsTheBundledBinary(t *testing.T) {
	dir := t.TempDir()
	// A bundled .gz next to the "executable", deliberately not a real server.
	bundled, gzErr := gzipBytes([]byte("STALE BUNDLED BINARY"))
	if gzErr != nil {
		t.Fatal(gzErr)
	}
	if err := os.WriteFile(filepath.Join(dir, BundledBinaryName("amd64")), bundled, 0o644); err != nil {
		t.Fatal(err)
	}

	// A checkout in the working directory.
	cwd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	work := t.TempDir()
	srv := filepath.Join(work, "server")
	if err := os.MkdirAll(srv, 0o755); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{
		"go.mod":  "module hyperdrop/server\n\ngo 1.25\n",
		"main.go": "package main\n\nfunc main() {}\n",
	} {
		if err := os.WriteFile(filepath.Join(srv, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chdir(work); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chdir(cwd) })

	if !looksLikeCheckout("server") {
		t.Fatal("looksLikeCheckout did not recognise a server/ with go.mod and main.go")
	}

	got, err := LocateServerBinary(func(string) string { return "" }, "amd64")
	if err != nil {
		t.Fatalf("LocateServerBinary from a checkout: %v", err)
	}
	if bytes.Equal(got, bundled) {
		t.Fatal("used the bundled .gz while standing in a repo checkout: " +
			"an edit to server/ would deploy as the previous build")
	}
}

// A stray directory called "server" must NOT be mistaken for a checkout, or an
// ordinary user in the wrong folder gets a confusing build failure instead of
// the binary shipped with their app.
func TestStrayServerDirIsNotACheckout(t *testing.T) {
	work := t.TempDir()
	if err := os.MkdirAll(filepath.Join(work, "server"), 0o755); err != nil {
		t.Fatal(err)
	}
	cwd, _ := os.Getwd()
	if err := os.Chdir(work); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chdir(cwd) })
	if looksLikeCheckout("server") {
		t.Fatal("an empty server/ directory was treated as a repo checkout")
	}
}

// An override's signature sits beside it; without one the located binary is
// refused by name rather than sent to be refused by the box.
func TestLocateServerSignatureReadsTheOverridesSibling(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "hyperdrop-server")
	os.WriteFile(bin, []byte("bin"), 0o755)
	env := func(k string) string {
		if k == "HYPERDROP_SERVER_BIN_AMD64" {
			return bin
		}
		return ""
	}
	if _, err := LocateServerSignature(env, "amd64", nil); err == nil || !strings.Contains(err.Error(), bin+".sig") {
		t.Fatalf("no signature: %v", err)
	}
	os.WriteFile(bin+".sig", []byte("sig"), 0o644)
	if sig, err := LocateServerSignature(env, "amd64", nil); err != nil || string(sig.File) != "sig" || sig.MLDSA != nil {
		t.Fatalf("signature = %q, %v", sig, err)
	}
	want := bytes.Repeat([]byte{7}, pqsig.SignatureSize)
	os.WriteFile(bin+pqsig.Suffix, pqsig.File(want), 0o644)
	if sig, err := LocateServerSignature(env, "amd64", nil); err != nil || string(sig.File) != "sig" || !bytes.Equal(sig.MLDSA, want) {
		t.Fatalf("both signatures: %v", err)
	}
	os.WriteFile(bin+pqsig.Suffix, []byte("<html>\n"), 0o644)
	if _, err := LocateServerSignature(env, "amd64", nil); !errors.Is(err, pqsig.ErrMalformed) {
		t.Fatalf("a file that is no signature: %v", err)
	}
}

// A binary built from source needs the release key, which only the release
// Mac holds; without it the refusal names where the key would be.
func TestSigningFromSourceNeedsTheReleaseKey(t *testing.T) {
	env := func(k string) string {
		if k == "HYPERDROP_SERVER_SIGNING_KEY" {
			return filepath.Join(t.TempDir(), "absent.key")
		}
		return ""
	}
	if _, err := SignServerBinary(env, t.TempDir(), "amd64", []byte("x")); err == nil ||
		!strings.Contains(err.Error(), "signing key") {
		t.Fatalf("no key: %v", err)
	}
}

// A checkout-selected build must use the pinned, local input even in a
// temporary source copy. Its build helper is never run on the host.
func TestWebInputFromOriginalCheckout(t *testing.T) {
	t.Setenv("HYPERDROP_WEB_ARCHIVE", "")
	dir := t.TempDir()
	source := t.TempDir()
	write := func(path, data string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write(filepath.Join(dir, "main.go"), "package main\nconst version = \"1.15.9000\"\n")
	write(filepath.Join(dir, "internal/webapp/pin.json"), `{"version":"1.15.0","contract":"1.15.0","build":1,"signature":"bad"}`)
	write(filepath.Join(dir, "cmd/webinput/main.go"), "This file must not be compiled or run")
	write(filepath.Join(source, "website/downloads/web/hyperdrop-web-1.15.0.tar.gz"), "invalid")
	tmp := t.TempDir()
	if err := prepareWebInput(dir, filepath.Join(source, "server"), tmp); !errors.Is(err, webbundle.ErrMalformed) {
		t.Fatalf("expected signature rejection for original checkout's archive, got %v", err)
	}
	if _, err := os.Stat(filepath.Join(tmp, "overlay.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("untrusted archive reached the overlay")
	}
	if _, err := BuildServerBinaryWithWebSource(dir, "amd64", filepath.Join(source, "server")); !errors.Is(err, webbundle.ErrMalformed) {
		t.Fatalf("build did not verify the archive directly: %v", err)
	}
}
