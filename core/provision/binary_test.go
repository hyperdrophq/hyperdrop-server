package provision

import (
	"bytes"
	"compress/gzip"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestArchForMapsUnameOutput(t *testing.T) {
	ok := map[string]string{
		"x86_64":    "amd64",
		"amd64":     "amd64",
		" X86_64\n": "amd64",
		"aarch64":   "arm64",
		"arm64":     "arm64",
	}
	for in, want := range ok {
		got, err := ArchFor(in)
		if err != nil || got != want {
			t.Errorf("ArchFor(%q) = %q, %v — want %q", in, got, err, want)
		}
	}
	// 32-bit and empty must fail by NAME, so the user learns what the box is.
	for _, bad := range []string{"armv7l", "i686", "riscv64", ""} {
		got, err := ArchFor(bad)
		if err == nil {
			t.Errorf("ArchFor(%q) = %q, want an error", bad, got)
			continue
		}
		if bad != "" && !strings.Contains(err.Error(), bad) {
			t.Errorf("ArchFor(%q) error %q doesn't name the arch", bad, err)
		}
	}
}

func TestSHA256HexMatchesKnownValue(t *testing.T) {
	// echo -n "" | shasum -a 256
	if got := SHA256Hex(nil); got != "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" {
		t.Fatalf("SHA256Hex(nil) = %s", got)
	}
}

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

// Each arch resolves independently — uploading the wrong one would produce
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

// With nothing to resolve, the error has to name all three routes — this is
// the message someone sees when an install is packaged wrong.
func TestLocateServerBinaryMissingNamesEveryRoute(t *testing.T) {
	t.Chdir(t.TempDir()) // no ./server checkout here
	_, err := LocateServerBinary(func(string) string { return "" }, "amd64")
	if err == nil {
		t.Fatal("want an error")
	}
	for _, want := range []string{"HYPERDROP_SERVER_BIN_AMD64", "repo checkout", BundledBinaryName("amd64")} {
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
