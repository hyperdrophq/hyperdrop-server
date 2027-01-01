package serverrelease

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"testing"

	"hyperdrop/core/serversig"
)

type site struct{ files map[string][]byte }

func (s *site) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	b, ok := s.files[strings.TrimPrefix(r.URL.Path, "/")]
	if !ok {
		http.NotFound(w, r)
		return
	}
	w.Write(b)
}

func gz(raw []byte) []byte {
	var b bytes.Buffer
	w := gzip.NewWriter(&b)
	w.Write(raw)
	w.Close()
	return b.Bytes()
}

func sum(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }

func newKey(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	_, k, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// publish serves one release of version for amd64, signed with key, beside an
// older one, and answers the source that reads it.
func publish(t *testing.T, key ed25519.PrivateKey, version string) (*site, Source) {
	t.Helper()
	raw := []byte("server " + version)
	z := gz(raw)
	sig, err := serversig.Sign(key, version, "amd64", raw)
	if err != nil {
		t.Fatal(err)
	}
	manifest := fmt.Sprintf(`{"releases":[
		{"version":"0.9.0","minServerManagementBuild":1,"linux":{}},
		{"version":%q,"minServerManagementBuild":3,"linux":{"amd64":{"length":%d,"sha256":%q}}}]}`,
		version, len(z), sum(z))
	s := &site{files: map[string][]byte{
		"releases.json":                 []byte(manifest),
		Name(version, "amd64"):          z,
		Name(version, "amd64") + ".sig": sig,
	}}
	srv := httptest.NewServer(s)
	t.Cleanup(srv.Close)
	return s, Source{HTTP: srv.Client(), Base: srv.URL + "/", Keys: []string{serversig.PublicKey(key)}}
}

func TestReleaseFindsTheExactVersion(t *testing.T) {
	_, src := publish(t, newKey(t), "1.0.1")
	r, err := src.Release(context.Background(), "1.0.1")
	if err != nil {
		t.Fatal(err)
	}
	if r.Version != "1.0.1" || r.Linux["amd64"].Length == 0 {
		t.Fatalf("got %+v", r)
	}
}

func TestReleaseSaysUnpublishedForAMissingVersion(t *testing.T) {
	_, src := publish(t, newKey(t), "1.0.1")
	_, err := src.Release(context.Background(), "1.0.2")
	if !errors.Is(err, ErrUnpublished) || !strings.Contains(err.Error(), "1.0.2") {
		t.Fatalf("err = %v", err)
	}
}

func TestBinaryVerifiesAndAnswersTheSignature(t *testing.T) {
	_, src := publish(t, newKey(t), "1.0.1")
	r, _ := src.Release(context.Background(), "1.0.1")
	z, sig, err := src.Binary(context.Background(), r, "amd64")
	if err != nil {
		t.Fatal(err)
	}
	if sum(z) != r.Linux["amd64"].SHA256 || len(sig.File) == 0 || sig.MLDSA != nil {
		t.Fatal("wrong bytes back")
	}
}

func TestBinaryRefusesWhenTheArchIsMissing(t *testing.T) {
	_, src := publish(t, newKey(t), "1.0.1")
	r, _ := src.Release(context.Background(), "1.0.1")
	if _, _, err := src.Binary(context.Background(), r, "arm64"); err == nil || !strings.Contains(err.Error(), "no arm64 build") {
		t.Fatalf("err = %v", err)
	}
}

func TestBinaryRefusesAWrongChecksum(t *testing.T) {
	s, src := publish(t, newKey(t), "1.0.1")
	r, _ := src.Release(context.Background(), "1.0.1")
	z := s.files[Name("1.0.1", "amd64")]
	tampered := append([]byte(nil), z...)
	tampered[len(tampered)-1] ^= 0xff
	s.files[Name("1.0.1", "amd64")] = tampered
	if _, _, err := src.Binary(context.Background(), r, "amd64"); err == nil || !strings.Contains(err.Error(), "published size and checksum") {
		t.Fatalf("err = %v", err)
	}
}

func TestBinaryRefusesAForeignSignature(t *testing.T) {
	_, src := publish(t, newKey(t), "1.0.1")
	src.Keys = []string{serversig.PublicKey(newKey(t))}
	r, _ := src.Release(context.Background(), "1.0.1")
	if _, _, err := src.Binary(context.Background(), r, "amd64"); err == nil || !strings.Contains(err.Error(), "not signed by a HyperDrop release key") {
		t.Fatalf("err = %v", err)
	}
}

func TestBinaryRefusesAnOversizedManifestLengthWithoutFetching(t *testing.T) {
	_, src := publish(t, newKey(t), "1.0.1")
	r := Release{Version: "1.0.1", Linux: map[string]File{"amd64": {Length: MaxBinary + 1, SHA256: "00"}}}
	if _, _, err := src.Binary(context.Background(), r, "amd64"); err == nil || !strings.Contains(err.Error(), "over the") {
		t.Fatalf("err = %v", err)
	}
}

func TestCheckSignatureRefusesADecompressionOverTheBound(t *testing.T) {
	key := newKey(t)
	raw := []byte("server 1.0.1")
	sig, _ := serversig.Sign(key, "1.0.1", "amd64", raw)
	err := CheckSignature("x.gz", gz(raw), sig, "1.0.1", "amd64", []string{serversig.PublicKey(key)}, 4)
	if err == nil || !strings.Contains(err.Error(), "decompresses to more than") {
		t.Fatalf("err = %v", err)
	}
}

func TestCheckSignatureRefusesAVersionOtherThanTheManifests(t *testing.T) {
	key := newKey(t)
	raw := []byte("server 1.0.0")
	sig, _ := serversig.Sign(key, "1.0.0", "amd64", raw)
	err := CheckSignature("x.gz", gz(raw), sig, "1.0.1", "amd64", []string{serversig.PublicKey(key)}, MaxRaw)
	if err == nil || !strings.Contains(err.Error(), "is signed as 1.0.0") {
		t.Fatalf("err = %v", err)
	}
}

// A gzip of zeros expanding past MaxRaw is refused while it streams: the
// check allocates nothing near the bound.
func TestCheckSignatureRefusesABombWithBoundedMemory(t *testing.T) {
	key := newKey(t)
	var b bytes.Buffer
	zw, _ := gzip.NewWriterLevel(&b, gzip.BestCompression)
	zeros := make([]byte, 1<<20)
	for written := int64(0); written <= MaxRaw; written += int64(len(zeros)) {
		zw.Write(zeros)
	}
	zw.Close()
	if b.Len() > 1<<20 {
		t.Fatalf("the bomb is %d bytes; the test wants a small download", b.Len())
	}
	sig, _ := serversig.Sign(key, "1.0.1", "amd64", []byte("not the bomb"))

	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	err := CheckSignature("x.gz", b.Bytes(), sig, "1.0.1", "amd64", []string{serversig.PublicKey(key)}, MaxRaw)
	runtime.ReadMemStats(&after)
	if err == nil || !strings.Contains(err.Error(), "decompresses to more than") {
		t.Fatalf("err = %v", err)
	}
	if grew := after.TotalAlloc - before.TotalAlloc; grew > 16<<20 {
		t.Fatalf("the check allocated %d bytes for a %d byte bound", grew, MaxRaw)
	}
}

// A genuine release verifies through the stream.
func TestCheckSignatureAcceptsASignedRelease(t *testing.T) {
	key := newKey(t)
	raw := bytes.Repeat([]byte("server 1.0.1 "), 50000)
	sig, _ := serversig.Sign(key, "1.0.1", "amd64", raw)
	if err := CheckSignature("x.gz", gz(raw), sig, "1.0.1", "amd64", []string{serversig.PublicKey(key)}, MaxRaw); err != nil {
		t.Fatal(err)
	}
}
