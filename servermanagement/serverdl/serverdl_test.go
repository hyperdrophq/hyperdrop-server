package serverdl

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
	"strings"
	"testing"

	"hyperdrop/core/serversig"
)

type site struct {
	files map[string][]byte
	hits  []string
}

func (s *site) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.hits = append(s.hits, r.URL.Path)
	b, ok := s.files[strings.TrimPrefix(r.URL.Path, "/")]
	if !ok {
		http.NotFound(w, r)
		return
	}
	w.Write(b)
}

func gz(t *testing.T, raw []byte) []byte {
	t.Helper()
	var b bytes.Buffer
	w := gzip.NewWriter(&b)
	w.Write(raw)
	w.Close()
	return b.Bytes()
}

func sum(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }

// release publishes version for amd64, signed with key, needing minBuild.
func release(t *testing.T, key ed25519.PrivateKey, version string, minBuild int) (*site, []byte) {
	t.Helper()
	raw := []byte("server " + version)
	z := gz(t, raw)
	sig, err := serversig.Sign(key, version, "amd64", raw)
	if err != nil {
		t.Fatal(err)
	}
	name := "hyperdrop-server-" + version + "-linux-amd64.gz"
	manifest := fmt.Sprintf(`{"releases":[{"version":%q,"minServerManagementBuild":%d,"linux":{"amd64":{"length":%d,"sha256":%q}}}]}`,
		version, minBuild, len(z), sum(z))
	return &site{files: map[string][]byte{
		"releases.json": []byte(manifest),
		name:            z,
		name + ".sig":   sig,
	}}, z
}

func source(srv *httptest.Server, key ed25519.PrivateKey, build int) Source {
	return Source{HTTP: srv.Client(), Base: srv.URL + "/", Build: build, Keys: []string{serversig.PublicKey(key)}}
}

func key(t *testing.T) ed25519.PrivateKey {
	_, k, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestLatestThenBinaryVerifies(t *testing.T) {
	k := key(t)
	s, z := release(t, k, "4.2.0", 9)
	srv := httptest.NewServer(s)
	defer srv.Close()
	src := source(srv, k, 9)
	r, err := src.Latest(context.Background())
	if err != nil || r.Version != "4.2.0" {
		t.Fatalf("Latest = %+v, %v", r, err)
	}
	got, err := src.Binary(context.Background(), r, "amd64")
	if err != nil || !bytes.Equal(got, z) {
		t.Fatalf("Binary: %v", err)
	}
}

func TestLatestRefusesWhenTheServerNeedsANewerServerManagement(t *testing.T) {
	k := key(t)
	s, _ := release(t, k, "4.3.0", 12)
	srv := httptest.NewServer(s)
	defer srv.Close()
	_, err := source(srv, k, 9).Latest(context.Background())
	var out *OutdatedError
	if !errors.As(err, &out) || out.Need != 12 || out.Have != 9 {
		t.Fatalf("err = %v", err)
	}
}

func TestLatestSaysWhenTheWebsiteIsUnreachable(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	srv.Close()
	_, err := Source{HTTP: http.DefaultClient, Base: srv.URL + "/", Build: 9}.Latest(context.Background())
	if err == nil || !strings.Contains(err.Error(), "server releases") {
		t.Fatalf("err = %v", err)
	}
}

func TestBinaryRefusesAWrongLengthOrChecksum(t *testing.T) {
	k := key(t)
	s, _ := release(t, k, "4.2.0", 9)
	name := "hyperdrop-server-4.2.0-linux-amd64.gz"
	s.files[name] = append([]byte(nil), s.files[name][:len(s.files[name])-3]...)
	srv := httptest.NewServer(s)
	defer srv.Close()
	src := source(srv, k, 9)
	r, err := src.Latest(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := src.Binary(context.Background(), r, "amd64"); err == nil || !strings.Contains(err.Error(), "does not match") {
		t.Fatalf("err = %v", err)
	}
}

func TestBinaryRefusesABadSignature(t *testing.T) {
	k := key(t)
	s, _ := release(t, k, "4.2.0", 9)
	srv := httptest.NewServer(s)
	defer srv.Close()
	src := source(srv, key(t), 9) // trusts another key
	r, _ := src.Latest(context.Background())
	if _, err := src.Binary(context.Background(), r, "amd64"); err == nil || !strings.Contains(err.Error(), "release key") {
		t.Fatalf("err = %v", err)
	}
}

func TestBinaryRefusesAnArchTheReleaseLacks(t *testing.T) {
	k := key(t)
	s, _ := release(t, k, "4.2.0", 9)
	srv := httptest.NewServer(s)
	defer srv.Close()
	src := source(srv, k, 9)
	r, _ := src.Latest(context.Background())
	if _, err := src.Binary(context.Background(), r, "arm64"); err == nil || !strings.Contains(err.Error(), "arm64") {
		t.Fatalf("err = %v", err)
	}
}

func TestLatestRefusesAReleaseOlderThanTheFloor(t *testing.T) {
	k := key(t)
	s, _ := release(t, k, "4.1.0", 9)
	srv := httptest.NewServer(s)
	defer srv.Close()
	src := source(srv, k, 9)
	src.Floor = "4.2.0"
	_, err := src.Latest(context.Background())
	if err == nil || !strings.Contains(err.Error(), "older than 4.2.0") {
		t.Fatalf("err = %v", err)
	}
}

func TestLatestRefusesAnUnreadableVersion(t *testing.T) {
	manifest := `{"releases":[{"version":"../4.2.0","minServerManagementBuild":9,"linux":{"amd64":{"length":1,"sha256":"a"}}}]}`
	s := &site{files: map[string][]byte{"releases.json": []byte(manifest)}}
	srv := httptest.NewServer(s)
	defer srv.Close()
	src := Source{HTTP: srv.Client(), Base: srv.URL + "/", Build: 9}
	_, err := src.Latest(context.Background())
	if err == nil || !strings.Contains(err.Error(), "unreadable version") {
		t.Fatalf("err = %v", err)
	}
}

func TestLatestAcceptsAReleaseAtTheFloor(t *testing.T) {
	k := key(t)
	s, _ := release(t, k, "4.2.0", 9)
	srv := httptest.NewServer(s)
	defer srv.Close()
	src := source(srv, k, 9)
	src.Floor = "4.2.0"
	r, err := src.Latest(context.Background())
	if err != nil || r.Version != "4.2.0" {
		t.Fatalf("Latest = %+v, %v", r, err)
	}
}

func TestBinaryRefusesAnOversizedManifestLengthWithoutFetchingIt(t *testing.T) {
	k := key(t)
	s, _ := release(t, k, "4.2.0", 9)
	manifest := fmt.Sprintf(`{"releases":[{"version":"4.2.0","minServerManagementBuild":9,"linux":{"amd64":{"length":%d,"sha256":"%s"}}}]}`,
		int64(1)<<40, strings.Repeat("a", 64))
	s.files["releases.json"] = []byte(manifest)
	srv := httptest.NewServer(s)
	defer srv.Close()
	src := source(srv, k, 9)
	r, err := src.Latest(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := src.Binary(context.Background(), r, "amd64"); err == nil {
		t.Fatalf("expected refusal of the oversized length")
	}
	for _, h := range s.hits {
		if strings.HasSuffix(h, ".gz") {
			t.Fatalf("fetched the binary despite the oversized manifest length: hits = %v", s.hits)
		}
	}
}

func TestBinaryRefusesADecompressedSizeOverTheBound(t *testing.T) {
	orig := maxRawBytes
	maxRawBytes = 4 // "server 4.2.0" decompresses to more than this
	defer func() { maxRawBytes = orig }()
	k := key(t)
	s, _ := release(t, k, "4.2.0", 9)
	srv := httptest.NewServer(s)
	defer srv.Close()
	src := source(srv, k, 9)
	r, err := src.Latest(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := src.Binary(context.Background(), r, "amd64"); err == nil {
		t.Fatalf("expected refusal of the oversized decompression")
	}
}

func TestBinaryRefusesABodyThatIsNotGzip(t *testing.T) {
	k := key(t)
	s, _ := release(t, k, "4.2.0", 9)
	name := "hyperdrop-server-4.2.0-linux-amd64.gz"
	notGzip := []byte("not actually gzip data.......")
	s.files[name] = notGzip
	manifest := fmt.Sprintf(`{"releases":[{"version":"4.2.0","minServerManagementBuild":9,"linux":{"amd64":{"length":%d,"sha256":%q}}}]}`,
		len(notGzip), sum(notGzip))
	s.files["releases.json"] = []byte(manifest)
	srv := httptest.NewServer(s)
	defer srv.Close()
	src := source(srv, k, 9)
	r, err := src.Latest(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := src.Binary(context.Background(), r, "amd64"); err == nil || !strings.Contains(err.Error(), "is not a gzip file") {
		t.Fatalf("err = %v", err)
	}
}

// A body of the published length whose bytes differ only in the gzip
// header's MTIME still decompresses to the signed binary, so the signature
// alone would pass it: the SHA-256 is what refuses it.
func TestBinaryRefusesAnEqualLengthBodyThatStillVerifies(t *testing.T) {
	k := key(t)
	s, _ := release(t, k, "4.2.0", 9)
	name := "hyperdrop-server-4.2.0-linux-amd64.gz"
	altered := append([]byte(nil), s.files[name]...)
	altered[5] ^= 0xff // inside MTIME, bytes 4-7
	raw, err := serversig.Raw(altered)
	if err != nil || string(raw) != "server 4.2.0" {
		t.Fatalf("the altered body no longer decompresses to the binary: %q %v", raw, err)
	}
	s.files[name] = altered
	srv := httptest.NewServer(s)
	defer srv.Close()
	src := source(srv, k, 9)
	r, err := src.Latest(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := src.Binary(context.Background(), r, "amd64"); err == nil || !strings.Contains(err.Error(), "does not match") {
		t.Fatalf("err = %v", err)
	}
}

// manifestSite serves a manifest of entries and nothing else.
func manifestSite(t *testing.T, entries string) (*httptest.Server, Source) {
	t.Helper()
	s := &site{files: map[string][]byte{"releases.json": []byte(`{"releases":[` + entries + `]}`)}}
	srv := httptest.NewServer(s)
	t.Cleanup(srv.Close)
	return srv, Source{HTTP: srv.Client(), Base: srv.URL + "/", Build: 9, Floor: "4.2.0"}
}

const linuxAMD64 = `"linux":{"amd64":{"length":1,"sha256":"a"}}`

func TestLatestRefusesAnEntryThatDoesNotSayWhichServerManagementInstallsIt(t *testing.T) {
	for _, entry := range []string{
		`{"version":"4.2.0",` + linuxAMD64 + `}`,
		`{"version":"4.2.0","minServerManagementBuild":0,` + linuxAMD64 + `}`,
		`{"version":"4.2.0","minServerManagementBuild":-1,` + linuxAMD64 + `}`,
	} {
		_, src := manifestSite(t, entry)
		_, err := src.Latest(context.Background())
		if err == nil || !strings.Contains(err.Error(), "do not say which Server Management can install them") {
			t.Errorf("%s: err = %v", entry, err)
		}
	}
}

func TestLatestPicksTheGreatestReleaseWhateverTheOrder(t *testing.T) {
	_, src := manifestSite(t, `{"version":"4.2.0","minServerManagementBuild":9,`+linuxAMD64+`},`+
		`{"version":"4.3.0","minServerManagementBuild":9,`+linuxAMD64+`},`+
		`{"version":"4.2.5","minServerManagementBuild":9,`+linuxAMD64+`}`)
	r, err := src.Latest(context.Background())
	if err != nil || r.Version != "4.3.0" {
		t.Fatalf("Latest = %+v, %v", r, err)
	}
}

func TestLatestJudgesTheGreatestReleaseForServerManagementsBuild(t *testing.T) {
	_, src := manifestSite(t, `{"version":"4.2.0","minServerManagementBuild":9,`+linuxAMD64+`},`+
		`{"version":"4.3.0","minServerManagementBuild":12,`+linuxAMD64+`}`)
	_, err := src.Latest(context.Background())
	var out *OutdatedError
	if !errors.As(err, &out) || out.Need != 12 {
		t.Fatalf("err = %v", err)
	}
}

func TestLatestIgnoresEntriesBelowTheFloorAndUnreadableOnes(t *testing.T) {
	_, src := manifestSite(t, `{"version":"4.1.0",`+linuxAMD64+`},`+
		`{"version":"9.9.9-rc1","minServerManagementBuild":9,`+linuxAMD64+`},`+
		`{"version":"4.2.0","minServerManagementBuild":9,`+linuxAMD64+`},`+
		`{"version":"3.0.0","minServerManagementBuild":99,`+linuxAMD64+`}`)
	r, err := src.Latest(context.Background())
	if err != nil || r.Version != "4.2.0" {
		t.Fatalf("Latest = %+v, %v", r, err)
	}
}
