// Package serverdl fetches the newest HyperDrop Server release from the
// website's server manifest and verifies the Linux binary Server Management
// uploads: the manifest's length and SHA-256 over the gzipped file, then the
// release signature over the raw binary.
package serverdl

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"

	"hyperdrop/core/serversig"
)

// DefaultBase is where the website publishes the server manifest and binaries.
const DefaultBase = "https://gethyperdrop.com/downloads/server/"

const (
	maxManifest  = 1 << 20
	maxSignature = 4 << 10
	maxBinary    = 64 << 20 // gzipped; a real release is around 7-8 MB
)

// maxRawBytes bounds how large a binary may decompress to. A test lowers it
// so refusing an oversized decompression does not require producing (or
// allocating) a payload anywhere near the real bound.
var maxRawBytes int64 = 256 << 20

// File is one binary's published size and checksum.
type File struct {
	Length int64  `json:"length"`
	SHA256 string `json:"sha256"`
}

// Release is one entry of the manifest.
type Release struct {
	Version                  string          `json:"version"`
	MinServerManagementBuild int             `json:"minServerManagementBuild"`
	Linux                    map[string]File `json:"linux"`
}

// OutdatedError is a newest server whose provisioner this Server Management lacks.
type OutdatedError struct{ Need, Have int }

func (e *OutdatedError) Error() string {
	return fmt.Sprintf("the newest HyperDrop Server needs Server Management build %d or later, and this is build %d: update Server Management first", e.Need, e.Have)
}

// Source is where releases come from and what a download must satisfy.
type Source struct {
	HTTP  *http.Client
	Base  string // ends in "/"
	Build int    // the running Server Management's build
	Keys  []string
	Floor string // the oldest server version accepted, "X.Y.Z"; empty means no floor
}

var semverRE = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+$`)

// semverLess reports whether a is an older release than b. Both must already
// have passed semverRE.
func semverLess(a, b string) bool {
	as, bs := strings.Split(a, "."), strings.Split(b, ".")
	for i := 0; i < 3; i++ {
		an, _ := strconv.Atoi(as[i])
		bn, _ := strconv.Atoi(bs[i])
		if an != bn {
			return an < bn
		}
	}
	return false
}

// Latest reads the manifest and answers the greatest release it lists at or
// above Floor, whatever order the entries come in; entries with an
// unreadable version and entries below Floor are ignored. That release must
// name, as a positive minServerManagementBuild, the oldest Server Management that can
// install it, and *OutdatedError answers one that needs a newer build.
func (s Source) Latest(ctx context.Context) (Release, error) {
	body, err := s.get(ctx, s.Base+"releases.json", maxManifest)
	if err != nil {
		return Release{}, fmt.Errorf("could not read the server releases from %s: %w", s.Base, err)
	}
	var doc struct {
		Releases []Release `json:"releases"`
	}
	if err := json.Unmarshal(body, &doc); err != nil || len(doc.Releases) == 0 {
		return Release{}, fmt.Errorf("the server releases at %s are unreadable", s.Base)
	}
	var best *Release
	newestReadable := ""
	for i := range doc.Releases {
		r := &doc.Releases[i]
		if !semverRE.MatchString(r.Version) {
			continue
		}
		if newestReadable == "" || semverLess(newestReadable, r.Version) {
			newestReadable = r.Version
		}
		if s.Floor != "" && semverLess(r.Version, s.Floor) {
			continue
		}
		if best == nil || semverLess(best.Version, r.Version) {
			best = r
		}
	}
	switch {
	case best == nil && newestReadable == "":
		return Release{}, fmt.Errorf("every server release offered at %s has an unreadable version (the first reads %q)", s.Base, doc.Releases[0].Version)
	case best == nil:
		return Release{}, fmt.Errorf("the newest server release offered, %s, is older than %s, the version this Server Management was built for; refusing it", newestReadable, s.Floor)
	case best.MinServerManagementBuild <= 0:
		return Release{}, fmt.Errorf("the server releases do not say which Server Management can install them (HyperDrop Server %s names no minServerManagementBuild)", best.Version)
	case best.MinServerManagementBuild > s.Build:
		return Release{}, &OutdatedError{Need: best.MinServerManagementBuild, Have: s.Build}
	}
	return *best, nil
}

// Binary downloads r's gzipped Linux binary for arch and answers it only
// when its length, checksum and release signature all hold.
func (s Source) Binary(ctx context.Context, r Release, arch string) ([]byte, error) {
	f, ok := r.Linux[arch]
	if !ok || f.Length <= 0 {
		return nil, fmt.Errorf("HyperDrop Server %s has no %s build", r.Version, arch)
	}
	if f.Length > maxBinary {
		return nil, fmt.Errorf("HyperDrop Server %s for %s is %d bytes, over the %d byte limit", r.Version, arch, f.Length, maxBinary)
	}
	name := "hyperdrop-server-" + r.Version + "-linux-" + arch + ".gz"
	gz, err := s.get(ctx, s.Base+name, f.Length+1)
	if err != nil {
		return nil, fmt.Errorf("downloading %s: %w", name, err)
	}
	got := sha256.Sum256(gz)
	if int64(len(gz)) != f.Length || hex.EncodeToString(got[:]) != f.SHA256 {
		return nil, fmt.Errorf("%s does not match the published size and checksum", name)
	}
	sig, err := s.get(ctx, s.Base+name+".sig", maxSignature)
	if err != nil {
		return nil, fmt.Errorf("downloading the signature of %s: %w", name, err)
	}
	raw, err := decompressBounded(gz)
	if err != nil {
		return nil, fmt.Errorf("%s %w", name, err)
	}
	v, err := serversig.Verify(s.Keys, sig, raw, arch)
	if err != nil {
		return nil, err
	}
	if v.Version != r.Version {
		return nil, fmt.Errorf("%s is signed as %s", name, v.Version)
	}
	return gz, nil
}

// decompressBounded ungzips gz and answers its content, refusing data that is
// not gzip at all and a decompression larger than maxRawBytes: the manifest's
// checksum covers only the gzipped bytes, so nothing bounds what the download
// host can make those bytes expand to before this check does.
func decompressBounded(gz []byte) ([]byte, error) {
	zr, err := gzip.NewReader(bytes.NewReader(gz))
	if err != nil {
		return nil, fmt.Errorf("is not a gzip file: %w", err)
	}
	defer zr.Close()
	raw, err := io.ReadAll(io.LimitReader(zr, maxRawBytes+1))
	if err != nil {
		return nil, fmt.Errorf("could not decompress: %w", err)
	}
	if int64(len(raw)) > maxRawBytes {
		return nil, fmt.Errorf("decompresses to more than the %d byte limit", maxRawBytes)
	}
	return raw, nil
}

func (s Source) get(ctx context.Context, url string, limit int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	client := s.HTTP
	if client == nil {
		client = http.DefaultClient
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s answered %s", url, resp.Status)
	}
	return io.ReadAll(io.LimitReader(resp.Body, limit))
}
