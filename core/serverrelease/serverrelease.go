// Package serverrelease reads the website's server manifest and verifies a
// released Linux server binary: the manifest's length and SHA-256 over the
// gzipped file, a bound on what it decompresses to, then the release
// signature over the raw binary and the version it names. A phone updating a
// server over the API downloads through it; HyperDrop Server Management's
// downloader runs the same two checks.
package serverrelease

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"

	"hyperdrop/core/serversig"
)

// DefaultBase is where the website publishes the manifest and the binaries.
const DefaultBase = "https://gethyperdrop.com/downloads/server/"

const (
	maxManifest  = 1 << 20
	maxSignature = 4 << 10
	// MaxBinary bounds a gzipped binary; a real release is about 8 MB.
	MaxBinary = 64 << 20
	// MaxRaw bounds what a binary may decompress to.
	MaxRaw = 256 << 20
)

// ErrUnpublished is a version the manifest does not list.
var ErrUnpublished = errors.New("not published")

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

// Source is where releases come from and the keys a binary must be signed by.
type Source struct {
	HTTP *http.Client
	Base string // ends in "/"
	Keys []string
}

// Name is a release binary's file name on the website.
func Name(version, arch string) string {
	return "hyperdrop-server-" + version + "-linux-" + arch + ".gz"
}

// Release answers the manifest's entry for exactly version.
func (s Source) Release(ctx context.Context, version string) (Release, error) {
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
	for _, r := range doc.Releases {
		if r.Version == version {
			return r, nil
		}
	}
	return Release{}, fmt.Errorf("HyperDrop Server %s is %w at %s yet", version, ErrUnpublished, s.Base)
}

// Binary downloads r's gzipped binary for arch and its signature file, and
// answers them only when both checks hold.
func (s Source) Binary(ctx context.Context, r Release, arch string) ([]byte, []byte, error) {
	f, ok := r.Linux[arch]
	if !ok || f.Length <= 0 {
		return nil, nil, fmt.Errorf("HyperDrop Server %s has no %s build", r.Version, arch)
	}
	if f.Length > MaxBinary {
		return nil, nil, fmt.Errorf("HyperDrop Server %s for %s is %d bytes, over the %d byte limit", r.Version, arch, f.Length, MaxBinary)
	}
	name := Name(r.Version, arch)
	z, err := s.get(ctx, s.Base+name, f.Length+1)
	if err != nil {
		return nil, nil, fmt.Errorf("downloading %s: %w", name, err)
	}
	if err := CheckDigest(name, z, f); err != nil {
		return nil, nil, err
	}
	sig, err := s.get(ctx, s.Base+name+".sig", maxSignature)
	if err != nil {
		return nil, nil, fmt.Errorf("downloading the signature of %s: %w", name, err)
	}
	if err := CheckSignature(name, z, sig, r.Version, arch, s.Keys, MaxRaw); err != nil {
		return nil, nil, err
	}
	return z, sig, nil
}

// CheckDigest holds gz to the manifest's length and SHA-256.
func CheckDigest(name string, gz []byte, f File) error {
	got := sha256.Sum256(gz)
	if int64(len(gz)) != f.Length || hex.EncodeToString(got[:]) != f.SHA256 {
		return fmt.Errorf("%s does not match the published size and checksum", name)
	}
	return nil
}

// CheckSignature decompresses gz within maxRaw and verifies sig over the raw
// binary for arch, signed as version by one of keys. The manifest's checksum
// covers only the gzipped bytes, so the bound is what stops the download host
// from making them expand without limit.
func CheckSignature(name string, gz, sig []byte, version, arch string, keys []string, maxRaw int64) error {
	zr, err := gzip.NewReader(bytes.NewReader(gz))
	if err != nil {
		return fmt.Errorf("%s is not a gzip file: %w", name, err)
	}
	defer zr.Close()
	raw, err := io.ReadAll(io.LimitReader(zr, maxRaw+1))
	if err != nil {
		return fmt.Errorf("%s could not decompress: %w", name, err)
	}
	if int64(len(raw)) > maxRaw {
		return fmt.Errorf("%s decompresses to more than the %d byte limit", name, maxRaw)
	}
	v, err := serversig.Verify(keys, sig, raw, arch)
	if err != nil {
		return err
	}
	if v.Version != version {
		return fmt.Errorf("%s is signed as %s", name, v.Version)
	}
	return nil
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
