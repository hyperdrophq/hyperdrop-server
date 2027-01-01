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
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"

	"hyperdrop/core/pqsig"
	"hyperdrop/core/releasemanifest"
	"hyperdrop/core/serversig"
)

// DefaultBase is where the website publishes the manifest and the binaries.
const DefaultBase = releasemanifest.DefaultBase

const (
	maxManifest  = 1 << 20
	maxSignature = 4 << 10
	// MaxBinary bounds a gzipped binary; a real release is about 8 MB.
	MaxBinary = 64 << 20
	// MaxRaw bounds what a binary may decompress to; a real release is
	// about 20 MB raw.
	MaxRaw = 128 << 20
)

// ErrUnpublished is a version the manifest does not list.
var ErrUnpublished = errors.New("not published")

// File and Release are the manifest's own types (core/releasemanifest).
type (
	File    = releasemanifest.File
	Release = releasemanifest.Release
)

// Source is where releases come from and the keys a binary must be signed by.
type Source struct {
	HTTP *http.Client
	Base string // ends in "/"
	Keys []string
	// KeysMLDSA are the keys of a release's ML-DSA signature.
	KeysMLDSA []string
}

// Name is a release binary's file name on the website.
func Name(version, arch string) string {
	return releasemanifest.BinaryName(version, arch)
}

// Manifest reads the website's whole server manifest.
func (s Source) Manifest(ctx context.Context) (releasemanifest.Manifest, error) {
	body, err := s.get(ctx, s.Base+"releases.json", maxManifest)
	if err != nil {
		return releasemanifest.Manifest{}, fmt.Errorf("could not read the server releases from %s: %w", s.Base, err)
	}
	m, err := releasemanifest.Parse(body)
	if err != nil {
		return releasemanifest.Manifest{}, fmt.Errorf("the server releases at %s are unreadable", s.Base)
	}
	return m, nil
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

// Binary downloads r's gzipped binary for arch and its signatures, and
// answers them only when every check holds.
func (s Source) Binary(ctx context.Context, r Release, arch string) ([]byte, serversig.Signatures, error) {
	var none serversig.Signatures
	f, ok := r.Linux[arch]
	if !ok || f.Length <= 0 {
		return nil, none, fmt.Errorf("HyperDrop Server %s has no %s build", r.Version, arch)
	}
	if f.Length > MaxBinary {
		return nil, none, fmt.Errorf("HyperDrop Server %s for %s is %d bytes, over the %d byte limit", r.Version, arch, f.Length, MaxBinary)
	}
	name := Name(r.Version, arch)
	z, err := s.get(ctx, s.Base+name, f.Length+1)
	if err != nil {
		return nil, none, fmt.Errorf("downloading %s: %w", name, err)
	}
	if err := CheckDigest(name, z, f); err != nil {
		return nil, none, err
	}
	sig, err := s.get(ctx, s.Base+name+".sig", maxSignature)
	if err != nil {
		return nil, none, fmt.Errorf("downloading the signature of %s: %w", name, err)
	}
	if err := CheckSignature(name, z, sig, r.Version, arch, s.Keys, MaxRaw); err != nil {
		return nil, none, err
	}
	second, err := s.SecondSignature(ctx, name, sig)
	if err != nil {
		return nil, none, err
	}
	return z, serversig.Signatures{File: sig, MLDSA: second}, nil
}

// SecondSignature downloads name's raw ML-DSA signature and holds it to the
// statement of sig, the signature file already checked. It answers nil for
// one that is missing and accepted.
func (s Source) SecondSignature(ctx context.Context, name string, sig []byte) ([]byte, error) {
	raw, err := serversig.FetchMLDSA(ctx, name, func(ctx context.Context) ([]byte, error) {
		return s.get(ctx, s.Base+name+pqsig.Suffix, pqsig.MaxFile+1)
	})
	if err != nil {
		return nil, err
	}
	if err := (serversig.Signatures{File: sig, MLDSA: raw}).Check(s.KeysMLDSA); err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	return raw, nil
}

// CheckDigest holds gz to the manifest's length and SHA-256.
func CheckDigest(name string, gz []byte, f File) error {
	return releasemanifest.CheckDigest(name, gz, f)
}

// CheckSignature verifies sig over the raw binary gz decompresses to, for
// arch, signed as version by one of keys, decompressing as a stream that
// fails once it passes maxRaw. The manifest's checksum covers only the
// gzipped bytes, so the bound is what stops the download host from making
// them expand without limit, and the stream is what keeps the check from
// holding them.
func CheckSignature(name string, gz, sig []byte, version, arch string, keys []string, maxRaw int64) error {
	zr, err := gzip.NewReader(bytes.NewReader(gz))
	if err != nil {
		return fmt.Errorf("%s is not a gzip file: %w", name, err)
	}
	defer zr.Close()
	v, err := serversig.VerifyReader(keys, sig, &boundedReader{r: zr, left: maxRaw}, arch)
	var unpack *unpackError
	switch {
	case errors.As(err, &unpack) && unpack.err == nil:
		return fmt.Errorf("%s decompresses to more than the %d byte limit", name, maxRaw)
	case errors.As(err, &unpack):
		return fmt.Errorf("%s could not decompress: %w", name, unpack.err)
	case err != nil:
		return err
	}
	if v.Version != version {
		return fmt.Errorf("%s is signed as %s", name, v.Version)
	}
	return nil
}

// unpackError is a decompression that failed (err) or passed its bound (err
// nil).
type unpackError struct{ err error }

func (e *unpackError) Error() string {
	if e.err == nil {
		return "decompresses past its bound"
	}
	return e.err.Error()
}

// boundedReader reads at most left bytes of r and fails the read that would
// go past them.
type boundedReader struct {
	r    io.Reader
	left int64
}

func (b *boundedReader) Read(p []byte) (int, error) {
	if int64(len(p)) > b.left+1 {
		p = p[:b.left+1]
	}
	n, err := b.r.Read(p)
	if b.left -= int64(n); b.left < 0 {
		return 0, &unpackError{}
	}
	if err != nil && err != io.EOF {
		return n, &unpackError{err}
	}
	return n, err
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
