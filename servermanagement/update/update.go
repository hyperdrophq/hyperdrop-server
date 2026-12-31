// Package update checks the Server Management release manifest for a version
// newer than the one running, and installs a newer signed build over the
// running one.
package update

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"hyperdrop/servermanagement"
)

// Notice is a newer release: its version and build, what changed, and
// where to get it.
type Notice struct {
	Version string
	Build   int
	Notes   []string
	URL     string
}

// maxManifestBytes bounds how much of the manifest response Check reads. A
// release manifest is a few KB; this leaves room for a long history without
// letting an unbounded or malicious body hold the decoder open.
const maxManifestBytes = 1 << 20

// Manifest is the release manifest (releases.json), newest entry first.
type Manifest struct {
	// URL is where the manifest was read from; archive names resolve
	// against its directory. Fetch sets it.
	URL      string    `json:"-"`
	Releases []Release `json:"releases"`
}

// Release is one manifest entry.
type Release struct {
	Version string   `json:"version"`
	Build   int      `json:"build"`
	Notes   []string `json:"notes"`
	// Archives is keyed by platform: macos (the disk image), macos-update
	// (the zipped bundle an update installs), windows-amd64, linux-amd64,
	// linux-arm64.
	Archives map[string]Archive `json:"archives"`
}

// Archive is one download of a release.
type Archive struct {
	Archive string `json:"archive"`
	Length  int64  `json:"length"`
	SHA256  string `json:"sha256"`
	// Signature is the archive's .sig content (serversig.SignManagement), empty
	// for an archive released unsigned.
	Signature string `json:"signature,omitempty"`
}

// Newer reports whether candidate is a later major.minor.patch version than
// current. Either string failing to parse as three dot-separated integers
// answers false.
func Newer(candidate, current string) bool {
	c, ok := parseVersion(candidate)
	if !ok {
		return false
	}
	b, ok := parseVersion(current)
	if !ok {
		return false
	}
	for i := 0; i < 3; i++ {
		if c[i] != b[i] {
			return c[i] > b[i]
		}
	}
	return false
}

// NewerRelease reports whether the release at version and build is newer
// than the one at current and currentBuild: a higher build, the number every
// release moves up by one and never back, whatever its version says. A
// version failing to parse answers false, so a build with no release
// version is offered nothing.
func NewerRelease(version string, build int, current string, currentBuild int) bool {
	if _, ok := parseVersion(version); !ok {
		return false
	}
	if _, ok := parseVersion(current); !ok {
		return false
	}
	return build > currentBuild
}

func parseVersion(v string) ([3]int, bool) {
	var out [3]int
	parts := strings.Split(v, ".")
	if len(parts) != 3 {
		return out, false
	}
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil {
			return out, false
		}
		out[i] = n
	}
	return out, true
}

// release is a manifest's newest entry, and what the cache file keeps.
type release struct {
	Version string   `json:"version"`
	Build   int      `json:"build"`
	Notes   []string `json:"notes"`
}

// Check GETs the manifest at manifestURL, bound to ctx, and answers its
// newest entry as a Notice with downloadPage as its URL when that entry is
// newer than current at build (NewerRelease). A request that fails, a
// non-200 status, a body past maxManifestBytes, an unreadable body or an
// entry no newer all answer false.
func Check(ctx context.Context, client *http.Client, manifestURL, current string, build int, downloadPage string) (Notice, bool) {
	newest, ok := fetch(ctx, client, manifestURL)
	if !ok {
		return Notice{}, false
	}
	return notice(newest, current, build, downloadPage)
}

// fetch reads the manifest's newest entry; false for any failure or an
// empty manifest.
func fetch(ctx context.Context, client *http.Client, manifestURL string) (release, bool) {
	m, ok := Fetch(ctx, client, manifestURL)
	if !ok || len(m.Releases) == 0 {
		return release{}, false
	}
	r := m.Releases[0]
	return release{Version: r.Version, Build: r.Build, Notes: r.Notes}, true
}

// Fetch GETs the manifest at manifestURL, bound to ctx, with its URL set. The
// request names this program, its version and the system, the same for every
// install of that version: the website's daily totals count by it. A
// request that fails, a non-200 status, a body past maxManifestBytes or an
// unreadable body answer false.
func Fetch(ctx context.Context, client *http.Client, manifestURL string) (Manifest, bool) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, manifestURL, nil)
	if err != nil {
		return Manifest{}, false
	}
	req.Header.Set("User-Agent", "hyperdrop-server-management/"+servermanagement.Version+" ("+runtime.GOOS+")")
	resp, err := client.Do(req)
	if err != nil {
		return Manifest{}, false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return Manifest{}, false
	}
	var m Manifest
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxManifestBytes)).Decode(&m); err != nil {
		return Manifest{}, false
	}
	m.URL = manifestURL
	return m, true
}

// notice is newest as a Notice when it is newer than current at build.
func notice(newest release, current string, build int, downloadPage string) (Notice, bool) {
	if !NewerRelease(newest.Version, newest.Build, current, build) {
		return Notice{}, false
	}
	return Notice{Version: newest.Version, Build: newest.Build, Notes: newest.Notes, URL: downloadPage}, true
}

const (
	// CacheTTL is how long Cached reuses a manifest's answer.
	CacheTTL = time.Hour
	// CheckTimeout bounds one manifest request of Cached.
	CheckTimeout = 10 * time.Second
)

// now and checkTimeout are the clock and the request bound Cached uses;
// tests replace them.
var (
	now          = time.Now
	checkTimeout = CheckTimeout
)

// cacheFile is what Cached keeps at its cache path: which manifest answered,
// when, and its newest entry.
type cacheFile struct {
	Manifest string    `json:"manifest"`
	Checked  time.Time `json:"checked"`
	Newest   release   `json:"newest"`
}

// Cached is Check through the cache file at cachePath. The manifest's
// newest entry (its version, build and notes) is kept there for CacheTTL,
// and an answer that young is compared with current at build without a
// request; otherwise the manifest is read
// again, bounded by CheckTimeout, and its answer written back (mode 0600).
// A failed read writes nothing and answers false, so the next call reads
// the manifest again. A cache file that cannot be read or written is
// treated as absent.
func Cached(ctx context.Context, client *http.Client, cachePath, manifestURL, current string, build int, downloadPage string) (Notice, bool) {
	if raw, err := os.ReadFile(cachePath); err == nil {
		var c cacheFile
		if json.Unmarshal(raw, &c) == nil && c.Manifest == manifestURL {
			if age := now().Sub(c.Checked); age >= 0 && age < CacheTTL {
				return notice(c.Newest, current, build, downloadPage)
			}
		}
	}
	cctx, cancel := context.WithTimeout(ctx, checkTimeout)
	defer cancel()
	newest, ok := fetch(cctx, client, manifestURL)
	if !ok {
		return Notice{}, false
	}
	writeCache(cachePath, cacheFile{Manifest: manifestURL, Checked: now(), Newest: newest})
	return notice(newest, current, build, downloadPage)
}

// writeCache replaces the cache file in one rename; a failure leaves the
// old file or none.
func writeCache(path string, c cacheFile) {
	data, err := json.Marshal(c)
	if err != nil {
		return
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return
	}
	f, err := os.CreateTemp(dir, filepath.Base(path)+".*.tmp")
	if err != nil {
		return
	}
	tmp := f.Name()
	_, werr := f.Write(data)
	if cerr := f.Close(); werr != nil || cerr != nil {
		os.Remove(tmp)
		return
	}
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
	}
}
