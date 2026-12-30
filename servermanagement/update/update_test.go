package update

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"hyperdrop/servermanagement"
)

func TestNewer(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want bool
	}{{"0.3.1", "0.3.0", true}, {"0.3.0", "0.3.0", false}, {"1.0.0", "0.9.9", true}, {"0.2.9", "0.3.0", false}, {"junk", "0.3.0", false}} {
		if got := Newer(c.a, c.b); got != c.want {
			t.Errorf("Newer(%q,%q)=%v", c.a, c.b, got)
		}
	}
}

// A release is newer by its version, and at the same version by its
// build: a build-only release is an update.
func TestNewerRelease(t *testing.T) {
	for _, c := range []struct {
		v    string
		b    int
		cv   string
		cb   int
		want bool
	}{
		{"0.4.0", 11, "0.4.0", 10, true},
		{"0.4.0", 10, "0.4.0", 10, false},
		{"0.4.0", 9, "0.4.0", 10, false},
		{"0.4.1", 11, "0.4.0", 10, true},
		// The build decides, so a release whose version starts over (a
		// version reset) still reaches every installed copy.
		{"0.3.9", 12, "0.4.0", 10, true},
		{"0.4.1", 10, "0.4.0", 10, false},
		{"junk", 12, "0.4.0", 10, false},
	} {
		if got := NewerRelease(c.v, c.b, c.cv, c.cb); got != c.want {
			t.Errorf("NewerRelease(%q,%d,%q,%d)=%v", c.v, c.b, c.cv, c.cb, got)
		}
	}
}

// A release with the running version and a higher build is a notice.
func TestCheckOffersABuildOnlyRelease(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"releases":[{"version":"0.4.0","build":11,"notes":["fix"]}]}`))
	}))
	defer srv.Close()
	n, ok := Check(context.Background(), srv.Client(), srv.URL, "0.4.0", 10, "https://d/")
	if !ok || n.Version != "0.4.0" || n.Build != 11 {
		t.Fatalf("%+v %v", n, ok)
	}
	if _, ok := Check(context.Background(), srv.Client(), srv.URL, "0.4.0", 11, "https://d/"); ok {
		t.Fatal("the running build is not an update")
	}
	cache := filepath.Join(t.TempDir(), "update-check.json")
	if n, ok := Cached(context.Background(), srv.Client(), cache, srv.URL, "0.4.0", 10, "https://d/"); !ok || n.Build != 11 {
		t.Fatalf("cached, first: %+v %v", n, ok)
	}
	srv.Close()
	if n, ok := Cached(context.Background(), http.DefaultClient, cache, srv.URL, "0.4.0", 10, "https://d/"); !ok || n.Build != 11 {
		t.Fatalf("from the cache: %+v %v", n, ok)
	}
	if _, ok := Cached(context.Background(), http.DefaultClient, cache, srv.URL, "0.4.0", 11, "https://d/"); ok {
		t.Fatal("the cache offered the running build")
	}
}

// The website's daily totals read the version from this name.
func TestACheckNamesServerManagementAndItsVersion(t *testing.T) {
	var agent string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		agent = r.UserAgent()
		w.Write([]byte(`{"releases":[]}`))
	}))
	defer srv.Close()
	if _, ok := Fetch(context.Background(), srv.Client(), srv.URL); !ok {
		t.Fatal("the manifest was not read")
	}
	if want := "hyperdrop-server-management/" + servermanagement.Version + " (" + runtime.GOOS + ")"; agent != want {
		t.Fatalf("User-Agent = %q, want %q", agent, want)
	}
}

func TestCheckReadsTheNewestEntry(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"releases":[{"version":"0.4.0","build":6,"notes":["A","B"]},{"version":"0.3.0","build":5}]}`))
	}))
	defer srv.Close()
	n, ok := Check(context.Background(), srv.Client(), srv.URL, "0.3.0", 5, "https://d/")
	if !ok || n.Version != "0.4.0" || len(n.Notes) != 2 || n.URL != "https://d/" {
		t.Fatalf("%+v %v", n, ok)
	}
	if _, ok := Check(context.Background(), srv.Client(), srv.URL, "0.4.0", 6, "https://d/"); ok {
		t.Fatal("current is not an update")
	}
	if _, ok := Check(context.Background(), srv.Client(), "http://127.0.0.1:1/x", "0.3.0", 5, "https://d/"); ok {
		t.Fatal("an unreachable manifest is no notice")
	}
}

// TestCheckRefusesAnOversizedManifest proves the body is read through a
// bounded reader: this manifest is complete, valid JSON naming a version
// newer than current, but well past maxManifestBytes, so decoding it whole
// would answer a notice. Bounded, the decoder sees a truncated document and
// Check answers false instead of hanging or panicking on the oversized body.
func TestCheckRefusesAnOversizedManifest(t *testing.T) {
	padding := strings.Repeat("x", 2<<20)
	body := `{"releases":[{"version":"9.9.9","build":99,"notes":["` + padding + `"]}]}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(body))
	}))
	defer srv.Close()
	if _, ok := Check(context.Background(), srv.Client(), srv.URL, "0.3.0", 5, "https://d/"); ok {
		t.Fatal("an oversized manifest is no notice")
	}
}

// Cached reads the manifest once an hour: a second call within the hour
// answers from the cache file without a request, a call past it asks
// again, and a failed check writes nothing, so the next call asks again.
func TestCachedChecksOnceAnHour(t *testing.T) {
	var hits int
	version := "0.4.0"
	fail := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		if fail {
			w.WriteHeader(500)
			return
		}
		build := map[string]string{"0.4.0": "6", "0.5.0": "7"}[version]
		w.Write([]byte(`{"releases":[{"version":"` + version + `","build":` + build + `,"notes":["A"]}]}`))
	}))
	defer srv.Close()
	clock := time.Date(2026, 9, 28, 12, 0, 0, 0, time.UTC)
	now = func() time.Time { return clock }
	defer func() { now = time.Now }()
	cache := filepath.Join(t.TempDir(), "update-check.json")

	n, ok := Cached(context.Background(), srv.Client(), cache, srv.URL, "0.3.0", 5, "https://d/")
	if !ok || n.Version != "0.4.0" || len(n.Notes) != 1 || n.URL != "https://d/" || hits != 1 {
		t.Fatalf("first: %+v %v hits %d", n, ok, hits)
	}
	if info, err := os.Stat(cache); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("cache file: %v %v", info, err)
	}
	version = "0.5.0"
	clock = clock.Add(59 * time.Minute)
	if n, ok := Cached(context.Background(), srv.Client(), cache, srv.URL, "0.3.0", 5, "https://d/"); !ok || n.Version != "0.4.0" || hits != 1 {
		t.Fatalf("within the hour: %+v %v hits %d", n, ok, hits)
	}
	// The cache holds the newest release, not the verdict: the running
	// version it is compared with may have moved.
	if _, ok := Cached(context.Background(), srv.Client(), cache, srv.URL, "0.4.0", 6, "https://d/"); ok || hits != 1 {
		t.Fatalf("a cached release no newer than the running one: %v hits %d", ok, hits)
	}
	// Another manifest is not answered from this one's cache.
	if _, ok := Cached(context.Background(), srv.Client(), cache, srv.URL+"/other", "0.3.0", 5, "https://d/"); !ok || hits != 2 {
		t.Fatalf("another manifest: %v hits %d", ok, hits)
	}
	clock = clock.Add(2 * time.Hour)
	fail = true
	if _, ok := Cached(context.Background(), srv.Client(), cache, srv.URL, "0.3.0", 5, "https://d/"); ok || hits != 3 {
		t.Fatalf("a failed check: %v hits %d", ok, hits)
	}
	fail = false
	if n, ok := Cached(context.Background(), srv.Client(), cache, srv.URL, "0.3.0", 5, "https://d/"); !ok || n.Version != "0.5.0" || hits != 4 {
		t.Fatalf("after a failed check: %+v %v hits %d", n, ok, hits)
	}
}

// Cached gives up on a manifest that does not answer within CheckTimeout.
func TestCachedGivesUpAfterTheTimeout(t *testing.T) {
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}))
	defer srv.Close()
	defer close(release)
	checkTimeout = 50 * time.Millisecond
	defer func() { checkTimeout = CheckTimeout }()
	start := time.Now()
	if _, ok := Cached(context.Background(), srv.Client(), filepath.Join(t.TempDir(), "c.json"), srv.URL, "0.3.0", 5, "https://d/"); ok {
		t.Fatal("a manifest that never answered is a notice")
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Fatalf("waited %v", d)
	}
}

// ManifestURL is HYPERDROP_SERVER_MANAGEMENT_MANIFEST when it names an https URL or an
// http URL on a loopback host, and the published manifest otherwise.
func TestManifestURLTakesARehearsalOverride(t *testing.T) {
	for v, want := range map[string]string{
		"": servermanagement.ManifestURL,
		"https://rehearsal.example/ss/releases.json": "https://rehearsal.example/ss/releases.json",
		"http://127.0.0.1:8099/ss/releases.json":     "http://127.0.0.1:8099/ss/releases.json",
		"http://localhost:8099/releases.json":        "http://localhost:8099/releases.json",
		"http://[::1]:8099/releases.json":            "http://[::1]:8099/releases.json",
		"http://rehearsal.example/releases.json":     servermanagement.ManifestURL,
		"http://192.168.1.5/releases.json":           servermanagement.ManifestURL,
		"ftp://rehearsal.example/releases.json":      servermanagement.ManifestURL,
		"https:///releases.json":                     servermanagement.ManifestURL,
		"releases.json":                              servermanagement.ManifestURL,
	} {
		t.Setenv(ManifestEnv, v)
		if got := ManifestURL(); got != want {
			t.Errorf("%s=%q: %q, want %q", ManifestEnv, v, got, want)
		}
	}
}
