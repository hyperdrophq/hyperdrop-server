package api

// The health verdict is a pure function of numbers, so it is table-tested.
// Each case is a state a real self-hosted box reaches; the assertions are on
// the LEVEL and the CODE, not the wording, since only those two are contract.

import (
	"encoding/json"
	"net/http"
	"path/filepath"
	"strings"
	"testing"

	"hyperdrop/server/internal/ddns"
	"hyperdrop/server/internal/domain"
	"hyperdrop/server/internal/store"
)

func hasReason(v healthVerdict, code string) bool {
	for _, r := range v.Reasons {
		if r.Code == code {
			return true
		}
	}
	return false
}

func TestHealthVerdict(t *testing.T) {
	const gb = int64(1) << 30
	cases := []struct {
		name  string
		in    healthInputs
		level string
		code  string // "" = expect no reasons
	}{
		{
			name:  "a healthy server",
			in:    healthInputs{FreeBytes: 50 * gb, ReserveBytes: gb, MemTotal: gb, MemAvailable: gb / 2, Drops: 10, MaxDrops: 1000},
			level: healthOK,
		},
		{
			name:  "disk approaching the reserve",
			in:    healthInputs{FreeBytes: 3 * gb / 2, ReserveBytes: gb, MemTotal: gb, MemAvailable: gb / 2},
			level: healthWarn, code: reasonDiskLow,
		},
		{
			name:  "disk below the reserve, where uploads already fail",
			in:    healthInputs{FreeBytes: gb / 2, ReserveBytes: gb, MemTotal: gb, MemAvailable: gb / 2},
			level: healthCritical, code: reasonDiskLow,
		},
		{
			name:  "memory tight",
			in:    healthInputs{FreeBytes: 50 * gb, ReserveBytes: gb, MemTotal: 1000, MemAvailable: 120},
			level: healthWarn, code: reasonMemoryLow,
		},
		{
			name:  "memory nearly gone",
			in:    healthInputs{FreeBytes: 50 * gb, ReserveBytes: gb, MemTotal: 1000, MemAvailable: 50},
			level: healthCritical, code: reasonMemoryLow,
		},
		{
			name:  "three quarters of the drop ceiling",
			in:    healthInputs{FreeBytes: 50 * gb, ReserveBytes: gb, MemTotal: gb, MemAvailable: gb / 2, Drops: 760, MaxDrops: 1000, AdmissionLimit: 900},
			level: healthWarn, code: reasonDropsHigh,
		},
		{
			name:  "at the ceiling, where creation is already refused",
			in:    healthInputs{FreeBytes: 50 * gb, ReserveBytes: gb, MemTotal: gb, MemAvailable: gb / 2, Drops: 950, MaxDrops: 1000, AdmissionLimit: 900},
			level: healthCritical, code: reasonDropsHigh,
		},
		{
			// Found live at a small ceiling: the server answered 507 to a
			// create while health said "ok", because critical was a fraction
			// of MaxDrops rather than the refusal point itself. 2 of 3 is
			// 67%, under the 75% warn line, and creation is already refused.
			name:  "refusing creation is critical whatever the fraction says",
			in:    healthInputs{FreeBytes: 50 * gb, ReserveBytes: gb, MemTotal: gb, MemAvailable: gb / 2, Drops: 2, MaxDrops: 3, AdmissionLimit: 2},
			level: healthCritical, code: reasonDropsHigh,
		},
		{
			name:  "a server with no admission limit never reports the ceiling as critical",
			in:    healthInputs{FreeBytes: 50 * gb, ReserveBytes: gb, MemTotal: gb, MemAvailable: gb / 2, Drops: 999, MaxDrops: 1000, AdmissionLimit: 0},
			level: healthWarn, code: reasonDropsHigh,
		},
		{
			name:  "degraded: more drops than the index can hold",
			in:    healthInputs{FreeBytes: 50 * gb, ReserveBytes: gb, MemTotal: gb, MemAvailable: gb / 2, Drops: 1000, MaxDrops: 1000, OverCapacity: 250},
			level: healthCritical, code: reasonIndexEvicted,
		},
		{
			name:  "no limits known: nothing to warn about",
			in:    healthInputs{FreeBytes: 50 * gb, MemTotal: 0, Drops: 10_000_000, MaxDrops: 0},
			level: healthOK,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := evaluateHealth(tc.in)
			if got.Level != tc.level {
				t.Errorf("level = %q, want %q (reasons %+v)", got.Level, tc.level, got.Reasons)
			}
			if tc.code == "" {
				if len(got.Reasons) != 0 {
					t.Errorf("expected no reasons, got %+v", got.Reasons)
				}
				return
			}
			if !hasReason(got, tc.code) {
				t.Errorf("missing reason %q, got %+v", tc.code, got.Reasons)
			}
		})
	}
}

// The verdict takes the WORST of its signals, and reports each one: an owner
// with two problems has to see both, or fixing the disk leaves them
// surprised by the memory.
func TestHealthVerdictTakesTheWorstAndKeepsEveryReason(t *testing.T) {
	const gb = int64(1) << 30
	got := evaluateHealth(healthInputs{
		FreeBytes: 3 * gb / 2, ReserveBytes: gb, // warn
		MemTotal: 1000, MemAvailable: 50, // critical
		Drops: 800, MaxDrops: 1000, AdmissionLimit: 900, // warn
	})
	if got.Level != healthCritical {
		t.Errorf("level = %q, want critical", got.Level)
	}
	for _, code := range []string{reasonDiskLow, reasonMemoryLow, reasonDropsHigh} {
		if !hasReason(got, code) {
			t.Errorf("missing reason %q from %+v", code, got.Reasons)
		}
	}
}

// A degraded server reports the eviction, not the drop count: "1000 of 1000"
// is true and useless next to "250 drops more than it can list".
func TestDegradedReplacesTheDropCountReason(t *testing.T) {
	got := evaluateHealth(healthInputs{Drops: 1000, MaxDrops: 1000, OverCapacity: 250})
	if hasReason(got, reasonDropsHigh) {
		t.Errorf("degraded verdict also reports the drop count: %+v", got.Reasons)
	}
	if !hasReason(got, reasonIndexEvicted) {
		t.Errorf("degraded verdict missing its own reason: %+v", got.Reasons)
	}
}

func TestByteText(t *testing.T) {
	for _, tc := range []struct {
		n    int64
		want string
	}{
		{999, "999 B"},
		{1000, "1.0 KB"}, // KB, as the app's ByteCountFormatter writes it
		{1_500_000, "1.5 MB"},
		{2_000_000_000, "2.0 GB"},
	} {
		if got := byteText(tc.n); got != tc.want {
			t.Errorf("byteText(%d) = %q, want %q", tc.n, got, tc.want)
		}
	}
}

// The verdict rides /api/usage, which is admin-only: how close the box is to
// failing is not something a guest account gets to read.
func TestUsageCarriesTheHealthVerdict(t *testing.T) {
	h, st := newTestAPIStore(t)
	st.ReservePercent = 10
	st.DiskSpace = func(string) (int64, int64, error) { return 400, 1000, nil }
	st.SetMaxDrops(1000)

	rec := doReq(t, h, "GET", "/api/usage", testToken, "")
	if rec.Code != 200 {
		t.Fatalf("usage = %d: %s", rec.Code, rec.Body)
	}
	var out struct {
		Health healthVerdict `json:"health"`
		Drops  struct {
			Count, Max, OverCapacity int
		} `json:"drops"`
		Index struct {
			Degraded  bool  `json:"degraded"`
			HeapBytes int64 `json:"heapBytes"`
		} `json:"index"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if out.Health.Level == "" {
		t.Error("usage carries no health verdict")
	}
	if out.Drops.Max != 1000 {
		t.Errorf("drops.max = %d, want 1000", out.Drops.Max)
	}
	if out.Index.HeapBytes <= 0 {
		t.Error("index.heapBytes is not measured")
	}
	if out.Index.Degraded {
		t.Error("a healthy server reports itself degraded")
	}
}

// /api/health is the public compat probe and stays minimal: an
// unauthenticated caller learns the version, not how the box is doing.
func TestPublicHealthLeaksNoState(t *testing.T) {
	h, st := newTestAPIStore(t)
	for i := 0; i < 3; i++ {
		createDrop(t, h, "s")
	}
	// Lower the ceiling under an existing volume, which is how a real server
	// reaches degraded: migrated onto a smaller box, or a shrunk GOMEMLIMIT.
	st.SetMaxDrops(1)
	if err := st.BuildIndexes(); err != nil {
		t.Fatal(err)
	}
	if !st.Degraded() {
		t.Fatal("setup: expected a degraded store")
	}
	rec := doReq(t, h, "GET", "/api/health", "", "")
	if rec.Code != 200 {
		t.Fatalf("health = %d", rec.Code)
	}
	body := rec.Body.String()
	for _, leak := range []string{"degraded", "health", "drops", "heapBytes", "freeBytes"} {
		if strings.Contains(body, leak) {
			t.Errorf("public health exposes %q: %s", leak, body)
		}
	}
}

// The domain rides the UNAUTHENTICATED health route, unlike GET /api/domain
// which is admin-only: a guest who joined over an IP is exactly the client that
// cannot read that route and most needs it, since links are composed
// client-side from the registry entry.
func TestHealthReportsTheDomainWhenOneIsSet(t *testing.T) {
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	dom, err := domain.Load(filepath.Join(t.TempDir(), "domain"), "203.0.113.7")
	if err != nil {
		t.Fatal(err)
	}
	h := New(st, testUsers(t), "2.0.0", dom, nil)

	if got := healthField(t, h, "domain"); got != nil {
		t.Fatalf("a server with no domain must omit it, got %v", got)
	}
	if err := dom.Adopt("drop.example.com"); err != nil {
		t.Fatal(err)
	}
	if got := healthField(t, h, "domain"); got != "drop.example.com" {
		t.Fatalf("domain = %v, want drop.example.com", got)
	}
}

// The channel names WHO owns the installed binary (Package Center on a
// Synology), so a client knows the API update path cannot apply. Absent on
// a normal VPS install: absence IS the normal case, not a missing field.
func TestHealthReportsTheInstallChannel(t *testing.T) {
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	dom, err := domain.Load(filepath.Join(t.TempDir(), "domain"), "203.0.113.7")
	if err != nil {
		t.Fatal(err)
	}
	h := NewWithMigration(st, testUsers(t), "1.19.0", dom, nil,
		Deployment{DataDir: t.TempDir(), Channel: "synology"})
	if got := healthField(t, h, "channel"); got != "synology" {
		t.Fatalf("channel = %v, want synology", got)
	}

	plain := NewWithMigration(st, testUsers(t), "1.19.0", dom, nil, Deployment{DataDir: t.TempDir()})
	if got := healthField(t, plain, "channel"); got != nil {
		t.Fatalf("channel must be absent on a normal install, got %v", got)
	}
}

// The platform and architecture are the two public, non-secret coordinates
// a client needs to link to the exact DSM package rather than a release picker.
func TestHealthReportsTheDSMPlatform(t *testing.T) {
	t.Setenv("HYPERDROP_PLATFORM", "dsm7")
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	dom, err := domain.Load(filepath.Join(t.TempDir(), "domain"), "203.0.113.7")
	if err != nil {
		t.Fatal(err)
	}
	h := NewWithMigration(st, testUsers(t), "1.46.0", dom, nil,
		Deployment{DataDir: t.TempDir(), Channel: "synology"})
	if got := healthField(t, h, "platform"); got != "dsm7" {
		t.Fatalf("platform = %v, want dsm7", got)
	}
}

func TestHealthOmitsUnknownPlatform(t *testing.T) {
	t.Setenv("HYPERDROP_PLATFORM", "something-else")
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	dom, err := domain.Load(filepath.Join(t.TempDir(), "domain"), "203.0.113.7")
	if err != nil {
		t.Fatal(err)
	}
	h := NewWithMigration(st, testUsers(t), "1.46.0", dom, nil,
		Deployment{DataDir: t.TempDir(), Channel: "synology"})
	if got := healthField(t, h, "platform"); got != nil {
		t.Fatalf("unknown platform must be absent, got %v", got)
	}
}

func healthField(t *testing.T, h http.Handler, key string) any {
	t.Helper()
	rec := doReq(t, h, "GET", "/api/health", "", "")
	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	return out[key]
}

func TestHealthDoesNotAdoptUnapprovedOrReleasedManagedDomain(t *testing.T) {
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	dom, err := domain.Load(filepath.Join(t.TempDir(), "domain"), "203.0.113.7")
	if err != nil {
		t.Fatal(err)
	}
	ds, err := ddns.Load(filepath.Join(t.TempDir(), "ddns"))
	if err != nil {
		t.Fatal(err)
	}
	upd := ddns.NewUpdater(ds, &ddns.Client{}, nil)
	h := New(st, testUsers(t), "2.0.0", dom, upd)
	if err := dom.Adopt("alice.hyperdrop.link"); err != nil {
		t.Fatal(err)
	}
	if got := healthField(t, h, "domain"); got != nil {
		t.Fatalf("released domain advertised: %v", got)
	}
	_ = ds.BeginClaim("alice", "token", "server")
	if got := healthField(t, h, "domain"); got != nil {
		t.Fatalf("unapproved domain advertised: %v", got)
	}
	_ = dom.Adopt("custom.example.com")
	if got := healthField(t, h, "domain"); got != "custom.example.com" {
		t.Fatalf("live custom domain hidden: %v", got)
	}
	_ = dom.Adopt("alice.hyperdrop.link")
	_ = ds.ConfirmClaim()
	if got := healthField(t, h, "domain"); got != "alice.hyperdrop.link" {
		t.Fatalf("approved domain hidden: %v", got)
	}
}
