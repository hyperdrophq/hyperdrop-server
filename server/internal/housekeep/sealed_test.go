package housekeep

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"hyperdrop/server/internal/metadb"
)

// seal makes drops/ unreadable, so any step that walks it fails loudly.
func seal(t *testing.T, x *fixture) {
	t.Helper()
	if os.Geteuid() == 0 {
		t.Skip("root reads everything")
	}
	drops := filepath.Join(x.dir, "drops")
	if err := os.Chmod(drops, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(drops, 0o755) })
}

// A quiet volume: three drops with content, one expiring in a month, one
// with a scheduled change far off, nothing pending, nothing staged.
func quietVolume(t *testing.T, x *fixture) {
	t.Helper()
	month := x.now.Add(30 * 24 * time.Hour)
	a := x.drop(t, metadb.CreateOptions{Name: "a", ExpiresAt: &month})
	b := x.drop(t, metadb.CreateOptions{Name: "b"})
	c := x.drop(t, metadb.CreateOptions{Name: "c"})
	for _, d := range []metadb.Drop{a, b, c} {
		x.upload(t, d.ID, "f", "content")
	}
	if _, err := x.db.Schedule(b.ID, metadb.Scheduled{Kind: metadb.ScheduledExpiry, ApplyAt: month, ExpiresAt: &month}); err != nil {
		t.Fatal(err)
	}
	// One warm-up pass, so the journal retention and optimize have run once.
	x.pass(x.now)
}

func TestAnIdlePassNeverTouchesTheDropsTree(t *testing.T) {
	x := setup(t)
	quietVolume(t, x)
	seal(t, x)
	res := x.pass(x.now.Add(time.Hour))
	if err := res.Err(); err != nil {
		t.Fatalf("an idle pass reached drops/: %v", err)
	}
	if res.Worked() {
		t.Fatalf("an idle pass did work: %+v", res)
	}
	if len(res.Lines()) != 0 {
		t.Fatalf("an idle pass has nothing to log: %v", res.Lines())
	}
}

func TestASealedTreeIsDetectedWhenAStepDoesReadIt(t *testing.T) {
	x := setup(t)
	quietVolume(t, x)
	seal(t, x)
	// The boot pass is the one reader of drops/ by design; under the seal
	// it must fail, which proves the seal is real and the idle test above
	// is not passing vacuously.
	if _, err := x.fs.Orphans(func(string) bool { return true }); err == nil {
		t.Fatal("Orphans read a sealed drops/ without error")
	}
	// A sweep that finds a candidate does read the disk: an expired drop
	// under the seal surfaces as an error, not as a silent success.
	past := x.now.Add(-time.Hour)
	d := x.drop(t, metadb.CreateOptions{Name: "expired", ExpiresAt: &past})
	_ = d
	res := x.pass(x.now)
	if res.ExpiredErr == nil {
		t.Fatalf("removing an expired drop's directory under the seal must fail: %+v", res)
	}
}
