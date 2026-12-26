//go:build !race

package metadb

import (
	"testing"
	"time"
)

// Measure the uninstrumented code. The export runs this test separately
// before the race suite, where TestPublishFilesLargeBatches exercises the
// same publishes and checks their results.
// The prefix checks stay linear in the commit's size: committing four
// times the files into a share holding four times the rows takes about
// four times as long, where a check scanning every row per path would take
// about sixteen. On Unix compare CPU time: other packages running alongside
// this one can take the CPU for different parts of the two measurements.
func TestPublishFilesPrefixChecksStayLinear(t *testing.T) {
	const small, large = smallPublish, largePublish
	publishBatch(t, small) // warms the statement cache and the allocator
	a, b := publishBatch(t, small), publishBatch(t, large)
	check := func(name string, x, y time.Duration) {
		t.Helper()
		if x <= 0 || y <= 0 {
			t.Fatalf("%s: no measurable time (%v, %v)", name, x, y)
		}
		t.Logf("%s: %d commits %v, %d commits %v", name, small, x, large, y)
		if ratio := float64(y) / float64(x); ratio > 8 {
			t.Errorf("%s: %d commits took %v and %d took %v: %.1fx for 4x the files", name, small, x, large, y, ratio)
		}
	}
	check("publish", a.publish, b.publish)
	check("prefix checks", a.paths, b.paths)
}
