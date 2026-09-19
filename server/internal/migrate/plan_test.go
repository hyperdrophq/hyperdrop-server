package migrate

import (
	"fmt"
	"reflect"
	"testing"

	"hyperdrop/server/internal/metadb"
)

func fp(n int64) metadb.Fingerprint {
	return metadb.Fingerprint(fmt.Sprintf("fp-%d", n))
}

func TestPlanDropsCopiesNewOnes(t *testing.T) {
	got := PlanDrops(
		map[string]metadb.Fingerprint{"aaa": fp(1), "bbb": fp(2)},
		map[string]metadb.Fingerprint{"aaa": fp(1)},
	)
	want := []Action{{DropID: "bbb"}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("PlanDrops = %+v, want %+v", got, want)
	}
}

func TestPlanDropsSkipsUnchanged(t *testing.T) {
	same := map[string]metadb.Fingerprint{"aaa": fp(1), "bbb": fp(2)}
	if got := PlanDrops(same, same); len(got) != 0 {
		t.Fatalf("PlanDrops on identical sides = %+v, want none", got)
	}
}

func TestPlanDropsRecopiesChangedOnes(t *testing.T) {
	got := PlanDrops(
		map[string]metadb.Fingerprint{"aaa": fp(9)},
		map[string]metadb.Fingerprint{"aaa": fp(1)},
	)
	want := []Action{{DropID: "aaa"}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("PlanDrops = %+v, want %+v", got, want)
	}
}

// The privacy case: a drop deleted on the source during a long copy must be
// deleted on the destination, not left resurrected with working links.
func TestPlanDropsPropagatesDeletes(t *testing.T) {
	got := PlanDrops(
		map[string]metadb.Fingerprint{"aaa": fp(1)},
		map[string]metadb.Fingerprint{"aaa": fp(1), "gone": fp(5)},
	)
	want := []Action{{DropID: "gone", Delete: true}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("PlanDrops = %+v, want %+v", got, want)
	}
}

func TestPlanDropsIsDeterministicallyOrdered(t *testing.T) {
	src := map[string]metadb.Fingerprint{"ccc": fp(1), "aaa": fp(1), "bbb": fp(1)}
	got := PlanDrops(src, map[string]metadb.Fingerprint{})
	want := []Action{{DropID: "aaa"}, {DropID: "bbb"}, {DropID: "ccc"}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("PlanDrops = %+v, want %+v", got, want)
	}
}

func TestMissingHashesDedupesAndPreservesOrder(t *testing.T) {
	got := MissingHashes(
		[]string{"h1", "h2", "h1", "h3"},
		map[string]bool{"h2": true},
	)
	want := []string{"h1", "h3"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("MissingHashes = %v, want %v", got, want)
	}
}

func TestMissingHashesEmptyWhenDestHasAll(t *testing.T) {
	if got := MissingHashes([]string{"h1"}, map[string]bool{"h1": true}); len(got) != 0 {
		t.Fatalf("MissingHashes = %v, want none", got)
	}
}
