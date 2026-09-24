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

func TestPlanSharesCopiesNewOnes(t *testing.T) {
	got := PlanShares(
		map[string]metadb.Fingerprint{"aaa": fp(1), "bbb": fp(2)},
		map[string]metadb.Fingerprint{"aaa": fp(1)},
	)
	want := []Action{{ShareID: "bbb"}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("PlanShares = %+v, want %+v", got, want)
	}
}

func TestPlanSharesSkipsUnchanged(t *testing.T) {
	same := map[string]metadb.Fingerprint{"aaa": fp(1), "bbb": fp(2)}
	if got := PlanShares(same, same); len(got) != 0 {
		t.Fatalf("PlanShares on identical sides = %+v, want none", got)
	}
}

func TestPlanSharesRecopiesChangedOnes(t *testing.T) {
	got := PlanShares(
		map[string]metadb.Fingerprint{"aaa": fp(9)},
		map[string]metadb.Fingerprint{"aaa": fp(1)},
	)
	want := []Action{{ShareID: "aaa"}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("PlanShares = %+v, want %+v", got, want)
	}
}

// The privacy case: a share deleted on the source during a long copy must be
// deleted on the destination, not left resurrected with working links.
func TestPlanSharesPropagatesDeletes(t *testing.T) {
	got := PlanShares(
		map[string]metadb.Fingerprint{"aaa": fp(1)},
		map[string]metadb.Fingerprint{"aaa": fp(1), "gone": fp(5)},
	)
	want := []Action{{ShareID: "gone", Delete: true}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("PlanShares = %+v, want %+v", got, want)
	}
}

func TestPlanSharesIsDeterministicallyOrdered(t *testing.T) {
	src := map[string]metadb.Fingerprint{"ccc": fp(1), "aaa": fp(1), "bbb": fp(1)}
	got := PlanShares(src, map[string]metadb.Fingerprint{})
	want := []Action{{ShareID: "aaa"}, {ShareID: "bbb"}, {ShareID: "ccc"}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("PlanShares = %+v, want %+v", got, want)
	}
}
