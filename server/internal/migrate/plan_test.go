package migrate

import (
	"reflect"
	"testing"

	"hyperdrop/server/internal/store"
)

func fp(n int64) store.Fingerprint {
	return store.Fingerprint{MetaMod: n, MetaSize: n, EntriesMod: n, EntriesSize: n}
}

func TestPlanSharesCopiesNewOnes(t *testing.T) {
	got := PlanShares(
		map[string]store.Fingerprint{"aaa": fp(1), "bbb": fp(2)},
		map[string]store.Fingerprint{"aaa": fp(1)},
	)
	want := []Action{{ShareID: "bbb"}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("PlanShares = %+v, want %+v", got, want)
	}
}

func TestPlanSharesSkipsUnchanged(t *testing.T) {
	same := map[string]store.Fingerprint{"aaa": fp(1), "bbb": fp(2)}
	if got := PlanShares(same, same); len(got) != 0 {
		t.Fatalf("PlanShares on identical sides = %+v, want none", got)
	}
}

func TestPlanSharesRecopiesChangedOnes(t *testing.T) {
	got := PlanShares(
		map[string]store.Fingerprint{"aaa": fp(9)},
		map[string]store.Fingerprint{"aaa": fp(1)},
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
		map[string]store.Fingerprint{"aaa": fp(1)},
		map[string]store.Fingerprint{"aaa": fp(1), "gone": fp(5)},
	)
	want := []Action{{ShareID: "gone", Delete: true}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("PlanShares = %+v, want %+v", got, want)
	}
}

func TestPlanSharesIsDeterministicallyOrdered(t *testing.T) {
	src := map[string]store.Fingerprint{"ccc": fp(1), "aaa": fp(1), "bbb": fp(1)}
	got := PlanShares(src, map[string]store.Fingerprint{})
	want := []Action{{ShareID: "aaa"}, {ShareID: "bbb"}, {ShareID: "ccc"}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("PlanShares = %+v, want %+v", got, want)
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
