package netprobe

import (
	"context"
	"errors"
	"testing"
)

// One provider per tick, in turn, so no operator's free service carries more
// than its share of the fleet.
func TestRotatorAsksOneProviderPerTickInTurn(t *testing.T) {
	r := NewRotator()
	var asked []string
	r.SetLookupForTest(func(_ context.Context, p Probe) (string, error) {
		asked = append(asked, p.Name)
		return "203.0.113.7", nil
	})
	for i := 0; i < len(Probes)+1; i++ {
		if got, ok := r.Address(context.Background()); !ok || got != "203.0.113.7" {
			t.Fatalf("tick %d: got %q %v", i, got, ok)
		}
	}
	if len(asked) != len(Probes)+1 {
		t.Fatalf("asked %v, want one provider per tick", asked)
	}
	if asked[0] == asked[1] {
		t.Fatalf("asked %v, want a different provider each tick", asked)
	}
	if asked[len(Probes)] != asked[0] {
		t.Fatalf("asked %v, want the rotation to wrap round", asked)
	}
}

// A failing provider costs the next one in the list, not the whole tick: the
// answer still arrives.
func TestAFailingProviderFallsThroughWithinTheSameTick(t *testing.T) {
	r := NewRotator()
	r.SetLookupForTest(func(_ context.Context, p Probe) (string, error) {
		if p.Name == Probes[0].Name {
			return "", errors.New("resolver refused")
		}
		return "198.51.100.4", nil
	})
	got, ok := r.Address(context.Background())
	if !ok || got != "198.51.100.4" {
		t.Fatalf("got %q %v, want the next provider's answer", got, ok)
	}
}

// Only when every provider fails in one tick is the answer unknown. That
// changes nothing upstream: the previous address stands.
func TestUnknownOnlyWhenEveryProviderFails(t *testing.T) {
	r := NewRotator()
	r.SetLookupForTest(func(context.Context, Probe) (string, error) {
		return "", errors.New("no")
	})
	if got, ok := r.Address(context.Background()); ok {
		t.Fatalf("got %q %v, want unknown", got, ok)
	}
}

// A provider that keeps failing is asked less and less often, so a dead
// service does not cost a query every minute forever.
func TestARepeatedlyFailingProviderIsBackedOff(t *testing.T) {
	r := NewRotator()
	asked := map[string]int{}
	r.SetLookupForTest(func(_ context.Context, p Probe) (string, error) {
		asked[p.Name]++
		if p.Name == Probes[0].Name {
			return "", errors.New("down")
		}
		return "203.0.113.7", nil
	})
	for i := 0; i < 30; i++ {
		r.Address(context.Background())
	}
	healthy := asked[Probes[1].Name]
	if asked[Probes[0].Name] >= healthy {
		t.Fatalf("failing provider asked %d times, healthy one %d: want the failing one backed off",
			asked[Probes[0].Name], healthy)
	}
}

// A provider that comes back is trusted again rather than being punished for
// an outage it has recovered from.
func TestBackoffClearsOnSuccess(t *testing.T) {
	r := NewRotator()
	down := true
	r.SetLookupForTest(func(_ context.Context, p Probe) (string, error) {
		if p.Name == Probes[0].Name && down {
			return "", errors.New("down")
		}
		return "203.0.113.7", nil
	})
	for i := 0; i < 10; i++ {
		r.Address(context.Background())
	}
	down = false
	asked := 0
	r.SetLookupForTest(func(_ context.Context, p Probe) (string, error) {
		if p.Name == Probes[0].Name {
			asked++
		}
		return "203.0.113.7", nil
	})
	for i := 0; i < 30; i++ {
		r.Address(context.Background())
	}
	if asked == 0 {
		t.Fatal("a recovered provider was never asked again")
	}
}

// The three providers the design names, all IN-class so net.Resolver covers
// them with no new dependency.
func TestTheProviderListIsTheDesignedOne(t *testing.T) {
	want := map[string]string{
		"myip.opendns.com":        "resolver1.opendns.com:53",
		"whoami.akamai.net":       "ns1-1.akamaitech.net:53",
		"o-o.myaddr.l.google.com": "ns1.google.com:53",
	}
	if len(Probes) != len(want) {
		t.Fatalf("got %d probes, want %d", len(Probes), len(want))
	}
	for _, p := range Probes {
		if want[p.Query] != p.Resolver {
			t.Errorf("probe %q resolves at %q, want %q", p.Query, p.Resolver, want[p.Query])
		}
	}
}
