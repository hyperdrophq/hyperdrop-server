package dnssetup

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"
)

func TestWaitForAEventuallySucceeds(t *testing.T) {
	ip := netip.MustParseAddr("203.0.113.7")
	attempts := 0
	w := &Waiter{
		Interval: time.Millisecond,
		LookupNetIP: func(ctx context.Context, resolver, host string) ([]netip.Addr, error) {
			attempts++
			if attempts < 3 {
				return []netip.Addr{netip.MustParseAddr("198.51.100.1")}, nil
			}
			return []netip.Addr{ip}, nil
		},
	}
	var progress int
	err := w.WaitForA(context.Background(), "share.example.com", ip, func(int) { progress++ })
	if err != nil {
		t.Fatal(err)
	}
	if attempts < 3 || progress == 0 {
		t.Fatalf("attempts=%d progress=%d", attempts, progress)
	}
}

func TestWaitForARespectsContext(t *testing.T) {
	w := &Waiter{
		Interval: time.Millisecond,
		LookupNetIP: func(ctx context.Context, resolver, host string) ([]netip.Addr, error) {
			return nil, errors.New("NXDOMAIN")
		},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	err := w.WaitForA(ctx, "share.example.com", netip.MustParseAddr("203.0.113.7"), nil)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v, want deadline", err)
	}
}

func TestLookupAFallsBackToSecondResolver(t *testing.T) {
	ip := netip.MustParseAddr("203.0.113.7")
	var tried []string
	w := &Waiter{
		Resolvers: []string{"1.1.1.1:53", "8.8.8.8:53"},
		LookupNetIP: func(ctx context.Context, resolver, host string) ([]netip.Addr, error) {
			tried = append(tried, resolver)
			if resolver == "1.1.1.1:53" {
				return nil, errors.New("timeout")
			}
			return []netip.Addr{ip}, nil
		},
	}
	got, err := w.LookupA(context.Background(), "share.example.com")
	if err != nil || len(got) != 1 || got[0] != ip {
		t.Fatalf("got %v err %v", got, err)
	}
	if len(tried) != 2 {
		t.Fatalf("tried = %v, want both resolvers", tried)
	}
}
