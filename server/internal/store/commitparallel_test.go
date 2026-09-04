package store

import (
	"fmt"
	"strings"
	"sync"
	"testing"
)

// Commits into UNRELATED shares, parameterised by client count.
//
// The point of sharding the store's meta lock: with a global one, ns/op stays
// flat as clients rise because every commit waits on every other commit's
// fsync. Measured on LINUX, which is what the server runs on, 8 clients went
// from about 1.63 ms/op to about 0.83 ms/op.
//
// Run it on macOS and the difference vanishes: APFS serializes concurrent
// fsyncs to one volume in the filesystem, so the lock was never the constraint
// there. That is worth knowing before optimising anything else here from a
// Mac.
//
//	go test -run xxx -bench BenchmarkCommits -benchtime 120x ./internal/store/
func benchCommits(b *testing.B, clients int) {
	s, err := New(b.TempDir())
	if err != nil {
		b.Fatal(err)
	}
	ids := make([]string, clients)
	for i := range ids {
		sh, err := s.CreateShare(CreateOptions{Name: fmt.Sprintf("s%d", i), Owner: "alice"})
		if err != nil {
			b.Fatal(err)
		}
		ids[i] = sh.ID
	}
	per := max(b.N/clients, 1)
	b.ResetTimer()
	var wg sync.WaitGroup
	for c := range clients {
		wg.Add(1)
		go func(c int) {
			defer wg.Done()
			for f := range per {
				body := strings.Repeat("x", 64)
				_, _ = s.AddFile(ids[c], fmt.Sprintf("f%d.txt", f),
					strings.NewReader(body), 64, CommitMeta{})
			}
		}(c)
	}
	wg.Wait()
}

func BenchmarkCommits1(b *testing.B) { benchCommits(b, 1) }
func BenchmarkCommits4(b *testing.B) { benchCommits(b, 4) }
func BenchmarkCommits8(b *testing.B) { benchCommits(b, 8) }
