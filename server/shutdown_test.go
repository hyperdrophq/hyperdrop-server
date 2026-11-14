package main

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"hyperdrop/server/internal/metadb"
)

func TestTheWaitEndsOnceTheBackgroundWorkStopsForItsContext(t *testing.T) {
	u := upkeep{bg: new(sync.WaitGroup)}
	ctx, cancel := context.WithCancel(context.Background())
	u.background(func() { <-ctx.Done() })
	u.background(func() { <-ctx.Done() })
	cancel()
	start := time.Now()
	if !u.wait(housekeepStopLimit) {
		t.Fatalf("the wait gave up after %s with every goroutine stopped", time.Since(start))
	}
}

func TestTheWaitGivesUpOnWorkThatIgnoresItsContext(t *testing.T) {
	defer func(d time.Duration) { housekeepStopLimit = d }(housekeepStopLimit)
	housekeepStopLimit = 50 * time.Millisecond
	u := upkeep{bg: new(sync.WaitGroup)}
	release := make(chan struct{})
	defer close(release)
	u.background(func() { <-release })
	start := time.Now()
	if u.wait(housekeepStopLimit) {
		t.Fatal("the wait answered true with a goroutine still running")
	}
	if took := time.Since(start); took < housekeepStopLimit {
		t.Fatalf("the wait gave up after %s, before its %s", took, housekeepStopLimit)
	}
}

// closeVolume waits for the background work before it closes the database,
// so the close is the last connection's and checkpoints the write-ahead log
// away.
func TestCloseVolumeWaitsThenLeavesNoWriteAheadLog(t *testing.T) {
	dir := t.TempDir()
	db, err := metadb.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.CreateUser("alice", "pw", metadb.RoleUser, metadb.Settings{}); err != nil {
		t.Fatal(err)
	}
	wal := filepath.Join(dir, metadb.FileName+"-wal")
	if _, err := os.Stat(wal); err != nil {
		t.Fatalf("no write-ahead log while the database is open: %v", err)
	}
	u := upkeep{bg: new(sync.WaitGroup)}
	ctx, cancel := context.WithCancel(context.Background())
	stopped := false
	u.background(func() {
		for ctx.Err() == nil {
			if _, err := db.ShareIDs(); err != nil {
				t.Errorf("a read before the close: %v", err)
				return
			}
		}
		time.Sleep(50 * time.Millisecond)
		stopped = true
	})
	cancel()
	closeVolume(db, u)
	if !stopped {
		t.Fatal("the database closed before the background work returned")
	}
	if _, err := os.Stat(wal); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("%s after closeVolume: %v, want it gone", wal, err)
	}
}
