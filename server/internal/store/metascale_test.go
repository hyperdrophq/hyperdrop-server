package store

import (
	"fmt"
	"os"
	"testing"
	"time"
)

// Schema 3 moved file entries into an append-only log, so a commit no longer
// rewrites the whole share. This measures BOTH costs at each size: the old
// whole-share rewrite (what a commit used to do) against the one-record append
// (what it does now), so the win is a number and a regression is a failure.
func TestMetaRewriteCostScales(t *testing.T) {
	if testing.Short() {
		t.Skip("timing test")
	}
	if raceDetector {
		t.Skip("timing budget: the race detector adds its own, see raceDetector")
	}
	for _, n := range []int{1000, 5000, 20000} {
		t.Run(fmt.Sprint(n, "-files"), func(t *testing.T) {
			s, err := New(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			files := make([]PendingFile, n)
			for i := range files {
				files[i] = PendingFile{Path: fmt.Sprintf("dir%04d/file%06d.bin", i%512, i), Size: int64(i)}
			}
			sh, err := s.CreateShare(CreateOptions{Name: "big", Owner: "alice", Folder: true, Files: files})
			if err != nil {
				t.Fatal(err)
			}
			// Fill in the fields a committed entry carries, so the measured
			// meta is the size it reaches in practice (slug + sha256 + mime).
			for i := range sh.Files {
				sh.Files[i].Pending = false
				sh.Files[i].SHA256 = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
				sh.Files[i].Mime = "application/octet-stream"
			}

			start := time.Now()
			const rewrites = 20
			for i := 0; i < rewrites; i++ {
				if err := s.writeMeta(sh.ID, sh); err != nil {
					t.Fatal(err)
				}
			}
			per := time.Since(start) / rewrites

			// What a commit costs NOW: one appended record, whatever the share
			// already holds.
			startAppend := time.Now()
			for i := 0; i < rewrites; i++ {
				rec := entryRecord{Op: entryPut, FileEntry: FileEntry{
					Path: fmt.Sprintf("late/file%06d.bin", i), Size: 1,
					Slug: NewUUID(), SHA256: "9f86d081884c7d659a2feaa0c55ad015", Mime: "text/plain"}}
				if err := s.appendEntry(sh.ID, rec); err != nil {
					t.Fatal(err)
				}
			}
			perAppend := time.Since(startAppend) / rewrites

			fi, err := os.Stat(s.entriesPath(sh.ID))
			if err != nil {
				t.Fatal(err)
			}
			// What the whole share would cost: one rewrite per committed file.
			projected := per * time.Duration(n)
			t.Logf("%6d files: entries %6.2f MiB | whole-share rewrite %8s (× %d ≈ %s, %.1f GiB) | ONE append %8s (× %d ≈ %s)",
				n, float64(fi.Size())/(1<<20), per.Round(time.Microsecond), n,
				projected.Round(time.Second), float64(fi.Size())*float64(n)/(1<<30),
				perAppend.Round(time.Microsecond), n,
				(perAppend * time.Duration(n)).Round(time.Millisecond))

			// The append must not scale with the share's size — that's the
			// whole point of the layout change.
			if perAppend > per {
				t.Errorf("appending one record (%s) is no cheaper than rewriting all %d entries (%s)",
					perAppend, n, per)
			}

			// A single rewrite staying under 100 ms is the loose guard rail;
			// the real signal is the logged projection above.
			if per > 100*time.Millisecond {
				t.Fatalf("one meta rewrite at %d files takes %s — folder shares of this size are unusable", n, per)
			}
		})
	}
}
