package store

import (
	"os"
	"testing"
)

// entries.jsonl is data on disk, so a record's path is untrusted input to
// every consumer that joins it onto a directory (zip, listing, delete). The
// log replay is the one place that can reject it once for all of them.
func TestReadEntriesDropsRecordsWithUnsafePaths(t *testing.T) {
	s := newTestStore(t)
	sh, err := s.CreateShare(CreateOptions{Name: "mine"})
	if err != nil {
		t.Fatalf("CreateShare: %v", err)
	}

	log := `{"op":"put","path":"../../../etc/passwd","size":1,"slug":"a"}
{"op":"put","path":"/etc/shadow","size":1,"slug":"b"}
{"op":"put","path":"","size":1,"slug":"c"}
{"op":"put","path":"ok.txt","size":1,"slug":"d"}
`
	if err := os.WriteFile(s.entriesPath(sh.ID), []byte(log), 0o644); err != nil {
		t.Fatal(err)
	}

	files, err := s.readEntries(sh.ID)
	if err != nil {
		t.Fatalf("readEntries: %v", err)
	}
	if len(files) != 1 || files[0].Path != "ok.txt" {
		t.Errorf("entries = %+v, want only ok.txt", files)
	}
}
