package metadb

import (
	"errors"
	"fmt"
	"testing"
)

func TestInboxFileCapCountsPendingToCommittedTransitions(t *testing.T) {
	for _, cap := range []int{1, 2} {
		t.Run(fmt.Sprint(cap), func(t *testing.T) {
			db := openTest(t)
			mustUser(t, db, "alice")
			sh := mustShare(t, db, CreateOptions{Name: "inbox", Owner: "alice", Inbox: true, MaxFiles: cap})
			for _, path := range []string{"a", "b"} {
				if _, err := db.DeclareFile(sh.ID, path, 1); err != nil {
					t.Fatal(err)
				}
			}
			for i, path := range []string{"a", "b"} {
				_, err := db.CommitFile(CommitInput{ShareID: sh.ID, Path: path, Size: 1, Anonymous: true})
				if i < cap {
					if err != nil {
						t.Fatalf("commit %s: %v", path, err)
					}
				} else if !errors.Is(err, ErrInboxFull) {
					t.Fatalf("cap must refuse pending %s: %v", path, err)
				}
			}
			// Replacing a committed file consumes no extra slot, and owners bypass the link cap.
			if _, err := db.CommitFile(CommitInput{ShareID: sh.ID, Path: "a", Size: 1, Anonymous: true}); err != nil {
				t.Fatal(err)
			}
			commit(t, db, sh.ID, "owner", 1)
		})
	}
}
