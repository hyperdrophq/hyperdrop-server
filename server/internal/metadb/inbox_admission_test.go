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
			// A stranger never replaces a committed file, and owners bypass the link cap.
			if _, err := db.CommitFile(CommitInput{ShareID: sh.ID, Path: "a", Size: 1, Anonymous: true}); !errors.Is(err, ErrPathTaken) {
				t.Fatalf("anonymous commit over a committed file = %v, want ErrPathTaken", err)
			}
			commit(t, db, sh.ID, "owner", 1)
		})
	}
}

// An inbox holds at most InboxMaxFiles files whatever its own cap, zero-byte
// ones included: they pass every byte bound, so the count is what stops a
// stranger growing the share's rows without limit.
func TestInboxFileCountIsBoundedWithoutACapOfItsOwn(t *testing.T) {
	defer func(n int) { InboxMaxFiles = n }(InboxMaxFiles)
	InboxMaxFiles = 2
	for _, own := range []int{0, 5} {
		t.Run(fmt.Sprint(own), func(t *testing.T) {
			db := openTest(t)
			mustUser(t, db, "alice")
			sh := mustShare(t, db, CreateOptions{Name: "inbox", Owner: "alice", Inbox: true, MaxFiles: own})
			for i, path := range []string{"a", "b", "c"} {
				_, err := db.CommitFile(CommitInput{ShareID: sh.ID, Path: path, Size: 0, Anonymous: true})
				if i < 2 && err != nil {
					t.Fatalf("commit %s: %v", path, err)
				}
				if i == 2 && !errors.Is(err, ErrInboxFull) {
					t.Fatalf("commit past the bound = %v, want ErrInboxFull", err)
				}
			}
		})
	}
	if InboxFileCap(1) != 1 || InboxFileCap(0) != 2 || InboxFileCap(3) != 2 {
		t.Fatal("InboxFileCap does not take the lower of the two")
	}
}
