package sharefs

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"hyperdrop/server/internal/shareid"
)

// A commit keeps a read of its own file out until its row is written, and
// makes no read of another file of the share wait; so does a deletion.
func TestAWriteHoldsOnlyReadsOfItsFile(t *testing.T) {
	refused := errors.New("refused")
	for name, write := range map[string]func(f *FS, inside func()) error{
		"replaced": func(f *FS, inside func()) error {
			if _, err := f.Write(testID, "a.txt", strings.NewReader("other")); err != nil {
				return err
			}
			_, err := f.Commit(testID, "a.txt", 5, func(Committed) error { inside(); return refused })
			return err
		},
		"replaced in a run": func(f *FS, inside func()) error {
			w, err := f.WriteUnsynced(testID, "a.txt", strings.NewReader("other"))
			if err != nil {
				return err
			}
			_, err = f.CommitRun(testID, []RunEntry{{Rel: "a.txt", Expect: 5, Written: w}}, RunHooks{
				Record: func([]RunEntry, []Committed) (int, error) { inside(); return 0, refused }})
			return err
		},
		"deleted": func(f *FS, inside func()) error {
			_, err := f.RemoveFileIf(testID, "a.txt", func() bool { inside(); return false })
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := openTest(t)
			store(t, f, "a.txt", "first")
			store(t, f, "b.txt", "still")
			none := func() error { return nil }
			if err := runsAfter(t, "a read of the file", func(inside func()) error {
				err := write(f, func() {
					other := make(chan error, 1)
					go func() { other <- f.ReadPath(testID, "b.txt", none) }()
					select {
					case err := <-other:
						if err != nil {
							t.Error(err)
						}
					case <-time.After(5 * time.Second):
						t.Error("a read of another file waited")
					}
					inside()
				})
				if errors.Is(err, refused) {
					return nil
				}
				return err
			}, func() error { return f.ReadPath(testID, "a.txt", none) }); err != nil {
				t.Fatal(err)
			}
			if f.swapLocks.len() != 0 || f.readLocks.len() != 0 {
				t.Error("a lock is kept")
			}
		})
	}
}

// A move waits for a commit of a new file as for one over a file: a file
// moved onto the path meanwhile would be taken for the commit's own, and go
// with it when the row is refused.
func TestAMoveWaitsForACommitOfANewFile(t *testing.T) {
	refused := errors.New("refused")
	for name, commit := range map[string]func(f *FS, id string, record func() error) error{
		"alone": func(f *FS, id string, record func() error) error {
			if _, err := f.Write(id, "a.txt", strings.NewReader("text")); err != nil {
				return err
			}
			_, err := f.Commit(id, "a.txt", 4, func(Committed) error { return record() })
			return err
		},
		"in a run": func(f *FS, id string, record func() error) error {
			w, err := f.WriteUnsynced(id, "a.txt", strings.NewReader("text"))
			if err != nil {
				return err
			}
			_, err = f.CommitRun(id, []RunEntry{{Rel: "a.txt", Expect: 4, Written: w}}, RunHooks{
				Record: func([]RunEntry, []Committed) (int, error) { return 0, record() }})
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := openTest(t)
			id := shareid.NewID()
			if _, err := f.Write(id, "c.txt", strings.NewReader("other")); err != nil {
				t.Fatal(err)
			}
			if _, err := f.Commit(id, "c.txt", 5, func(Committed) error { return nil }); err != nil {
				t.Fatal(err)
			}
			moved := make(chan error, 1)
			err := commit(f, id, func() error {
				go func() {
					moved <- f.WithSwap(id, nil, nil, func() error { return f.RenameLocked(id, "c.txt", "a.txt") })
				}()
				select {
				case err := <-moved:
					t.Errorf("the move ran between the bytes and their row: %v", err)
					moved <- err
				case <-time.After(200 * time.Millisecond):
				}
				return refused
			})
			if !errors.Is(err, refused) {
				t.Fatal(err)
			}
			select {
			case err := <-moved:
				if err != nil {
					t.Fatal(err)
				}
			case <-time.After(time.Minute):
				t.Fatal("the move never ran")
			}
			file, fi, err := f.Open(id, "a.txt")
			if err != nil {
				t.Fatal("the moved file is gone: ", err)
			}
			file.Close()
			if fi.Size() != 5 {
				t.Errorf("a.txt holds %d bytes", fi.Size())
			}
		})
	}
}

// runsAfter starts blocked while a hold is on, which held runs under, fails
// if it finishes before the hold ends, and answers its error once it has.
func runsAfter(t *testing.T, what string, held func(inside func()) error, blocked func() error) error {
	t.Helper()
	done := make(chan error, 1)
	if err := held(func() {
		go func() { done <- blocked() }()
		select {
		case err := <-done:
			t.Errorf("%s did not wait", what)
			done <- err
		case <-time.After(200 * time.Millisecond):
		}
	}); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		return err
	case <-time.After(time.Minute):
		t.Fatalf("%s never ran", what)
		return nil
	}
}

// A visitor's read of a file's row and bytes ends before a deletion takes
// the bytes, and before new ones go where a committed file is missing: the
// row it read names neither.
func TestAReadEndsBeforeItsFileIsReplaced(t *testing.T) {
	remove := func(f *FS) error { return f.RemoveFile(testID, "a.txt") }
	repair := func(f *FS) error {
		if _, err := f.Write(testID, "a.txt", strings.NewReader("other")); err != nil {
			return err
		}
		_, err := f.Commit(testID, "a.txt", 5, func(Committed) error { return nil })
		return err
	}
	for name, write := range map[string]func(*FS) error{"deleted": remove, "missing": repair, "missing, its row gone": repair} {
		t.Run(name, func(t *testing.T) {
			f := openTest(t)
			store(t, f, "a.txt", "first")
			if name != "missing, its row gone" {
				finish(t, f, rowNaming("first"))
			}
			if name != "deleted" {
				if err := os.Remove(filepath.Join(shareDir(f, testID), fileRel("a.txt"))); err != nil {
					t.Fatal(err)
				}
			}
			if err := runsAfter(t, "the write", func(inside func()) error {
				return f.ReadPath(testID, "a.txt", func() error { inside(); return nil })
			}, func() error { return write(f) }); err != nil {
				t.Fatal(err)
			}
			if f.unsettledUnder(testID, "") || f.swapLocks.len() != 0 || f.readLocks.len() != 0 {
				t.Error("left unsettled, or a lock kept")
			}
		})
	}
}

// A deletion decides and removes with no move between: a file moved onto the
// path meanwhile would go in the deleted one's place.
func TestAMoveWaitsForADeletion(t *testing.T) {
	f := openTest(t)
	store(t, f, "a.txt", "first")
	store(t, f, "b.txt", "other")
	if err := runsAfter(t, "the move", func(inside func()) error {
		_, err := f.RemoveFileIf(testID, "a.txt", func() bool { inside(); return true })
		return err
	}, func() error {
		return f.WithSwap(testID, nil, nil, func() error { return f.RenameLocked(testID, "b.txt", "a.txt") })
	}); err != nil {
		t.Fatal(err)
	}
	holdsFile(t, f, "other")
}
