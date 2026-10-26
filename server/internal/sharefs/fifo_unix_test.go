//go:build unix

package sharefs

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestOpenRefusesAFIFOSwappedInWithoutWaiting(t *testing.T) {
	f := openTest(t)
	stage(t, f, testID, "a.txt", "abc")
	if _, err := f.Commit(testID, "a.txt", -1, nil); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(shareDir(f, testID), filesDirName, "a.txt")
	afterTypeCheck = func() {
		afterTypeCheck = nil
		if err := os.Remove(file); err != nil {
			t.Error(err)
		}
		if err := syscall.Mkfifo(file, 0o644); err != nil {
			t.Error(err)
		}
	}
	t.Cleanup(func() {
		afterTypeCheck = nil
		if w, err := os.OpenFile(file, os.O_WRONLY|syscall.O_NONBLOCK, 0); err == nil {
			w.Close()
		}
	})
	done := make(chan error, 1)
	go func() {
		fh, _, err := f.Open(testID, "a.txt")
		if fh != nil {
			fh.Close()
		}
		done <- err
	}()
	select {
	case err := <-done:
		if !errors.Is(err, ErrNotFound) {
			t.Fatalf("err = %v, want ErrNotFound", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the open is still waiting on a FIFO")
	}
}
