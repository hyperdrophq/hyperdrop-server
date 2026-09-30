// Package logfile is the server's own log on disk: one line per write,
// rotated by size and bounded to Keep files, so a chatty year cannot fill
// the volume. stderr keeps going to journald or the DSM log; this file is
// what the admin route and Server Management read.
package logfile

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"sync"
)

const (
	// Name is the current file; rotated files are Name.1 (newest) … Name.(Keep-1).
	Name = "server.log"
	// MaxSize is where the current file rotates.
	MaxSize = 10 << 20
	// Keep bounds the set: the current file plus Keep-1 rotated ones.
	Keep = 10
)

// Writer appends lines to <dir>/Name and rotates it at MaxSize.
type Writer struct {
	mu   sync.Mutex
	dir  string
	f    *os.File
	size int64
}

// Open creates dir if needed and opens the current file for appending.
func Open(dir string) (*Writer, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	w := &Writer{dir: dir}
	if err := w.open(); err != nil {
		return nil, err
	}
	return w, nil
}

func (w *Writer) open() error {
	f, err := os.OpenFile(filepath.Join(w.dir, Name), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return err
	}
	st, err := f.Stat()
	if err != nil {
		f.Close()
		return err
	}
	w.f, w.size = f, st.Size()
	return nil
}

// Write appends p, rotating first when it would carry the file past MaxSize.
func (w *Writer) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.size > 0 && w.size+int64(len(p)) > MaxSize {
		if err := w.rotate(); err != nil {
			return 0, err
		}
	}
	n, err := w.f.Write(p)
	w.size += int64(n)
	return n, err
}

// rotate shifts every numbered file up one, the current file to .1, and
// lets the oldest fall off.
func (w *Writer) rotate() error {
	w.f.Close()
	base := filepath.Join(w.dir, Name)
	os.Remove(fmt.Sprintf("%s.%d", base, Keep-1))
	for i := Keep - 2; i >= 1; i-- {
		os.Rename(fmt.Sprintf("%s.%d", base, i), fmt.Sprintf("%s.%d", base, i+1))
	}
	if err := os.Rename(base, base+".1"); err != nil && !os.IsNotExist(err) {
		return err
	}
	return w.open()
}

// Close closes the current file.
func (w *Writer) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.f.Close()
}

// Tail answers the last `lines` lines across the rotated set, oldest file
// first, so a reader sees one continuous log. A directory holding no log
// answers nothing.
func Tail(dir string, lines int) ([]byte, error) { return TailBefore(dir, lines, 0) }

// TailBefore is Tail with the newest `skip` lines left out: what a reader
// paging back asks for once it holds the newest ones.
func TailBefore(dir string, lines, skip int) ([]byte, error) {
	base := filepath.Join(dir, Name)
	var parts [][]byte
	for i := Keep - 1; i >= 1; i-- {
		if b, err := os.ReadFile(fmt.Sprintf("%s.%d", base, i)); err == nil {
			parts = append(parts, b)
		}
	}
	b, err := os.ReadFile(base)
	if err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	parts = append(parts, b)
	joined := bytes.Join(parts, nil)
	// The answer ends at a line end: `end` is just past the newline that
	// closes the newest wanted line.
	end := len(joined)
	for n := 0; end > 0 && n < skip; {
		end--
		if end > 0 && joined[end-1] == '\n' {
			n++
		} else if end == 0 {
			n++
		}
	}
	if end == 0 {
		return nil, nil
	}
	// Walk back `lines` line starts from there.
	start := end - 1 // the newline closing the newest wanted line
	for n := 0; start > 0; start-- {
		if joined[start-1] == '\n' {
			n++
			if n == lines {
				break
			}
		}
	}
	return joined[start:end], nil
}

// DefaultTail and MaxTail bound what a reader asks for: the subcommand and
// the admin route share them so both show the same window.
const (
	DefaultTail = 2000
	MaxTail     = 5000
)
