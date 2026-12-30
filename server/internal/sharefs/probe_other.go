//go:build !unix

package sharefs

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
)

// shareProbe answers whether a share directory under shares/ holds an entry
// (stage/, parts/), through an os.Root on shares/; probe_unix.go's is one
// fstatat per question.
type shareProbe struct{ root *os.Root }

// openShareProbe opens dir, shares/, for shareProbe's questions.
func openShareProbe(dir string) (*shareProbe, error) {
	r, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	return &shareProbe{root: r}, nil
}

// has reports whether share id's directory holds an entry called name, or may:
// a question that fails is for the visit that follows to settle.
func (p *shareProbe) has(id, name string) bool {
	_, err := p.root.Lstat(filepath.Join(id, name))
	return !errors.Is(err, fs.ErrNotExist)
}

func (p *shareProbe) Close() error { return p.root.Close() }
