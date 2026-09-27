// Package linked resolves the server-side folders a linked share may point at.
//
// Two boundaries decide what a linked share can serve. This package owns the
// first: the roots the SERVER process may read, configured by the operator
// (fixed directories) or discovered (every readable top-level directory of a
// scanned volume, which on Synology is every shared folder the package user
// was granted). The second, which account may share from which root, is the
// per-user allowlist in allow.go. Bytes always open through os.Root, so a
// symlink planted inside a root cannot reach outside it.
package linked

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"hyperdrop/server/internal/shareid"
)

type Root struct {
	Name string
	Dir  string
}

var (
	ErrBadPath = errors.New("bad source path")
	ErrNoRoot  = errors.New("no such root")
)

const cacheTTL = time.Minute

// Roots is the set of folders the server process may serve linked shares
// from. A nil *Roots is a server with none: every method answers as it would
// for an empty set, so callers never guard it.
type Roots struct {
	fixed []Root
	scan  []string
	Now   func() time.Time

	mu     sync.Mutex
	cached []Root
	at     time.Time
}

// ValidRel accepts a clean, slash-separated, root-relative path: the first
// segment names a root and the rest descends into it.
//
// It is the wire relpath rule, shareid.ValidRelPath: a leading "/" is not
// local and a trailing "/" is not clean, so both are refused there.
func ValidRel(rel string) bool {
	return shareid.ValidRelPath(rel)
}

func NewRoots(fixed, scan []string) (*Roots, error) {
	r := &Roots{scan: scan, Now: time.Now}
	seen := map[string]bool{}
	for _, dir := range fixed {
		dir = filepath.Clean(dir)
		name := filepath.Base(dir)
		if seen[name] {
			return nil, errors.New("linked roots: two roots named " + name)
		}
		seen[name] = true
		r.fixed = append(r.fixed, Root{Name: name, Dir: dir})
	}
	return r, nil
}

func FromEnv(getenv func(string) string) (*Roots, error) {
	return NewRoots(splitList(getenv("HYPERDROP_LINKED_ROOTS")), splitList(getenv("HYPERDROP_LINKED_SCAN")))
}

func splitList(v string) []string {
	var out []string
	for _, p := range strings.Split(v, ":") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func (r *Roots) Enabled() bool { return len(r.List()) > 0 }

// List answers the current roots, sorted by name, re-scanned at most once a
// minute. A fixed root is listed whether or not it is readable right now, so
// a misconfiguration shows up as a root that refuses rather than one that
// vanishes; a scanned directory is listed only while it can be opened.
//
// The answer is a COPY of the cache: callers hold it while other goroutines
// re-scan, and a caller that sorted or trimmed the cached slice in place
// would edit every other caller's view of the roots.
func (r *Roots) List() []Root {
	if r == nil {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.Now()
	if r.cached != nil && now.Sub(r.at) < cacheTTL {
		return slices.Clone(r.cached)
	}
	byName := map[string]Root{}
	for _, f := range r.fixed {
		byName[f.Name] = f
	}
	for _, vol := range r.scan {
		ents, err := os.ReadDir(vol)
		if err != nil {
			continue
		}
		for _, e := range ents {
			name := e.Name()
			if !e.IsDir() || strings.HasPrefix(name, "@") || strings.HasPrefix(name, "#") || strings.HasPrefix(name, ".") {
				continue
			}
			if _, taken := byName[name]; taken {
				continue
			}
			dir := filepath.Join(vol, name)
			f, err := os.Open(dir)
			if err != nil {
				continue
			}
			_, rerr := f.Readdirnames(1)
			f.Close()
			if rerr != nil && !errors.Is(rerr, io.EOF) {
				continue
			}
			byName[name] = Root{Name: name, Dir: dir}
		}
	}
	out := make([]Root, 0, len(byName))
	for _, v := range byName {
		out = append(out, v)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	r.cached, r.at = out, now
	return slices.Clone(out)
}

// Resolve splits a root-relative path into its root and the sub-path below
// it ("." for the root itself).
func (r *Roots) Resolve(rel string) (Root, string, error) {
	if !ValidRel(rel) {
		return Root{}, "", ErrBadPath
	}
	name, sub, _ := strings.Cut(rel, "/")
	if sub == "" {
		sub = "."
	}
	for _, root := range r.List() {
		if root.Name == name {
			return root, sub, nil
		}
	}
	return Root{}, "", ErrNoRoot
}

// Open opens the root that holds rel and answers the sub-path to use inside
// it. Every read of a linked share goes through the *os.Root this returns.
func (r *Roots) Open(rel string) (*os.Root, string, error) {
	root, sub, err := r.Resolve(rel)
	if err != nil {
		return nil, "", err
	}
	or, err := os.OpenRoot(root.Dir)
	if err != nil {
		return nil, "", err
	}
	return or, sub, nil
}
