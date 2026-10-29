//go:build !unix

package linked

import (
	"errors"
	"os"
	"path/filepath"
)

var errAncestryTooDeep = errors.New("linked roots: directory ancestry deeper than the walk allows")

// handleAncestry answers the identities of the directory the handle or was
// opened at and of each directory above it, read from the path prefixes of its
// resolved name. A path is raceable where the unix build's ".." walk is not;
// this build serves only the Windows dev server, which never ships.
func handleAncestry(or *os.Root, max int) ([]os.FileInfo, error) {
	var out []os.FileInfo
	p := realPath(or.Name())
	for range max {
		info, err := os.Stat(p)
		if err != nil {
			return nil, err
		}
		out = append(out, info)
		if filepath.Dir(p) == p {
			return out, nil
		}
		p = filepath.Dir(p)
	}
	return nil, errAncestryTooDeep
}
