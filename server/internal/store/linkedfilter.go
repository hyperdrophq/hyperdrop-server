package store

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"hyperdrop/server/internal/linked"
)

// linkedFilterFileName holds what each of a linked drop's sources SHOWS of
// what its walk finds, as a sidecar beside meta.json.
//
// A sidecar rather than a field on meta, for the reason gallery.json is one:
// meta writes are O(files), and a fixed list of a 10,000-file folder has no
// business in the path every commit takes. Missing or unparseable reads as
// no filter, which is a live walk, which is what every linked drop was before
// the sidecar existed.
//
// Relpaths in it are SOURCE-relative, exactly as linked.Walk produces them and
// BEFORE LinkedPrefixed adds a base name, so they stay right when a second
// source joins the drop and every listed path gains a prefix.
const linkedFilterFileName = "linkedfilter.json"

// LinkedFilterMaxPaths bounds the fixed and skip lists of one drop, summed.
// A fixed list is the one way this sidecar grows with the folder it names.
const LinkedFilterMaxPaths = 20000

// ErrLinkedFilterTooBig reports a filter that would pass LinkedFilterMaxPaths.
var ErrLinkedFilterTooBig = errors.New("the linked filter would hold too many paths")

// ErrNotASource reports an edit naming a source the drop does not have.
var ErrNotASource = errors.New("not one of this drop's sources")

// ErrSourceTooBigToFix reports a folder whose walk is truncated: pinning a
// window of it would silently hide the rest.
var ErrSourceTooBigToFix = errors.New("the folder holds too many files to share as a fixed list")

// linkedSourceFilter is one source's filter. Fixed nil is LIVE: show what
// the walk finds. Fixed non-nil is only those, whatever the folder grows.
// Skip applies either way, prefix-matched on a segment boundary so a skipped
// folder takes what is under it.
type linkedSourceFilter struct {
	Fixed *[]string `json:"fixed,omitempty"`
	Skip  []string  `json:"skip,omitempty"`
}

func (f linkedSourceFilter) empty() bool { return f.Fixed == nil && len(f.Skip) == 0 }

func (f linkedSourceFilter) size() int {
	n := len(f.Skip)
	if f.Fixed != nil {
		n += len(*f.Fixed)
	}
	return n
}

// apply keeps the walked entries the filter shows, in walk order.
func (f linkedSourceFilter) apply(entries []linked.Entry) []linked.Entry {
	if f.empty() {
		return entries
	}
	var fixed map[string]bool
	if f.Fixed != nil {
		fixed = make(map[string]bool, len(*f.Fixed))
		for _, rel := range *f.Fixed {
			fixed[rel] = true
		}
	}
	out := entries[:0]
	for _, e := range entries {
		if fixed != nil && !fixed[e.Rel] {
			continue
		}
		if relSkipped(f.Skip, e.Rel) {
			continue
		}
		out = append(out, e)
	}
	return out
}

// relSkipped reports whether rel is one of skip or lies under one of them.
// A segment boundary, so skipping "a" hides "a/b.txt" and never "ab.txt".
func relSkipped(skip []string, rel string) bool {
	for _, s := range skip {
		if rel == s || strings.HasPrefix(rel, s+"/") {
			return true
		}
	}
	return false
}

// linkedFilter is the sidecar's shape: one entry per source that has one.
type linkedFilter struct {
	Sources map[string]linkedSourceFilter `json:"sources"`
}

func (s *Store) linkedFilterPath(id string) string {
	return filepath.Join(s.dropDir(id), linkedFilterFileName)
}

// readLinkedFilter answers the drop's filter, empty when there is none or it
// will not parse: the drop keeps serving, live, rather than failing a read
// over decoration on what it lists.
func (s *Store) readLinkedFilter(id string) linkedFilter {
	f := linkedFilter{Sources: map[string]linkedSourceFilter{}}
	b, err := os.ReadFile(s.linkedFilterPath(id))
	if err != nil {
		return f
	}
	var read linkedFilter
	if json.Unmarshal(b, &read) != nil || read.Sources == nil {
		return f
	}
	return read
}

// writeLinkedFilter persists the filter, or removes the sidecar when every
// source's entry is empty: no filter and an empty one are the same state and
// keeping both would be two spellings of it.
func (s *Store) writeLinkedFilter(id string, f linkedFilter) error {
	for src, sf := range f.Sources {
		if sf.empty() {
			delete(f.Sources, src)
		}
	}
	path := s.linkedFilterPath(id)
	if len(f.Sources) == 0 {
		err := os.Remove(path)
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	b, err := json.Marshal(f)
	if err != nil {
		return err
	}
	return writeSidecarFile(path, b)
}

// LinkedSourceState is what the record reports about one source's filter:
// enough for a client to word its actions, never the lists themselves, which
// can be thousands of paths a client has no use for.
type LinkedSourceState struct {
	Fixed  bool `json:"fixed,omitempty"`
	Hidden int  `json:"hidden,omitempty"`
}

// LinkedFilterEdit is one source's instruction. Applied per named source and
// merged with what the drop holds, so a client that knows one source's
// change need not know the others'.
type LinkedFilterEdit struct {
	Source string
	// SetFixed with Fixed true snapshots the source NOW (the server walks it
	// and records what it found); with Fixed false it returns to live.
	SetFixed bool
	Fixed    bool
	// Hide takes relpaths out of what the source shows: off a fixed list, or
	// onto a live source's skip list. Show is the reverse.
	Hide []string
	Show []string
}

// EditLinkedFilter applies the edits under the drop lock and answers the
// drop as it now lists.
//
// The lock is released BEFORE the answer is filled: the fill mints slugs for
// entries it has not seen, and minting takes the same lock, which is not
// reentrant.
func (s *Store) EditLinkedFilter(id string, edits []LinkedFilterEdit) (Drop, error) {
	sh, err := s.editLinkedFilterLocked(id, edits)
	if err != nil {
		return Drop{}, err
	}
	s.fillLinked(&sh, linked.MaxWalk)
	return sh, nil
}

func (s *Store) editLinkedFilterLocked(id string, edits []LinkedFilterEdit) (Drop, error) {
	defer s.lockDrop(id)()
	sh, err := s.getRaw(id)
	if err != nil {
		return Drop{}, err
	}
	held := map[string]bool{}
	for _, src := range sh.SourceList() {
		held[src] = true
	}
	f := s.readLinkedFilter(id)
	for _, e := range edits {
		if !held[e.Source] {
			return Drop{}, ErrNotASource
		}
		sf := f.Sources[e.Source]
		if e.SetFixed {
			if e.Fixed {
				rels, err := s.walkOneSource(e.Source)
				if err != nil {
					return Drop{}, err
				}
				sf.Fixed = &rels
			} else {
				sf.Fixed = nil
			}
		}
		for _, rel := range e.Hide {
			if !linked.ValidRel(rel) {
				continue
			}
			if sf.Fixed != nil {
				sf.Fixed = without(sf.Fixed, rel)
			} else if !relSkipped(sf.Skip, rel) {
				sf.Skip = append(sf.Skip, rel)
			}
		}
		for _, rel := range e.Show {
			if !linked.ValidRel(rel) {
				continue
			}
			if sf.Fixed != nil {
				if !containsRel(*sf.Fixed, rel) {
					next := append(*sf.Fixed, rel)
					sf.Fixed = &next
				}
			} else {
				sf.Skip = *without(&sf.Skip, rel)
			}
		}
		if sf.Fixed != nil {
			sort.Strings(*sf.Fixed)
		}
		sort.Strings(sf.Skip)
		f.Sources[e.Source] = sf
	}
	total := 0
	for _, sf := range f.Sources {
		total += sf.size()
	}
	if total > LinkedFilterMaxPaths {
		return Drop{}, ErrLinkedFilterTooBig
	}
	if err := s.writeLinkedFilter(id, f); err != nil {
		return Drop{}, err
	}
	sh.markModified(time.Now())
	if err := s.writeMeta(id, sh); err != nil {
		return Drop{}, err
	}
	return sh, nil
}

// walkOneSource lists everything a source holds right now, refusing a walk
// the cap cut short: a fixed list of a window would hide the rest for good
// while claiming to be the folder.
func (s *Store) walkOneSource(source string) ([]string, error) {
	roots := s.LinkedRoots()
	if roots == nil {
		return nil, ErrNotFound
	}
	root, sub, err := roots.Open(source)
	if err != nil {
		return nil, ErrNotFound
	}
	defer root.Close()
	entries, more, err := linked.Walk(root, sub, LinkedFilterMaxPaths)
	if err != nil {
		return nil, ErrNotFound
	}
	if more {
		return nil, ErrSourceTooBigToFix
	}
	rels := make([]string, 0, len(entries))
	for _, e := range entries {
		rels = append(rels, e.Rel)
	}
	return rels, nil
}

// forgetLinkedSources drops the filter entries of sources the drop no longer
// has. Called where the source list is replaced, under the drop lock.
func (s *Store) forgetLinkedSources(id string, kept []string) {
	f := s.readLinkedFilter(id)
	if len(f.Sources) == 0 {
		return
	}
	keep := map[string]bool{}
	for _, src := range kept {
		keep[src] = true
	}
	changed := false
	for src := range f.Sources {
		if !keep[src] {
			delete(f.Sources, src)
			changed = true
		}
	}
	if changed {
		_ = s.writeLinkedFilter(id, f)
	}
}

func containsRel(list []string, rel string) bool {
	for _, r := range list {
		if r == rel {
			return true
		}
	}
	return false
}

func without(list *[]string, rel string) *[]string {
	out := make([]string, 0, len(*list))
	for _, r := range *list {
		if r != rel {
			out = append(out, r)
		}
	}
	return &out
}
