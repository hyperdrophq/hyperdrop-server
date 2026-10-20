package linked

import (
	"os"
	"path"
	"slices"
	"strings"
	"time"
)

// Composing a linked share's listing: a share whose content is a folder or a
// file already on the server's own disk stores no bytes and keeps no entries
// log, so its file list is a walk of its sources taken on every read, minus
// what each source is set to show. This file holds that composition, the one
// refusal a source imposes on an upload's name, and the open of a single
// entry's bytes, all of them reading the sources through the roots alone.

// SourceSpec is one source of a linked share and what it shows of its walk:
// Fixed nil is live (whatever the folder holds), non-nil is only those
// paths; Hidden applies either way, prefix-matched on a segment boundary.
// Paths are source-relative.
type SourceSpec struct {
	Path   string
	Fixed  *[]string
	Hidden []string
	// Revoked marks a source the owner's allowlist no longer covers: it is
	// walked, collided against and opened as if it were not there, while
	// still counting toward how many sources the share lists under.
	Revoked bool
}

func (s SourceSpec) filtered() bool { return s.Fixed != nil || len(s.Hidden) > 0 }

// shows reports whether the source's filter keeps rel, a source-relative
// name: in the fixed list when there is one, and under no hidden path.
func (s SourceSpec) shows(rel string) bool {
	if s.Fixed != nil && !slices.Contains(*s.Fixed, rel) {
		return false
	}
	return !Skipped(s.Hidden, rel)
}

// RevokedState is when a source was revoked and how many entries it
// listed then (nil when the folder was unreadable at that moment).
type RevokedState struct {
	At    time.Time `json:"at"`
	Files *int      `json:"files,omitempty"`
}

// SourceState is what a source's filter did on one read, and whether the
// source is revoked.
type SourceState struct {
	Fixed   bool          `json:"fixed,omitempty"`
	Hidden  int           `json:"hidden,omitempty"`
	Revoked *RevokedState `json:"revoked,omitempty"`
}

// Listing is the composed walk of every source.
type Listing struct {
	Entries   []Entry
	Truncated bool
	// State has an entry for every source that has a filter.
	State map[string]SourceState
}

// Compose walks every source within one budget. With several sources each
// folder's entries list under the folder's base name and a file source
// lists as itself; one source lists bare. A source that cannot be read is
// skipped like an unreadable subfolder; readable is false only when no
// source could be read, which is what marks a share unavailable.
func Compose(roots *Roots, specs []SourceSpec, max int) (l Listing, readable bool) {
	for _, spec := range specs {
		if len(l.Entries) >= max {
			l.Truncated = true
			break
		}
		if spec.Revoked {
			continue
		}
		root, sub, err := roots.Open(spec.Path)
		if err != nil {
			continue
		}
		entries, more, err := walkSource(root, sub, max-len(l.Entries))
		root.Close()
		if err != nil {
			continue
		}
		readable = true
		l.Truncated = l.Truncated || more
		// What this source SHOWS of what it holds, applied on the
		// source-relative names the filter is written in, before a
		// several-source share prefixes them.
		if spec.filtered() {
			shown := Filtered(spec, entries)
			if l.State == nil {
				l.State = map[string]SourceState{}
			}
			l.State[spec.Path] = SourceState{Fixed: spec.Fixed != nil, Hidden: len(entries) - len(shown)}
			entries = shown
		}
		if len(specs) > 1 && sub == "." {
			base := path.Base(spec.Path) + "/"
			for i := range entries {
				entries[i].Rel = base + entries[i].Rel
			}
		}
		l.Entries = append(l.Entries, entries...)
	}
	return l, readable
}

// Roots.Open encodes the established boundary in sub: "." is a directory
// root; any other value is ONE file within its parent. Never reclassify that
// file as a directory after a replacement, which would walk a new folder
// using its parent's broader confinement boundary.
func walkSource(root *os.Root, sub string, max int) ([]Entry, bool, error) {
	if sub == "." {
		return Walk(root, sub, max)
	}
	info, err := root.Lstat(sub)
	if err != nil || !info.Mode().IsRegular() {
		return nil, false, os.ErrNotExist
	}
	return []Entry{{Rel: sub, Size: info.Size(), ModTime: info.ModTime()}}, false, nil
}

// resolve answers the spec rel belongs to and the path inside that source.
// A share of one source is the whole of rel; prefixed, rel's first segment
// names the source by its base name and the rest is the path inside it, so
// an empty inner names the source's own listing entry.
func resolve(specs []SourceSpec, prefixed bool, rel string) (SourceSpec, string, bool) {
	if len(specs) == 0 {
		return SourceSpec{}, "", false
	}
	if !prefixed {
		return specs[0], rel, true
	}
	head, inner, _ := strings.Cut(rel, "/")
	for _, spec := range specs {
		if path.Base(spec.Path) == head {
			return spec, inner, true
		}
	}
	return SourceSpec{}, "", false
}

// Collides reports whether an upload at rel would list on top of, or
// beneath, something a source serves live: rel names an entry the source
// holds exactly, or a proper prefix of rel is a FILE the source holds. A
// folder the source holds is open: an upload inside it lists beside the
// folder's own files. prefixed says the share lists each source under its
// base name; then rel's first segment picks the source and the rest is the
// path inside it, a name no source has is free, and a file source's own
// name and anything below it are taken. A hidden segment collides with
// nothing, because the walk never serves it.
func Collides(roots *Roots, specs []SourceSpec, prefixed bool, rel string) bool {
	if rel == "" || Hidden(rel) {
		return false
	}
	spec, inner, ok := resolve(specs, prefixed, rel)
	if !ok {
		return false
	}
	if spec.Revoked {
		return false
	}
	if prefixed && inner == "" {
		return true // the source's own listing name, folder or file
	}
	root, sub, err := roots.Open(spec.Path)
	if err != nil {
		return false
	}
	defer root.Close()
	st, err := root.Lstat(sub)
	if err != nil {
		return false
	}
	if sub != "." {
		if !st.Mode().IsRegular() {
			return false
		}
		if prefixed {
			return true // below a file source's name
		}
		base := path.Base(sub)
		return Under(inner, base)
	}
	// Down the path one segment at a time: a prefix the source does not have
	// means nothing of rel's exists below it, a prefix that is a file is
	// taken along with everything under it, and the whole path existing is
	// taken whatever it is.
	segs := strings.Split(inner, "/")
	for i := range segs {
		st, err := root.Stat(path.Join(sub, strings.Join(segs[:i+1], "/")))
		if err != nil {
			return false
		}
		if i == len(segs)-1 || !st.IsDir() {
			return true
		}
	}
	return false
}

// Shown reports whether the share's listing may name rel, judged from the
// specs alone, with no filesystem read: rel is a valid relpath with no
// hidden segment, its source is not revoked, and that source's filter shows
// it. It is what a route keyed by a linked entry but answered without a walk
// (a gallery tile) asks, so a revoked source or a hidden entry answers there
// exactly as it answers on the listing.
func Shown(specs []SourceSpec, prefixed bool, rel string) bool {
	_, _, ok := shown(specs, prefixed, rel)
	return ok
}

// shown is Shown answering the source rel belongs to and the path inside
// it. The filter is written in source-relative names: a folder source's
// entry is its inner path, and a file source lists as its own base name,
// which a prefixed share spends as rel's first segment.
func shown(specs []SourceSpec, prefixed bool, rel string) (SourceSpec, string, bool) {
	if !ValidRel(rel) || Hidden(rel) {
		return SourceSpec{}, "", false
	}
	spec, inner, ok := resolve(specs, prefixed, rel)
	if !ok || spec.Revoked {
		return SourceSpec{}, "", false
	}
	name := inner
	if prefixed && inner == "" {
		name = path.Base(spec.Path)
	}
	if !spec.shows(name) {
		return SourceSpec{}, "", false
	}
	return spec, inner, true
}

// OpenEntry opens one linked entry's bytes for serving: rel is resolved to
// its source the way Collides resolves it, an entry Shown refuses (a hidden
// segment, a revoked source, a path the source's filter takes out) is
// refused, and only a regular file is returned, through the source's root.
// The caller closes both.
func OpenEntry(roots *Roots, specs []SourceSpec, prefixed bool, rel string) (*os.Root, *os.File, os.FileInfo, error) {
	spec, inner, ok := shown(specs, prefixed, rel)
	if !ok {
		return nil, nil, nil, os.ErrNotExist
	}
	root, sub, err := roots.Open(spec.Path)
	if err != nil {
		return nil, nil, nil, os.ErrNotExist
	}
	served := false
	defer func() {
		if !served {
			root.Close()
		}
	}()
	st, err := root.Lstat(sub)
	if err != nil {
		return nil, nil, nil, os.ErrNotExist
	}
	target := path.Join(sub, inner)
	if sub != "." {
		if !st.Mode().IsRegular() {
			return nil, nil, nil, os.ErrNotExist
		}
		// A source that is one FILE lists under its base name, which is the
		// only relpath it can serve: naming it is what the share is for. A
		// prefixed share spent that name on the first segment.
		want := path.Base(sub)
		if prefixed {
			want = ""
		}
		if inner != want {
			return nil, nil, nil, os.ErrNotExist
		}
		target = sub
	} else if inner == "" {
		return nil, nil, nil, os.ErrNotExist
	}
	// The TYPE is settled before the open, not after: opening a FIFO blocks
	// until somebody writes to it, which would hang the request.
	if st, err := root.Stat(target); err != nil || !st.Mode().IsRegular() {
		return nil, nil, nil, os.ErrNotExist
	}
	f, err := root.Open(target)
	if err != nil {
		return nil, nil, nil, os.ErrNotExist
	}
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() || (sub != "." && !os.SameFile(st, fi)) {
		f.Close()
		return nil, nil, nil, os.ErrNotExist
	}
	served = true
	return root, f, fi, nil
}

// Filtered applies one spec's filter to walked entries, in walk order.
func Filtered(spec SourceSpec, entries []Entry) []Entry {
	if !spec.filtered() {
		return entries
	}
	var fixed map[string]bool
	if spec.Fixed != nil {
		fixed = make(map[string]bool, len(*spec.Fixed))
		for _, rel := range *spec.Fixed {
			fixed[rel] = true
		}
	}
	out := make([]Entry, 0, len(entries))
	for _, e := range entries {
		if fixed != nil && !fixed[e.Rel] {
			continue
		}
		if Skipped(spec.Hidden, e.Rel) {
			continue
		}
		out = append(out, e)
	}
	return out
}

// Skipped reports whether rel is one of hidden or lies under one of them.
// A segment boundary, so hiding "a" takes "a/b.txt" and never "ab.txt".
func Skipped(hidden []string, rel string) bool {
	for _, h := range hidden {
		if Under(rel, h) {
			return true
		}
	}
	return false
}
