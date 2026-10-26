package metadb

import (
	"database/sql"
	"fmt"
	"strings"
	"unicode/utf8"

	"hyperdrop/server/internal/shareid"
)

// A share's bytes are stored by name, files/<rel>, so on a data volume that
// folds case (sharefs.FS.FoldsCase) report.pdf and Report.pdf are one file.
// There the store keeps every share's paths distinct under
// shareid.FoldPath, prefixes included: a path a write names takes the
// spelling the share already holds for each prefix it folds onto (Spelling),
// so a new file joins the file or folder it folds onto exactly as an exact
// repeat of its name would, and two rows never name one file. On a volume
// that does not fold, names that differ only in case are distinct and the
// store compares them byte for byte.
//
// The folded lookup reads every path of the share, so it runs only when an
// exact lookup misses: a write to a path the share holds as spelled costs
// what it costs on a case-sensitive volume.

// SetFoldCase tells the store whether the data volume folds case. The API
// sets it from the file layer's probe before it serves anything.
func (db *DB) SetFoldCase(folds bool) { db.fold.Store(folds) }

func (db *DB) folds() bool { return db.fold.Load() }

// Spelling answers rel as the share spells it: on a volume that folds case,
// every prefix of rel that folds onto a path or folder the share holds takes
// that spelling, the entries at or beneath moving left out (a move's source,
// whose own names are about to leave); otherwise rel itself. A relpath the
// share holds nothing like comes back unchanged.
func (db *DB) Spelling(shareID, rel, moving string) (out string, err error) {
	if !db.folds() || !shareid.ValidID(shareID) || !shareid.ValidRelPath(rel) {
		return rel, nil
	}
	err = db.read(func(tx *sql.Tx) error { out, err = db.spell(tx, shareID, rel, moving); return err })
	return
}

// spell is Spelling inside a transaction.
func (db *DB) spell(tx *sql.Tx, shareID, rel, moving string) (string, error) {
	if !db.folds() {
		return rel, nil
	}
	if moving == "" {
		var exact bool
		if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM files WHERE share_id = ? AND path = ?)`, shareID, rel).Scan(&exact); err != nil {
			return "", err
		}
		if exact {
			return rel, nil
		}
	}
	s, err := loadSpellings(tx, shareID, moving)
	if err != nil {
		return "", err
	}
	return s.canonical(rel), nil
}

// spellings maps each folded prefix of a share's paths, at a segment
// boundary, to the spelling the share holds it under.
type spellings map[string]string

// loadSpellings reads every file and folder path of a share, leaving out
// those at or beneath moving when it is set.
func loadSpellings(tx *sql.Tx, shareID, moving string) (spellings, error) {
	rows, err := tx.Query(`SELECT path FROM files WHERE share_id = ?1 UNION ALL SELECT path FROM folders WHERE share_id = ?1`, shareID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	s := spellings{}
	for rows.Next() {
		var p string
		if err := rows.Scan(&p); err != nil {
			return nil, err
		}
		if moving != "" && under(p, moving) {
			continue
		}
		s.add(p)
	}
	return s, rows.Err()
}

// segments splits rel and its folded key into matching segments. Folding
// and NFC act within a segment ('/' folds to itself and composes with
// nothing), so the two split alike; ok is false if they do not.
func segments(rel string) (orig, folded []string, ok bool) {
	orig = strings.Split(rel, "/")
	folded = strings.Split(shareid.FoldPath(rel), "/")
	return orig, folded, len(orig) == len(folded)
}

// add records p and every folder above it, keeping the first spelling of
// each folded prefix.
func (s spellings) add(p string) {
	orig, folded, ok := segments(p)
	if !ok {
		return
	}
	for i := range orig {
		k := strings.Join(folded[:i+1], "/")
		if _, seen := s[k]; !seen {
			s[k] = strings.Join(orig[:i+1], "/")
		}
	}
}

// has reports whether rel folds onto something recorded.
func (s spellings) has(rel string) bool {
	_, ok := s[shareid.FoldPath(rel)]
	return ok
}

// canonical spells rel the way the recorded paths spell each of its
// prefixes; the segments below the deepest recorded prefix keep rel's own
// spelling.
func (s spellings) canonical(rel string) string {
	orig, folded, ok := segments(rel)
	if !ok {
		return rel
	}
	out := ""
	for i := range orig {
		if sp, ok := s[strings.Join(folded[:i+1], "/")]; ok {
			out = sp
		} else if out == "" {
			out = orig[i]
		} else {
			out += "/" + orig[i]
		}
	}
	return out
}

// foldManifest is a creation manifest on a volume that folds case: each
// path takes the spelling an earlier path gave its folders, and two paths
// that fold onto one file are refused as an exact duplicate is. The entry is
// spelled the same way, so it still names its file.
func foldManifest(o CreateOptions) (CreateOptions, error) {
	s := spellings{}
	files := make([]PendingFile, len(o.Files))
	for i, f := range o.Files {
		if s.has(f.Path) {
			return o, fmt.Errorf("%w: duplicate manifest path %q", ErrBadRequest, f.Path)
		}
		f.Path = s.canonical(f.Path)
		s.add(f.Path)
		files[i] = f
	}
	o.Files = files
	if o.Entry != "" {
		o.Entry = s.canonical(o.Entry)
	}
	return o, nil
}

// PathsHeld answers, for each candidate, whether a row of the share,
// pending or committed, holds it: exactly on a volume that does not fold
// case, and under shareid.FoldPath on one that does, where Report.pdf is
// held by report.pdf. One candidate is one indexed lookup; several are read
// in one walk of the rows beginning with what they share, or, folded, in one
// read of the share's paths.
func (db *DB) PathsHeld(shareID string, candidates []string) (held map[string]bool, err error) {
	if !shareid.ValidID(shareID) {
		return nil, ErrNotFound
	}
	held = make(map[string]bool, len(candidates))
	err = db.read(func(tx *sql.Tx) error {
		if db.folds() {
			s, err := loadSpellings(tx, shareID, "")
			if err != nil {
				return err
			}
			for _, c := range candidates {
				held[c] = s.has(c)
			}
			return nil
		}
		if len(candidates) == 1 {
			var ok bool
			err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM files WHERE share_id = ? AND path = ?)`, shareID, candidates[0]).Scan(&ok)
			held[candidates[0]] = ok
			return err
		}
		taken, err := pathsWithPrefix(tx, shareID, commonPrefix(candidates))
		if err != nil {
			return err
		}
		for _, c := range candidates {
			held[c] = taken[c]
		}
		return nil
	})
	return
}

// commonPrefix is the longest prefix every one of names begins with, cut
// back to a character boundary.
func commonPrefix(names []string) string {
	if len(names) == 0 {
		return ""
	}
	p := names[0]
	for _, n := range names[1:] {
		i := 0
		for i < len(p) && i < len(n) && p[i] == n[i] {
			i++
		}
		p = p[:i]
	}
	for len(p) > 0 && !utf8.ValidString(p) {
		p = p[:len(p)-1]
	}
	return p
}
