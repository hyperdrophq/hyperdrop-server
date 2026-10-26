package metadb

import (
	"database/sql"
	"fmt"
	"strings"
	"sync/atomic"
	"unicode/utf8"

	"hyperdrop/server/internal/shareid"
)

// A share's bytes are stored by name, files/<rel>, so on a data volume that
// folds case (sharefs.FS.FoldsCase) report.pdf and Report.pdf are one file.
// There the store keeps every share's paths distinct as the volume compares
// them, prefixes included: a path a write names takes the spelling the share
// already holds for each prefix the volume takes for the same name
// (Spelling), so a new file joins the file or folder it lands in on disk
// exactly as an exact repeat of its name would, and no write records a
// second row for a file the share holds a row for (short of a name with
// more than maxWalkStates stored spellings, past which the walk stops).
// shareid.FoldPath only finds the candidates; the volume decides
// (SetFoldCase's samePath), since volumes fold differently and a name the
// volume keeps apart, spelled as another, would replace that other file. On
// a volume that does not fold, names that differ only in case are distinct
// and the store compares them byte for byte.
//
// The candidates are found by walking the (share_id, path) index one rune
// at a time, trying every rune whose key continues the name's key
// (shareid.FoldSteps) and keeping only the prefixes some row begins with.
// Each step is one indexed seek, so a lookup costs a few seeks per rune of
// the name and per stored spelling of it, never a read of the share.

// SetFoldCase tells the store the data volume folds case, with samePath the
// volume's own answer to whether, in a share, the relpath held (one the
// share holds) and incoming are one entry, their parents being one folder
// already; nil says it does not fold. The API sets it from the file layer
// (sharefs.FS.SamePath) before it serves.
func (db *DB) SetFoldCase(samePath func(shareID, held, incoming string) bool) {
	if samePath == nil {
		db.sameName.Store(nil)
		return
	}
	db.sameName.Store(&samePath)
}

func (db *DB) folds() bool { return db.sameName.Load() != nil }

// same asks the volume whether, in shareID, held and incoming are one entry.
func (db *DB) same(shareID, held, incoming string) bool {
	if held == incoming {
		return true
	}
	f := db.sameName.Load()
	return f != nil && (*f)(shareID, held, incoming)
}

// Spelling answers rel as the share spells it: on a volume that folds case,
// every prefix of rel the volume takes for a path or folder the share holds
// takes that spelling, the entries at or beneath moving left out (a move's
// source, whose own names are about to leave); otherwise rel itself. A
// relpath the share holds nothing like comes back unchanged.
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
	segs := strings.Split(rel, "/")
	out := ""
	for i, seg := range segs {
		base := ""
		if out != "" {
			base = out + "/"
		}
		cands, err := walkSpellings(tx, shareID, base, []rune(shareid.FoldPath(seg)))
		if err != nil {
			return "", err
		}
		chosen := ""
		for _, exactFirst := range []bool{true, false} {
			for _, c := range cands {
				if (c == base+seg) != exactFirst || (!exactFirst && !db.same(shareID, c, base+seg)) {
					continue
				}
				held, err := holds(tx, shareID, c, moving)
				if err != nil {
					return "", err
				}
				if held {
					chosen = c
					break
				}
			}
			if chosen != "" {
				break
			}
		}
		if chosen == "" {
			return strings.Join(append([]string{base + seg}, segs[i+1:]...), "/"), nil
		}
		out = chosen
	}
	return out, nil
}

// maxWalkStates bounds one walk: how many stored prefixes it follows. Real
// names have one stored spelling or a few; a share built to hold thousands
// of spellings of one name costs this much and no more.
const maxWalkStates = 4096

// walkSeeks counts the index seeks the walks make, for the test that holds
// a lookup's cost to the name rather than to the share.
var walkSeeks atomic.Int64

// walkSpellings answers every string base+s that some file or folder row of
// the share begins with, s spelling key rune for rune (shareid.FoldSteps).
// base is "" or a stored prefix ending in "/".
func walkSpellings(tx *sql.Tx, shareID, base string, key []rune) ([]string, error) {
	type state struct {
		s    string
		rest []rune
	}
	todo := []state{{base, key}}
	var out []string
	for n := 0; len(todo) > 0 && n < maxWalkStates; n++ {
		st := todo[len(todo)-1]
		todo = todo[:len(todo)-1]
		if len(st.rest) == 0 {
			out = append(out, st.s)
			continue
		}
		for _, step := range shareid.FoldSteps(st.rest) {
			next := st.s + string(step.R)
			ok, err := prefixHeld(tx, shareID, next)
			if err != nil {
				return nil, err
			}
			if ok {
				todo = append(todo, state{next, st.rest[step.N:]})
			}
		}
	}
	return out, nil
}

// prefixHeld reports whether a file or folder row of the share begins with
// p: one seek down each table's (share_id, path) key.
func prefixHeld(tx *sql.Tx, shareID, p string) (bool, error) {
	for _, q := range []string{
		`SELECT path FROM files WHERE share_id = ? AND path >= ? ORDER BY path LIMIT 1`,
		`SELECT path FROM folders WHERE share_id = ? AND path >= ? ORDER BY path LIMIT 1`,
	} {
		walkSeeks.Add(1)
		var got string
		err := tx.QueryRow(q, shareID, p).Scan(&got)
		if err != nil && err != sql.ErrNoRows {
			return false, err
		}
		if err == nil && strings.HasPrefix(got, p) {
			return true, nil
		}
	}
	return false, nil
}

// holds reports whether the share holds p as an entry: a file or folder row
// at p, or one beneath it, leaving out those at or beneath moving when it is
// set.
func holds(tx *sql.Tx, shareID, p, moving string) (bool, error) {
	lo, hi := beneath(p)
	mlo, mhi := beneath(moving)
	for _, table := range []string{"files", "folders"} {
		var ok bool
		err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM `+table+` WHERE share_id = ?1
			AND (path = ?2 OR (path >= ?3 AND path < ?4))
			AND NOT (?5 <> '' AND (path = ?5 OR (path >= ?6 AND path < ?7))))`,
			shareID, p, lo, hi, moving, mlo, mhi).Scan(&ok)
		if err != nil {
			return false, err
		}
		if ok {
			return true, nil
		}
	}
	return false, nil
}

// underFolded reports whether, in shareID, p lies strictly beneath rel as
// the volume compares names: more segments, the first ones each the same
// name.
func (db *DB) underFolded(shareID, p, rel string) bool {
	ps, rs := strings.Split(p, "/"), strings.Split(rel, "/")
	if len(ps) <= len(rs) {
		return false
	}
	for i := range rs {
		if !db.same(shareID, strings.Join(rs[:i+1], "/"), strings.Join(ps[:i+1], "/")) {
			return false
		}
	}
	return true
}

// foldManifest is a creation manifest on a volume that folds case: each
// path takes the spelling an earlier path gave the folders the volume takes
// for the same names, and two paths the volume takes for one file are
// refused as an exact duplicate is. The entry is spelled the same way, so it
// still names its file.
func (db *DB) foldManifest(o CreateOptions) (CreateOptions, error) {
	// prefixes maps each folded prefix to the prefixes recorded under it.
	prefixes := map[string][]string{}
	files := map[string]bool{}
	spell := func(rel string) string {
		segs := strings.Split(rel, "/")
		out, key := "", ""
		for i, seg := range segs {
			key = joinPath(key, shareid.FoldPath(seg))
			chosen := ""
			for _, c := range prefixes[key] {
				parent, _ := splitLast(c)
				if parent == out && db.same("", c, joinPath(out, seg)) {
					chosen = c
					break
				}
			}
			if chosen == "" {
				return joinPath(out, strings.Join(segs[i:], "/"))
			}
			out = chosen
		}
		return out
	}
	record := func(rel string) {
		p, key := "", ""
		for _, seg := range strings.Split(rel, "/") {
			p, key = joinPath(p, seg), joinPath(key, shareid.FoldPath(seg))
			if !contains(prefixes[key], p) {
				prefixes[key] = append(prefixes[key], p)
			}
		}
	}
	out := make([]PendingFile, len(o.Files))
	for i, f := range o.Files {
		f.Path = spell(f.Path)
		if files[f.Path] {
			return o, fmt.Errorf("%w: duplicate manifest path %q", ErrBadRequest, o.Files[i].Path)
		}
		files[f.Path] = true
		record(f.Path)
		out[i] = f
	}
	o.Files = out
	if o.Entry != "" {
		o.Entry = spell(o.Entry)
	}
	return o, nil
}

// joinPath joins two relpath parts, either of which may be empty.
func joinPath(a, b string) string {
	if a == "" {
		return b
	}
	return a + "/" + b
}

// splitLast splits a relpath into its parent ("" at the top) and last
// segment.
func splitLast(p string) (parent, name string) {
	if i := strings.LastIndexByte(p, '/'); i >= 0 {
		return p[:i], p[i+1:]
	}
	return "", p
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// PathsHeld answers, for each candidate, whether a file row of the share,
// pending or committed, holds it: exactly on a volume that does not fold
// case, and under shareid.FoldPath on one that does, where report.pdf holds
// Report.pdf. The fold alone decides here, without asking the volume: a name
// held that the volume would have kept apart only takes a number. One
// candidate is one indexed lookup; several are read in one walk of the rows
// beginning with what they share, folded: the stored spellings of that
// prefix, then the rows beginning with each.
func (db *DB) PathsHeld(shareID string, candidates []string) (held map[string]bool, err error) {
	if !shareid.ValidID(shareID) {
		return nil, ErrNotFound
	}
	held = make(map[string]bool, len(candidates))
	err = db.read(func(tx *sql.Tx) error {
		if db.folds() {
			prefix := commonPrefix(candidates)
			stems, err := walkSpellings(tx, shareID, "", []rune(shareid.FoldPath(prefix)))
			if err != nil {
				return err
			}
			want := make(map[string][]string, len(candidates))
			for _, c := range candidates {
				k := shareid.FoldPath(c)
				want[k] = append(want[k], c)
			}
			for _, stem := range stems {
				rows, err := pathsWithPrefix(tx, shareID, stem)
				if err != nil {
					return err
				}
				for p := range rows {
					for _, c := range want[shareid.FoldPath(p)] {
						held[c] = true
					}
				}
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
