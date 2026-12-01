package metadb

import (
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"hyperdrop/server/internal/shareid"
)

// PublishCommit is one staged file a publish makes live: its relpath and the
// size, hash and type of the bytes that wait to be renamed into place.
type PublishCommit struct {
	Path         string
	Size         int64
	SHA256, Mime string
}

// PublishResult answers a publish: Files holds each committed path as the
// share spells it, with its slug, in commit order; Deleted holds the rows
// that went, in delete order, so the caller can remove their bytes and tiles.
type PublishResult struct {
	Files   []File
	Deleted []File
}

// ErrPublishConflict is a publish refused because the share no longer holds
// what the client saw: a base hash that differs, or a path to replace or
// delete that is gone, pending or not a stored file. Conflicts names every
// such path, sorted; nothing was changed.
type ErrPublishConflict struct {
	Conflicts []string
}

func (e *ErrPublishConflict) Error() string {
	return "the share changed since it was read: " + strings.Join(e.Conflicts, ", ")
}

// PublishFiles decides a whole publish in one transaction: it re-checks base
// against the rows, spells every path, refuses a text share and a path that a
// folder, a linked entry or another commit already holds, checks the owner's
// quota against the net change (new bytes, less the bytes of the rows replaced
// and deleted), then inserts the new rows with fresh slugs, updates the
// replaced rows keeping slug and addedAt, and deletes the deleted rows with
// their gallery rows. The share is touched once and one change is recorded.
// base maps a replaced or deleted path to the hash the client last saw, and
// a path the client expects to be new to "": a row at that exact path, as
// sent, is a conflict, while a row the path reaches only by folding its
// case is replaced. The caller moves the bytes only after this returns without
// error.
func (db *DB) PublishFiles(shareID string, commits []PublishCommit, deletes []string, base map[string]string) (PublishResult, error) {
	return db.PublishFilesAs(shareID, commits, deletes, base, nil)
}

// PublishFilesAs is PublishFiles held to rights, the switches of someone
// the share is shared with (nil for its owner): once the rows are read,
// every commit path new or holding a pending row the holder declared needs
// Add, every other commit path (a committed file, or a pending row someone
// else declared) Edit and every delete Edit, or the whole publish is refused
// ErrNotAllowed, before its conflicts are answered and before anything is
// written.
func (db *DB) PublishFilesAs(shareID string, commits []PublishCommit, deletes []string, base map[string]string, rights *Rights) (res PublishResult, err error) {
	if len(commits) == 0 && len(deletes) == 0 {
		return PublishResult{}, fmt.Errorf("%w: a publish with nothing in it", ErrBadRequest)
	}
	for _, c := range commits {
		if !shareid.ValidRelPath(c.Path) || c.Size < 0 {
			return PublishResult{}, fmt.Errorf("%w: publish %q", ErrBadRequest, c.Path)
		}
	}
	for _, p := range deletes {
		if !shareid.ValidRelPath(p) {
			return PublishResult{}, fmt.Errorf("%w: delete %q", ErrBadRequest, p)
		}
	}
	err = db.commit(func(tx *sql.Tx) error {
		res = PublishResult{}
		h, err := readHead(tx, shareID)
		if err != nil {
			return err
		}
		if h.text {
			return ErrTextShare
		}
		p, err := db.spellPublish(tx, shareID, commits, deletes)
		if err != nil {
			return err
		}
		held, err := heldNow(tx, shareID, rights)
		if err != nil {
			return err
		}
		if err := p.decide(tx, base, held, holderOf(rights)); err != nil {
			return err
		}
		if err := p.checkPaths(tx); err != nil {
			return err
		}
		if err := p.checkQuota(tx, h.owner); err != nil {
			return err
		}
		now := time.Now()
		if res.Deleted, err = p.writeRows(tx, now); err != nil {
			return err
		}
		if err := touch(tx, shareID, now); err != nil {
			return err
		}
		if err := recordChange(tx, h.owner, shareID, false, now); err != nil {
			return err
		}
		res.Files, err = p.readCommitted(tx)
		return err
	})
	if err != nil {
		res = PublishResult{}
	}
	return
}

// publishPlan is one publish inside its transaction: the commits and deletes
// as sent and as the share spells them, then what decide reads of the rows
// they replace and delete. The steps run in the order PublishFiles calls
// them, and each reads what the steps before it filled in.
type publishPlan struct {
	shareID string
	commits []PublishCommit
	deletes []string
	// spelled[i] is commits[i].Path and dels[i] is deletes[i] as the share
	// spells them; committing and deleting hold the same paths as sets.
	spelled, dels        []string
	committing, deleting map[string]bool
	// old maps a spelled path to the row it replaces or deletes.
	old map[string]File
	// newBytes is every commit's size; replacedBytes and deletedBytes are
	// the stored bytes of the committed rows the publish replaces and deletes.
	newBytes, replacedBytes, deletedBytes int64
	// holder is the account the share is shared with that publishes, ""
	// for the owner.
	holder string
}

// spellPublish spells every path of a publish: a path folding onto a stored
// one takes its spelling, and two paths naming one file are one path. A
// commit path named twice is refused with ErrPathTaken, and a delete path
// named twice or also committed with ErrBadRequest, the commits checked
// first.
func (db *DB) spellPublish(tx *sql.Tx, shareID string, commits []PublishCommit, deletes []string) (*publishPlan, error) {
	p := &publishPlan{
		shareID:    shareID,
		commits:    commits,
		deletes:    deletes,
		spelled:    make([]string, len(commits)),
		committing: map[string]bool{},
		dels:       make([]string, len(deletes)),
		deleting:   map[string]bool{},
		old:        map[string]File{},
	}
	var err error
	canon := map[string][]string{}
	for i, c := range commits {
		if p.spelled[i], err = db.spell(tx, shareID, c.Path, ""); err != nil {
			return nil, err
		}
		if db.folds() {
			p.spelled[i] = db.agreeWithBatch(shareID, p.spelled[i], canon)
		}
		if p.committing[p.spelled[i]] {
			return nil, pathTaken(p.spelled[i])
		}
		p.committing[p.spelled[i]] = true
	}
	for i, d := range deletes {
		if p.dels[i], err = db.spell(tx, shareID, d, ""); err != nil {
			return nil, err
		}
		if p.committing[p.dels[i]] || p.deleting[p.dels[i]] {
			return nil, fmt.Errorf("%w: %q is named twice in one publish", ErrBadRequest, d)
		}
		p.deleting[p.dels[i]] = true
	}
	return p, nil
}

// decide reads the row at every commit and delete path and holds it to base:
// a commit path the client expects to hold a hash conflicts when no row is
// there, or when its row is pending or holds another hash; a commit path the
// client expects new ("") conflicts when a row stands at it exactly as sent;
// a delete path conflicts when no committed row is there, or when its base
// names another hash. It refuses a path rights, held by the account holder,
// do not reach with ErrNotAllowed (rights nil reaches every path), then
// every conflict at once with an ErrPublishConflict naming them sorted, and
// otherwise fills in old and the byte counts.
func (p *publishPlan) decide(tx *sql.Tx, base map[string]string, rights *Rights, holder string) error {
	p.holder = holder
	if rights != nil && len(p.dels) > 0 && !rights.Edit {
		return ErrNotAllowed
	}
	allowed := true
	var conflicts []string
	baseOf := func(orig, spelledPath string) (string, bool) {
		if v, ok := base[spelledPath]; ok {
			return v, true
		}
		v, ok := base[orig]
		return v, ok
	}
	for i, c := range p.commits {
		p.newBytes += c.Size
		f, err := scanFile(tx, p.shareID, p.spelled[i])
		if err != nil && !errors.Is(err, ErrNotFound) {
			return err
		}
		if rights != nil && !rights.allowsWrite(err != nil || f.PendingDeclaredBy(holder)) {
			allowed = false
		}
		if err != nil {
			if want, ok := baseOf(c.Path, p.spelled[i]); ok && want != "" {
				conflicts = append(conflicts, p.spelled[i])
			}
			continue
		}
		p.old[p.spelled[i]] = f
		if want, ok := baseOf(c.Path, p.spelled[i]); ok {
			// "" speaks of the path exactly as sent: a row reached only
			// by folding its case is replaced with no base check.
			if want == "" && p.spelled[i] == c.Path {
				conflicts = append(conflicts, p.spelled[i])
				continue
			}
			if want != "" && (f.Pending || f.SHA256 != want) {
				conflicts = append(conflicts, p.spelled[i])
				continue
			}
		}
		if !f.Pending {
			p.replacedBytes += f.Size
		}
	}
	for i, d := range p.dels {
		f, err := scanFile(tx, p.shareID, d)
		if errors.Is(err, ErrNotFound) || (err == nil && f.Pending) {
			conflicts = append(conflicts, d)
			continue
		}
		if err != nil {
			return err
		}
		if want, ok := baseOf(p.deletes[i], d); ok && f.SHA256 != want {
			conflicts = append(conflicts, d)
			continue
		}
		p.old[d] = f
		p.deletedBytes += f.Size
	}
	if !allowed {
		return ErrNotAllowed
	}
	if len(conflicts) > 0 {
		sort.Strings(conflicts)
		return &ErrPublishConflict{Conflicts: conflicts}
	}
	return nil
}

// checkPaths refuses (ErrPathTaken), in commit order, a commit path beneath
// another commit of the same publish, then one checkPublishPath refuses.
func (p *publishPlan) checkPaths(tx *sql.Tx) error {
	for _, c := range p.spelled {
		// A commit beneath another commit: some ancestor of c is committed.
		for i := 0; i < len(c); i++ {
			if c[i] == '/' && p.committing[c[:i]] {
				return pathTaken(c[:i])
			}
		}
		if err := checkPublishPath(tx, p.shareID, c, p.deleting); err != nil {
			return err
		}
	}
	return nil
}

// checkQuota holds the publish to the owner's quota, when the account has
// one: the byte quota only when the net change (new bytes, less the bytes of
// the rows replaced and deleted) adds bytes, then the file limit against the
// files the publish adds.
func (p *publishPlan) checkQuota(tx *sql.Tx, owner string) error {
	var quota int64
	if err := tx.QueryRow(`SELECT quota_bytes FROM users WHERE username = ?`, owner).Scan(&quota); err != nil {
		return err
	}
	if quota <= 0 {
		return nil
	}
	if net := p.newBytes - p.replacedBytes - p.deletedBytes; net > 0 {
		var used int64
		if err := tx.QueryRow(`SELECT coalesce((SELECT bytes FROM owner_stats WHERE owner = ?), 0)`, owner).Scan(&used); err != nil {
			return err
		}
		if used+net > quota {
			return fmt.Errorf("%w: the account's quota is %d bytes", ErrQuota, quota)
		}
	}
	// A path already committed adds no file, and a deleted one gives its
	// place back.
	adding := len(p.commits)
	for _, path := range append(slices.Clone(p.spelled), p.dels...) {
		if f, ok := p.old[path]; ok && !f.Pending {
			adding--
		}
	}
	return checkFileLimit(tx, owner, quota, adding)
}

// writeRows writes the publish's rows at now: each commit's row in commit
// order (a new path with a fresh slug, a replaced row keeping its slug and
// addedAt), then deletes each deleted row and, when there were any, the
// gallery rows and entry they leave dangling. It answers the deleted rows in
// delete order.
func (p *publishPlan) writeRows(tx *sql.Tx, now time.Time) ([]File, error) {
	for i, c := range p.commits {
		row := fileRow{ShareID: p.shareID, Path: p.spelled[i], Size: c.Size, SHA256: c.SHA256, Mime: c.Mime, At: now, By: p.holder}
		if f, ok := p.old[p.spelled[i]]; ok {
			row.Existing = &f
		}
		if err := writeFileRow(tx, row); err != nil {
			return nil, err
		}
	}
	var deleted []File
	for _, d := range p.dels {
		if _, err := tx.Exec(`DELETE FROM files WHERE share_id = ? AND path = ?`, p.shareID, d); err != nil {
			return nil, err
		}
		deleted = append(deleted, p.old[d])
	}
	if len(p.dels) > 0 {
		if err := pruneGalleryRows(tx, p.shareID); err != nil {
			return nil, err
		}
		if err := clearDanglingEntry(tx, p.shareID); err != nil {
			return nil, err
		}
	}
	return deleted, nil
}

// readCommitted reads back each committed row, in commit order.
func (p *publishPlan) readCommitted(tx *sql.Tx) ([]File, error) {
	var files []File
	for _, c := range p.spelled {
		f, err := scanFile(tx, p.shareID, c)
		if err != nil {
			return nil, err
		}
		files = append(files, f)
	}
	return files, nil
}

// checkPublishPath refuses (ErrPathTaken) a commit path that a folder record,
// a linked entry of the share or a stored file's directory structure already
// holds: the path itself or a folder record or linked entry at or beneath it,
// stored files beneath it, or one of its ancestors a stored file or a linked entry. A stored
// file at the path itself is a replace, not a collision. A stored file the
// same publish deletes (deleted) is not in the way.
func checkPublishPath(tx *sql.Tx, shareID, p string, deleted map[string]bool) error {
	lo, hi := beneath(p)
	var taken bool
	if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM folders WHERE share_id = ?1 AND (path = ?2 OR (path >= ?3 AND path < ?4)))
		OR EXISTS(SELECT 1 FROM linked_slugs WHERE share_id = ?1 AND (rel = ?2 OR (rel >= ?3 AND rel < ?4)))`,
		shareID, p, lo, hi).Scan(&taken); err != nil {
		return err
	}
	if taken {
		return pathTaken(p)
	}
	for i := 0; i < len(p); i++ {
		if p[i] != '/' {
			continue
		}
		var linked bool
		if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM linked_slugs WHERE share_id = ? AND rel = ?)`, shareID, p[:i]).Scan(&linked); err != nil {
			return err
		}
		if linked {
			return pathTaken(p[:i])
		}
		if _, err := scanFile(tx, shareID, p[:i]); err == nil {
			if !deleted[p[:i]] {
				return pathTaken(p[:i])
			}
		} else if !errors.Is(err, ErrNotFound) {
			return err
		}
	}
	rows, err := tx.Query(`SELECT path FROM files WHERE share_id = ? AND path >= ? AND path < ?`, shareID, lo, hi)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var q string
		if err := rows.Scan(&q); err != nil {
			return err
		}
		if !deleted[q] {
			return pathTaken(p)
		}
	}
	return rows.Err()
}

// agreeWithBatch spells p the way earlier commits of the same batch spelled
// the names it folds onto: canon maps a prefix's fold key to the spellings
// already chosen for it. On a volume that folds case, Dir/x and dir/y land in
// one folder, and A.txt and a.txt are one path.
func (db *DB) agreeWithBatch(shareID, p string, canon map[string][]string) string {
	out := ""
	segs := strings.Split(p, "/")
	for _, seg := range segs {
		cur := joinPath(out, seg)
		key := foldKey(cur)
		chosen := ""
		for _, c := range canon[key] {
			if db.same(shareID, c, cur) {
				chosen = c
				break
			}
		}
		if chosen == "" {
			canon[key] = append(canon[key], cur)
			chosen = cur
		}
		out = chosen
	}
	return out
}
