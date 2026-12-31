package api

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"

	"hyperdrop/server/internal/auditlog"
	"hyperdrop/server/internal/metadb"
	"hyperdrop/server/internal/sharefs"
)

// uploadPut is one upload PUT after uploadFile's shared checks: the share,
// the path, the session, the replace it asks for, the share's owner (u, the
// account every room, admission and charge names), what the caller may do
// on the share, and the decoded body.
type uploadPut struct {
	id, rel, session, replaces string
	replaceAll                 bool
	u                          metadb.User
	acc                        shareAccess
	body                       io.Reader
	share                      shareView
	base                       string // the version it must replace, "" for any (metadb.CommitInput.Base)
}

// refuse writes err as the caller may read it (quotaFor).
func (p uploadPut) refuse(w http.ResponseWriter, err error) {
	writeRefusal(w, quotaFor(p.acc, err))
}

// errCommittedBySession refuses a fresh part for a session whose upload of
// the path is committed or being committed.
var errCommittedBySession = errors.New("this upload is committed")

// rangedCommits counts the ranged commits in flight per share, path and
// session. A commit is two steps, the rename (CommitRanged) and then the
// row, and between them the part is gone while the row is still pending; a
// late chunk of the same session must not stage a fresh part there, or the
// status route would read the committed upload as one still running.
type rangedCommits struct {
	mu sync.Mutex
	n  map[string]int
}

func rangedCommitKey(id, rel, session string) string { return id + "\x00" + rel + "\x00" + session }

// begin marks a commit in flight until the returned end runs.
func (c *rangedCommits) begin(id, rel, session string) (end func()) {
	k := rangedCommitKey(id, rel, session)
	c.mu.Lock()
	if c.n == nil {
		c.n = map[string]int{}
	}
	c.n[k]++
	c.mu.Unlock()
	return func() {
		c.mu.Lock()
		defer c.mu.Unlock()
		if c.n[k]--; c.n[k] <= 0 {
			delete(c.n, k)
		}
	}
}

func (c *rangedCommits) active(id, rel, session string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.n[rangedCommitKey(id, rel, session)] > 0
}

// committedBy reports whether f is session's committed upload of total bytes.
func committedBy(f metadb.File, session string, total int64) bool {
	return !f.Pending && f.UploadSession == session && f.Size == total
}

// parseUploadHeaders reads a ranged upload's Upload-Total and its
// Upload-Range against it.
func parseUploadHeaders(r *http.Request) (int64, sharefs.Range, error) {
	total, err := strconv.ParseInt(r.Header.Get("Upload-Total"), 10, 64)
	if err != nil || total < 0 {
		return 0, sharefs.Range{}, errors.New("invalid Upload-Total")
	}
	rg, err := parseUploadRange(r.Header.Get("Upload-Range"), total)
	if err != nil {
		return 0, sharefs.Range{}, err
	}
	return total, rg, nil
}

// parseUploadRange reads "<start>-<end>", end exclusive, against total. The
// one zero-length range is 0-0, an empty file's.
func parseUploadRange(s string, total int64) (sharefs.Range, error) {
	a, b, ok := strings.Cut(s, "-")
	start, err1 := strconv.ParseInt(a, 10, 64)
	end, err2 := strconv.ParseInt(b, 10, 64)
	// Digits only: ParseInt alone would take a sign ("+1-5").
	if !ok || err1 != nil || err2 != nil || !allDigits(a) || !allDigits(b) {
		return sharefs.Range{}, fmt.Errorf("invalid Upload-Range %q", s)
	}
	if total == 0 && start == 0 && end == 0 {
		return sharefs.Range{}, nil
	}
	if start < 0 || start >= end || end > total {
		return sharefs.Range{}, fmt.Errorf("Upload-Range %q is outside [0, %d)", s, total)
	}
	return sharefs.Range{Start: start, End: end}, nil
}

func allDigits(s string) bool {
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return s != ""
}

// uploadRanged stages one chunk of a ranged upload and commits the file once
// every byte is in. A failed chunk leaves the file's pending row to the
// stalled sweep: other chunks of the same upload may be landing beside it. A ranged part is committed only through
// CommitRanged, which checks that no range is missing.
func (h *handler) uploadRanged(w http.ResponseWriter, r *http.Request, p uploadPut) {
	total, rg, err := parseUploadHeaders(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	moves := p.replaces != "" && p.replaces != p.rel
	var source metadb.File // the file p.replaces names, zero when there is none
	if moves {
		if source, err = h.db.File(p.id, p.replaces); err != nil && !errors.Is(err, metadb.ErrNotFound) {
			p.refuse(w, err)
			return
		}
	}
	// One held to a version moves the link in its commit; any other moves it
	// after, in a transaction of its own (replaced).
	movesLater := moves && p.base == ""
	// replaced runs the replace f's commit carries. A chunk of the same
	// upload may have run it since the source was read, and then the source's
	// link is at the path already.
	replaced := func(f metadb.File, replaces string, created bool) (metadb.File, error) {
		entry, err := h.applyReplaces(r, p.share, p.id, p.rel, replaces, p.replaceAll, f, p.acc.commitRights(), created)
		if err != nil && moves && source.Slug != "" {
			if now, ferr := h.db.File(p.id, p.rel); ferr == nil && committedBy(now, p.session, total) && now.Slug == source.Slug {
				return now, nil
			}
		}
		return entry, err
	}
	// committedMeanwhile answers a chunk whose upload a sibling committed
	// since this one looked, and reports whether it did. One that moves a
	// link after its commit is not done until the link moved, which may still
	// be refused, so the client is told to ask again: uncoded, as for a part
	// that changed.
	committedMeanwhile := func() bool {
		f, err := h.db.File(p.id, p.rel)
		if err != nil || !committedBy(f, p.session, total) {
			return false
		}
		if movesLater {
			writeError(w, http.StatusConflict, "the upload is being committed; ask where it stands")
		} else {
			h.writeUploadDone(w, f)
		}
		return true
	}
	// refuseUpload refuses with err, unless the version it names is gone
	// because this very upload replaced it.
	refuseUpload := func(err error) {
		var conflict *metadb.ErrPublishConflict
		if !errors.As(err, &conflict) || !committedMeanwhile() {
			p.refuse(w, err)
		}
	}
	// A chunk of an upload this session already committed (a retry, one
	// re-sent because the commit's answer was lost, or an unchanged file
	// sent again, whose derived session is the same) is answered with that
	// commit, and nothing is staged again. A replace it carries still runs,
	// once: an unchanged file re-sent as a replace must still collapse.
	if f, err := h.db.File(p.id, p.rel); err == nil && committedBy(f, p.session, total) {
		replaces := p.replaces
		if moves && !movesLater {
			replaces = "" // the commit moved the link; a file there now is another
		} else if moves {
			if _, err := h.db.File(p.id, replaces); errors.Is(err, metadb.ErrNotFound) {
				replaces = "" // applied by the commit or an earlier retry
				if now, err := h.db.File(p.id, p.rel); err == nil {
					f = now // with the link it took
				}
			}
		}
		// Whether the first commit created the path is not known here, so a
		// grantee's replace that still runs is held to a path that held a
		// committed file (Edit).
		entry, err := replaced(f, replaces, false)
		if err != nil {
			p.refuse(w, err)
			return
		}
		h.writeUploadDone(w, entry)
		return
	}
	finish := func(commit func(sharefs.Record) (sharefs.Committed, error)) {
		if p.base != "" && h.uploadWhole != nil {
			h.uploadWhole()
		}
		entry, created, err := func() (metadb.File, bool, error) {
			// Deferred, so a panic recovered by net/http never leaves the
			// mark set and every later chunk of this upload refused.
			defer h.committing.begin(p.id, p.rel, p.session)()
			return h.commitReporting(metadb.CommitInput{ShareID: p.id, Path: p.rel, UploadSession: p.session,
				Replaces: p.replaces, ReplaceAll: p.replaceAll, Base: p.base, Rights: p.acc.commitRights()}, commit)
		}()
		if errors.Is(err, sharefs.ErrNotFound) {
			// A sibling chunk committed first: its commit answers this one.
			if committedMeanwhile() {
				return
			}
			writeError(w, http.StatusConflict, "the upload is no longer staged; ask for the missing ranges")
			return
		}
		if err != nil {
			// An empty upload has no part a sibling's commit would have
			// taken, so it is refused here for what the sibling did.
			if total != 0 || !committedMeanwhile() {
				refuseUpload(err)
			}
			return
		}
		h.noteGranteeEvent(p.acc, p.id, metadb.ShareEventUpload, entry.Path)
		if h.uploadCommitted != nil {
			h.uploadCommitted()
		}
		if moves && !movesLater {
			source.Slug = entry.Slug // the link the commit moved, whichever file held it by then
			h.dropReplaced(r, p.share, p.id, source)
		} else if entry, err = replaced(entry, p.replaces, created); err != nil {
			p.refuse(w, err)
			return
		}
		action := auditlog.ActFileReplaced
		if created && p.replaces == "" && !p.replaceAll {
			action = auditlog.ActFileAdded
		}
		h.auditFile(r, action, p.share, entry)
		h.writeUploadDone(w, entry)
	}
	if h.uploadRead != nil {
		h.uploadRead()
	}
	if err := h.uploadRefusal(p.acc, p.id, p.rel, p.replaces); err != nil {
		p.refuse(w, err)
		return
	}
	if p.base != "" {
		if err := h.db.CheckBase(p.id, p.rel, p.replaces, p.base); err != nil {
			refuseUpload(err)
			return
		}
		if h.uploadChecked != nil {
			h.uploadChecked()
		}
	}
	if err := h.fileRoom(p.u, p.id, p.rel); err != nil {
		p.refuse(w, err)
		return
	}
	if total == 0 {
		// An empty file stages no bytes and still takes an inode, so it meets the
		// disk's admission like any other.
		hold, err := h.fs.AdmitWrite(p.id, p.u.Username, 0)
		if err != nil {
			p.refuse(w, err)
			return
		}
		defer hold.Release()
		var probe [1]byte
		if n, readErr := p.body.Read(probe[:]); n != 0 || !errors.Is(readErr, io.EOF) {
			writeError(w, http.StatusBadRequest, "body exceeds Upload-Total")
			return
		}
		written, err := h.fs.WriteOwned(p.id, p.rel, p.body)
		if err != nil {
			p.refuse(w, err)
			return
		}
		finish(func(record sharefs.Record) (sharefs.Committed, error) {
			return h.fs.CommitWritten(p.id, p.rel, written, nil, record, nil)
		})
		return
	}
	// Every chunk re-admits the declared total against the quota, and its
	// own bytes against the disk, drawing on the share's reservation first.
	if err := h.ownerRoom(p.u, p.id, p.rel, total); err != nil {
		p.refuse(w, err)
		return
	}
	hold, err := h.fs.AdmitWrite(p.id, p.u.Username, rg.Len())
	if err != nil {
		p.refuse(w, err)
		return
	}
	defer hold.Release()
	// declare runs once for a fresh part, under the part's meta lock and
	// before its first byte: the pending row first (rows are the truth).
	// It refuses when this session's upload is committed or mid-commit, so
	// a late chunk never stages a part beside a commit.
	// It answers the slug of the row when it inserted it, which the part
	// keeps (its mark): the row this upload may remove if its path turns out
	// to be one the filesystem refuses, and no row a manifest declared.
	declare := func() (string, error) {
		if h.committing.active(p.id, p.rel, p.session) {
			return "", errCommittedBySession
		}
		if f, err := h.db.File(p.id, p.rel); err == nil && committedBy(f, p.session, total) {
			return "", errCommittedBySession
		}
		var f metadb.File
		var inserted bool
		var err error
		if p.base != "" && p.base != metadb.BaseNone && (p.replaces == "" || p.replaces == p.rel) {
			// It replaces a committed file or nothing, so it declares no row.
			err = h.db.CheckBase(p.id, p.rel, p.replaces, p.base)
		} else {
			f, inserted, err = h.db.DeclareFileOwned(p.id, p.rel, total, p.acc.commitRights())
		}
		if err != nil {
			return "", err
		}
		if err := h.fs.ChargePart(p.id, p.rel, p.u.Username, total); err != nil {
			return "", err
		}
		if !inserted {
			return "", nil
		}
		return f.Slug, nil
	}
	st, err := h.fs.WriteRange(p.id, p.rel, hold.Reader(p.body), rg, total, p.session, declare)
	switch {
	case errors.Is(err, errCommittedBySession):
		if !committedMeanwhile() {
			writeError(w, http.StatusConflict, "the upload is being committed; ask where it stands")
		}
	case errors.Is(err, sharefs.ErrPartChanged):
		// No code: the reference client reads an uncoded 409 as "ask where
		// the upload stands and send again".
		writeError(w, http.StatusConflict, err.Error())
	case err != nil:
		// The ranges that landed stay as resume state, whether the body
		// dropped or its next window was refused (507 no-space): a sibling
		// chunk may be landing beside them, and the client resumes from
		// what the status route reports once there is room. An upload
		// nobody resumes is the stalled sweep's, part and pending row.
		refuseUpload(err)
	case st.Complete:
		finish(func(record sharefs.Record) (sharefs.Committed, error) {
			// A path the filesystem refuses takes the part and the row this
			// upload inserted (the part's mark) inside the commit, under the
			// path's lock; a row a manifest declared stays.
			return h.fs.CommitRanged(p.id, p.rel, total, p.session, record, func(mark string) { h.withdrawOwn(p.id, mark) })
		})
	default:
		writeJSON(w, http.StatusAccepted, map[string]any{"missing": st.Missing})
	}
}
