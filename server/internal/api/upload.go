package api

import (
	"errors"
	"hyperdrop/server/internal/auditlog"
	"hyperdrop/server/internal/metadb"
	"hyperdrop/server/internal/mimetype"
	"hyperdrop/server/internal/sharefs"
	"net/http"
	"net/url"
	"regexp"
)

// commitUpload commits the part WriteOwned staged whole as w describes
// (see commitWith), while that write still owns it: a batch entry's or an
// inbox upload's. A part another upload staged over it since answers
// sharefs.ErrPartChanged and is left as that upload wrote it. ownSlug is
// the slug of the pending row this upload inserted ("" for none): a path
// the filesystem refuses removes that row and the part inside the commit,
// under the path's lock, and leaves any row it did not insert.
func (h *handler) commitUpload(in metadb.CommitInput, w sharefs.Written, ownSlug string) (metadb.File, error) {
	var check func() error
	if in.Anonymous {
		// A stranger's upload never replaces a file, whoever committed it.
		// Every commit writes its row under the path's lock, which check runs
		// under, so a committed row it does not see cannot land before this
		// commit's own; refusing here leaves the owner's bytes untouched.
		// On a volume that folds case the row it must not replace is the
		// one its name folds onto (metadb.Spelling).
		check = func() error {
			p, err := h.db.Spelling(in.ShareID, in.Path, "")
			if err != nil {
				return err
			}
			if f, err := h.db.File(in.ShareID, p); err == nil && !f.Pending {
				return metadb.PathTaken(in.Path)
			} else if err != nil && !errors.Is(err, metadb.ErrNotFound) {
				return err
			}
			return nil
		}
	}
	return h.commitWith(in, func(record sharefs.Record) (sharefs.Committed, error) {
		return h.fs.CommitWritten(in.ShareID, in.Path, w, check, record, func() { h.withdrawOwn(in.ShareID, ownSlug) })
	})
}

// afterCommit, when set, runs once a commit has returned and released the
// path's lock: the gap a test lands another upload in.
var afterCommit func()

// commitWith is the second half of every upload whose bytes are staged:
// commit renames the staged part into files/ (Commit for a part Write
// staged, CommitRanged for a ranged one) and writes the row through record, under
// the path's lock. The rename comes first because a crash between leaves a
// pending row and a file nothing serves, which the client's retry
// overwrites and the stalled sweep removes; the other order would leave a
// committed row naming bytes that are not there. A row the database refuses
// (quota, cap, a closed inbox) takes its bytes with it, and the file layer
// puts back what the path held, so a refused overwrite leaves the previous
// version served as it was. in names the path and who is committing; the
// staged part fills in what the bytes are.
func (h *handler) commitWith(in metadb.CommitInput, commit func(sharefs.Record) (sharefs.Committed, error)) (metadb.File, error) {
	f, _, err := h.commitReporting(in, commit)
	return f, err
}

// commitReporting is commitWith answering also whether the commit created
// the path (metadb.CommitUpload), which a grantee's replace after it is held
// to (applyReplaces).
func (h *handler) commitReporting(in metadb.CommitInput, commit func(sharefs.Record) (sharefs.Committed, error)) (metadb.File, bool, error) {
	id, rel := in.ShareID, in.Path
	var f metadb.File
	var created bool
	refused := false
	_, err := commit(func(c sharefs.Committed) error {
		in.Size, in.SHA256, in.Mime = c.Size, c.SHA256, c.Mime
		var err error
		f, created, err = h.db.CommitUpload(in)
		refused = err != nil
		return err
	})
	if afterCommit != nil {
		afterCommit()
	}
	switch {
	case refused:
		// When the bytes the path held could not be put back, the commit has
		// told lostFile under the path's lock.
		return metadb.File{}, false, err
	case err != nil:
		// The part and the pending row stay as they are: the commit has
		// given up the path's lock, so another upload may stage there now,
		// and the row may be a manifest's. A path the filesystem refuses
		// leaves both to the retry, which a removal of what blocks it lets
		// commit, or to the stalled sweep.
		return metadb.File{}, false, err
	}
	h.prep.forgetFile(id, rel)
	return f, created, nil
}

// lostFile is sharefs.FS.LostFile: rel's file went with a refused commit
// that could not put it back, and a link must never serve a path whose file
// is gone, so the committed row naming it goes too. It runs under the
// path's lock, so no commit of rel lands between its read and its removal,
// and it removes the row by the slug and commit time it read.
func (h *handler) lostFile(id, rel string) {
	f, err := h.db.File(id, h.spelled(id, rel, ""))
	if err != nil || f.Pending || f.CommittedAt == nil {
		return
	}
	if _, err := h.fs.Stat(id, rel); !errors.Is(err, sharefs.ErrNotFound) {
		return
	}
	_ = h.db.RemoveCommittedFile(id, f.Path, f.Slug, *f.CommittedAt)
}

// declareOwn declares rel's pending row before a batch entry's first byte
// and answers the slug of the row when this request inserted it ("" when
// the row was there) and the func that withdraws it when the entry fails,
// so a lost connection leaves no entry nothing will ever fill. Only a row
// this request created is withdrawn, by its slug: one the creation manifest
// declared keeps its slug for the retry. rights (nil for the owner) hold
// the declaration to what the caller may write there
// (metadb.DeclareFileAs), before any byte is staged over what the path
// holds.
func (h *handler) declareOwn(id, rel string, size int64, rights *metadb.Rights) (slug string, withdraw func(), err error) {
	f, inserted, err := h.db.DeclareFileOwned(id, rel, size, rights)
	if err != nil {
		return "", nil, err
	}
	if inserted {
		slug = f.Slug
	}
	return slug, func() { h.withdrawOwn(id, slug) }, nil
}

// withdrawOwn removes the pending row an upload inserted, by its slug; ""
// removes nothing.
func (h *handler) withdrawOwn(id, slug string) {
	if slug != "" {
		_ = h.db.RemovePendingSlug(id, slug)
	}
}

// uploadFile answers PUT /api/shares/{id}/files/{path...}: the share's owner,
// or a grantee holding Add or Edit, the path and what it replaces deciding
// which (uploadRefusal).
// Every room, admission and charge names the share's owner.
func (h *handler) uploadFile(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	rel := relPathParam(r)
	v, a, ok := h.shareForReq(w, r, rightWrite, h.viewCapped)
	if !ok {
		return
	}
	if err := h.copyRefusal(v); err != nil {
		writeRefusal(w, err)
		return
	}
	if tooDeep(rel) {
		writeRefusal(w, errPathTooDeep)
		return
	}
	// ?publish=<pid> stages the upload into an open publish (publish.go):
	// under the relpath as sent, which the commit spells, and with no
	// replace, since the commit's own list decides what goes.
	pid, staged := publishParam(r)
	var replaces string
	var replaceAll bool
	base, err := baseParam(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if staged {
		if err := h.stagingRefusal(v, a.Caller, pid, rel); err != nil {
			writeRefusal(w, err)
			return
		}
		// What the staged path needs is the commit's to decide; this spares
		// staging bytes it will refuse.
		if a.pathDecides() {
			if err := h.pathRefusal(a, id, h.spelled(id, rel, "")); err != nil {
				writeRefusal(w, err)
				return
			}
		}
		if q := r.URL.Query(); q.Has("replaces") || q.Has("replaceAll") || base != "" {
			writeError(w, http.StatusBadRequest, "a staged upload takes no replaces, replaceAll or base: the commit names what it deletes and replaces")
			return
		}
	} else {
		rel = h.spelled(id, rel, "")
		// The one refusal a linked source imposes on an upload's name.
		if err := h.sourceNameRefusal(v, rel); err != nil {
			writeRefusal(w, err)
			return
		}
		// ?replaces=<oldpath>: once this upload commits, the new file inherits
		// oldpath's public slug and oldpath is removed, so links keep working.
		// ?replaceAll=1: on commit the new file becomes the share's ONLY file
		// (slug inheritance per metadb.ReplaceAll): whole-share replacement.
		replaces = relPath(r.URL.Query().Get("replaces"))
		replaceAll = r.URL.Query().Get("replaceAll") == "1"
		if replaces != "" && replaceAll {
			writeError(w, http.StatusBadRequest, "replaces and replaceAll are mutually exclusive")
			return
		}
		if replaceAll && base != "" {
			writeError(w, http.StatusBadRequest, "base names one file's version, so replaceAll takes none")
			return
		}
		if err := replaceAllRefusal(a, replaceAll); err != nil {
			writeRefusal(w, err)
			return
		}
		if err := textShareRefusal(v, rel, textShareReplacing(v, replaces, replaceAll)); err != nil {
			writeRefusal(w, err)
			return
		}
	}

	// Optional transport compression: the body is decompressed while being
	// received, so everything downstream (ranges, sizes, hashes, and the
	// Upload-Total a decoded body is checked against) stays in original bytes.
	body, cleanup, _, err := decodeBody(w, r)
	if err != nil {
		return // decodeBody has already answered
	}
	defer cleanup()

	session := r.Header.Get("Upload-Session")
	if !validUploadSession(session) {
		writeError(w, http.StatusBadRequest, "invalid Upload-Session")
		return
	}

	if r.Header.Get("Upload-Range") == "" {
		writeError(w, http.StatusBadRequest, "Upload-Range and Upload-Total are required")
		return
	}
	p := uploadPut{id: id, rel: rel, session: session, replaces: replaces,
		replaceAll: replaceAll, base: base, u: a.OwnerUser, acc: a, body: body, share: v}
	if staged {
		h.uploadStaged(w, r, p, pid)
		return
	}
	h.uploadRanged(w, r, p)
}

var sha256Pattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

// baseParam is the ?base= of an upload: the SHA-256 of the version it
// replaces, metadb.BaseNone for a path that must hold no file yet, and ""
// when it names none and replaces whatever is there. One given empty,
// misspelled or twice is refused, or the upload would run without the check
// it asked for.
func baseParam(r *http.Request) (string, error) {
	// Query drops what it cannot decode, which would drop the condition.
	q, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		return "", errors.New("the query cannot be decoded")
	}
	given, ok := q["base"]
	if !ok {
		return "", nil
	}
	if len(given) != 1 || given[0] != metadb.BaseNone && !sha256Pattern.MatchString(given[0]) {
		return "", errors.New("base is the sha256 of the version to replace, 64 lowercase hexadecimal digits, or none for a new file")
	}
	return given[0], nil
}

// replaceAllRefusal is what a grantee's upload is refused for a
// ?replaceAll=1, which removes every other file: Edit. What a ?replaces=
// needs is the path's to decide with it (uploadRefusal).
func replaceAllRefusal(a shareAccess, replaceAll bool) error {
	if replaceAll && !a.has(rightEdit) {
		return metadb.ErrNotAllowed
	}
	return nil
}

// pathRefusal is uploadRefusal for an upload that replaces nothing else.
func (h *handler) pathRefusal(a shareAccess, id, rel string) error {
	return h.uploadRefusal(a, id, rel, "")
}

// uploadRefusal is the check before a grantee's bytes for rel land in share
// id, replacing what replaces names ("" for nothing): the switches
// metadb.WriteNeeds asks by the state of rel (new or a pending row the
// caller declared, or holding a committed file or someone else's pending
// row) and of replaces (rel itself, a committed file, a pending row, or no
// row). The declaration before the first byte and the commit decide it
// again in their own transactions (metadb.DeclareFileAs,
// metadb.CommitInput.Rights); this spares the upload. It reads nothing for
// the owner or for a grantee holding every switch the upload could need.
func (h *handler) uploadRefusal(a shareAccess, id, rel, replaces string) error {
	if !a.pathDecides() {
		return nil
	}
	f, err := h.db.File(id, rel)
	if err != nil && !errors.Is(err, metadb.ErrNotFound) {
		return err
	}
	create := err != nil || f.PendingDeclaredBy(a.Caller.Username)
	replacing := metadb.ReplacingNothing
	if replaces != "" && replaces != rel {
		if replacing, err = metadb.ReplacingOf(h.db.File(id, replaces)); err != nil {
			return err
		}
	}
	if !metadb.WriteNeeds(create, replacing).Within(a.Rights) {
		return metadb.ErrNotAllowed
	}
	return nil
}

// pathDecides reports whether the state of an upload's path, and of the
// file it replaces, decides what the caller may write there: for a grantee
// not holding Edit with the Add it includes, which together cover every
// write (WriteNeeds).
func (a shareAccess) pathDecides() bool {
	return !a.Owner && !(a.Rights.Add && a.Rights.Edit)
}

// applyReplaces runs the ?replaces= slug transfer (or the ?replaceAll=1
// whole-share collapse) after a committed upload, returning the entry with
// its final (inherited) slug and removing the bytes and tiles of what it
// replaced. base is the version replaces must still hold ("" for any). A grantee's ?replaces= is held to their switches in the
// replace's own transaction (rights, nil for the owner; created, whether
// the commit created rel: metadb.ReplaceEntryAs); a ?replaceAll=1 over a file
// the share already held keeps that file's slug, and a grantee's leaves the
// share's name as it is (metadb.ReplaceAllAs). With the audit
// log on, each file the replace removed, other than rel, is recorded as
// file-removed and a share the replace renamed as share-renamed, all
// naming the share as the request found it (share).
func (h *handler) applyReplaces(r *http.Request, share shareView, id, rel, replaces string, replaceAll bool,
	entry metadb.File, rights *metadb.Rights, created bool) (metadb.File, error) {
	if replaces == "" && !replaceAll {
		return entry, nil
	}
	// The paths and slugs the rows are about to lose, read before the write:
	// afterwards there is nothing left to name the bytes and the tiles. A
	// whole-share replace loses every other file; ?replaces= loses one row
	// at most, so that row alone is read.
	var before []metadb.File
	if replaceAll {
		all, err := h.db.Share(id)
		if err != nil {
			return entry, err
		}
		before = all.Files
	} else {
		old, err := h.db.File(id, replaces)
		switch {
		case err == nil:
			before = []metadb.File{old}
		case !errors.Is(err, metadb.ErrNotFound):
			return entry, err
		}
	}
	var d metadb.Share
	var err error
	if replaceAll {
		d, err = h.db.ReplaceAllAs(id, rel, rights, created)
	} else {
		d, err = h.db.ReplaceEntryAs(id, rel, replaces, rights, created)
	}
	// A replace naming nothing the share holds is the request's mistake,
	// not a missing share: the upload itself has committed.
	if errors.Is(err, metadb.ErrNotFound) {
		return entry, refuse(http.StatusBadRequest, "", err.Error())
	}
	if err != nil {
		return entry, err
	}
	for _, f := range before {
		if f.Path == rel || (!replaceAll && f.Path != replaces) {
			continue
		}
		h.dropReplaced(r, share, id, f)
	}
	if h.auditOn() && d.Name != share.Name {
		h.auditShare(r, auditlog.ActShareRenamed, share, auditlog.FieldChanged{Field: "name", Old: share.Name, New: d.Name})
	}
	for _, f := range d.Files {
		if f.Path == rel {
			entry = f
			break
		}
	}
	return entry, nil
}

// dropReplaced removes the bytes and the tile of f, whose row a replace took
// out of share id, and records its removal.
func (h *handler) dropReplaced(r *http.Request, share shareView, id string, f metadb.File) {
	h.removeUnnamed(id, f.Path)
	h.fs.RemoveThumb(id, f.Slug)
	h.auditFile(r, auditlog.ActFileRemoved, share, f)
}

// spaceMessage keeps the server-wide detail (how much room is left, how much
// other uploads have promised) for the admin and gives a guest the bare fact.
// /api/usage is admin-only for the same reason: a 507 a guest can trigger at
// will must not become a side channel for it. Quota messages are NOT routed
// through here: those describe the caller's own account.
func spaceMessage(err error, isAdmin bool) string {
	if isAdmin {
		return err.Error()
	}
	return "not enough space on the server right now, ask whoever runs it"
}

// writeUploadDone sends the 201 upload response, echoing the stored size (the
// client hard-fails on mismatch) and the file's public slug.
func (h *handler) writeUploadDone(w http.ResponseWriter, f metadb.File) {
	writeJSON(w, http.StatusCreated, map[string]any{
		"path": f.Path, "size": f.Size, "slug": f.Slug,
		"sha256": f.SHA256, "viewable": mimetype.Viewable(f.Mime)})
}

// uploadStatus tells a resuming client where an upload stands for its
// session. The session's own ranged part answers first (its missing
// ranges), so a session re-sending a file it committed before reads the new
// bytes, not the old commit; then this session's commit (so a commit whose
// answer was lost is never read as another device's part); then another
// session's part, which is resumed from 0; then any commit; then nothing
// staged.
func (h *handler) uploadStatus(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	rel := relPathParam(r)
	v, a, ok := h.shareForReq(w, r, rightWrite, h.viewCapped)
	if !ok {
		return
	}
	// ?publish=<pid> asks inside an open publish (stagedStatus).
	pid, staged := publishParam(r)
	if staged {
		if err := h.publishOf(v, a.Caller, pid); err != nil {
			writeRefusal(w, err)
			return
		}
	} else {
		rel = h.spelled(id, rel, "")
	}
	session := r.URL.Query().Get("session")
	if !validUploadSession(session) {
		writeError(w, http.StatusBadRequest, "invalid session")
		return
	}
	if staged {
		h.stagedStatus(w, id, pid, rel, session)
		return
	}
	if st, ok := h.fs.PartRanges(id, rel, session); ok {
		writeJSON(w, http.StatusOK, map[string]any{"offset": st.Prefix, "complete": false,
			"total": st.Total, "missing": st.Missing})
		return
	}
	pending, err := h.fs.PartSize(id, rel)
	if err != nil {
		writeRefusal(w, err)
		return
	}
	f, held, err := h.statusFile(v, id, rel)
	if err != nil {
		writeRefusal(w, err)
		return
	}
	if held && !f.Pending && f.UploadSession == session {
		writeJSON(w, http.StatusOK, completeStatus(f, true))
		return
	}
	if pending > 0 {
		// A partial belongs to the session that staged it; anyone else's
		// resume point is 0 (their first chunk starts a fresh part).
		writeJSON(w, http.StatusOK, map[string]any{"offset": 0, "complete": false})
		return
	}
	if held && !f.Pending {
		writeJSON(w, http.StatusOK, completeStatus(f, a.Owner))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"offset": 0, "complete": false})
}

// statusFile is the row the status route answers from: the windowed view's,
// or for a stored path past the window the row itself (a stored file
// outranks a linked entry of the same path).
func (h *handler) statusFile(v shareView, id, rel string) (fileView, bool, error) {
	f, ok := v.FileByPath(rel)
	if v.Truncated {
		stored, err := h.db.File(id, rel)
		switch {
		case err == nil:
			return fileView{File: stored}, true, nil
		case !errors.Is(err, metadb.ErrNotFound):
			return fileView{}, false, err
		}
	}
	return f, ok, nil
}

// completeStatus answers a committed file: its size, slug and hash, and the
// session that committed it, so a client whose commit answer was lost can
// tell its own commit from another device's same-size one.
//
// The session is shown only to the share's owner and to a caller who named
// it: a client derives it from the file it sends, so re-sending the same
// file reuses it, and anyone who learned it could stage ranges under it for
// that client's next upload of the file to complete and commit.
func completeStatus(f fileView, showSession bool) map[string]any {
	out := map[string]any{"offset": f.Size, "complete": true, "size": f.Size, "slug": f.Slug,
		"sha256": f.SHA256, "viewable": mimetype.Viewable(f.Mime)}
	if showSession {
		out["session"] = f.UploadSession
	}
	return out
}

// validUploadSession bounds the required client-minted upload-session identity.
func validUploadSession(s string) bool {
	if len(s) < 6 || len(s) > 64 {
		return false
	}
	for _, c := range s {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9',
			c == '-', c == '_', c == '.':
		default:
			return false
		}
	}
	return true
}
