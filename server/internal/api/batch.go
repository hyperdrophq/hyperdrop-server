package api

import (
	"archive/tar"
	"errors"
	"io"
	"log"
	"net/http"

	"hyperdrop/server/internal/auditlog"
	"hyperdrop/server/internal/metadb"
	"hyperdrop/server/internal/sharefs"
	"hyperdrop/server/internal/shareid"
)

// Batched upload: many small files in ONE request, as a tar stream.
//
// The per-file PUT is bandwidth-bound for a big file and latency-bound for a
// small one, and on a distant server latency wins by a mile. Measured against
// a VPS ~0.5 s away, 765k files through a 4-worker pool is ~26 hours of pure
// round-trips no matter how fast the link is. One stream carrying 500 files
// costs one round-trip instead of 500.
//
// Deliberately NOT a replacement for the per-file PUT: a large file still goes
// on its own, because that path is resumable (ranged chunks) and a tar stream
// is not. Resume granularity here is the batch: a client that loses one re-reads
// the share's entries and re-sends only what's missing, which is cheap because
// a batch is bounded.
const (
	// batchMaxFiles bounds entries per request, so one caller can't hold a
	// connection (and a write-lock cadence) indefinitely.
	batchMaxFiles = 2000
	// batchMaxBytes bounds the ORIGINAL (post-decompression) bytes a single
	// batch may carry. Quotas still apply per file as it commits.
	batchMaxBytes = 512 << 20
	// batchMaxEntries bounds every header, directories included, which carry
	// no bytes and commit nothing: room for a folder per file twice over,
	// and an end to a stream of them that would otherwise hold the
	// connection. The reference client sends no directory entries.
	batchMaxEntries = 4 * batchMaxFiles
)

// uploadBatch unpacks a tar stream into the share, committing each entry
// as a single-file PUT would (same staging and commit checks → same
// hashing, slug minting, quota re-check, and for a grantee the same path
// rule), the entries new or pending in the share committed together as a
// run (commitRun). With ?publish=<pid> each entry is staged into that open
// publish instead (uploadBatchStaged). Every room and admission names the
// share's owner.
func (h *handler) uploadBatch(w http.ResponseWriter, r *http.Request) {
	v, a, ok := h.shareForReq(w, r, rightWrite, h.viewCapped)
	if !ok {
		return
	}
	u := a.OwnerUser
	if err := h.copyRefusal(v); err != nil {
		writeRefusal(w, err)
		return
	}
	pid, staged := publishParam(r)
	if staged {
		if err := h.stageableRefusal(v, a.Caller, pid); err != nil {
			writeRefusal(w, err)
			return
		}
	}
	body, cleanup, _, err := decodeBody(w, r)
	if err != nil {
		return // decodeBody has already answered
	}
	defer cleanup()

	meter := newTarMeter(body)
	tr := tar.NewReader(meter)
	if staged {
		h.uploadBatchStaged(w, tr, meter, v, a, pid)
		return
	}
	committed := make([]fileOut, 0, 16)
	// answer records what a grantee's batch committed in the share's
	// history, a failure partway included, then writes the batch's result.
	answer := func(err error) {
		first := ""
		if len(committed) > 0 {
			first = committed[0].Path
		}
		h.noteGranteeFiles(a, v.ID, metadb.ShareEventUpload, len(committed), first)
		writeBatchResult(w, committed, err)
	}
	var total int64
	add := func(f metadb.File, action string) {
		total += f.Size
		committed = append(committed, toFileOut(fileView{File: f}))
		h.auditFile(r, action, v, f)
	}
	// The entries whose paths are new or pending wait in a run and commit
	// together (commitRun): their parts are staged unsynced, and the run's
	// syncs all come before its rows. The run is committed before anything
	// else commits and before the batch answers, so the files committed are
	// always the stream's first ones, up to the first entry refused.
	run := &batchRun{}
	flush := func() error {
		files, err := h.commitRun(v.ID, a, run)
		for _, f := range files {
			add(f, auditlog.ActFileAdded)
		}
		return err
	}
	// stop answers the batch with err, the refusal of the entry after the
	// run, unless the run itself stops first.
	stop := func(err error) {
		if ferr := flush(); ferr != nil {
			err = ferr
		}
		answer(err)
	}
	batch := batchReader{tr: tr, meter: meter}
	for {
		hdr, err := batch.next(relPath, len(committed)+len(run.entries), total+run.bytes)
		if err != nil {
			// A truncated stream (client died mid-batch) lands here too:
			// report what landed so the caller knows what not to resend.
			stop(quotaFor(a, err))
			return
		}
		if hdr == nil {
			break
		}
		// A path the run already holds (or, on a volume that folds case,
		// one folding onto it) is the later entry replacing the earlier:
		// the earlier commits first, and the later is spelled as the share
		// now holds it.
		if run.holds(h.fs, hdr.Name) {
			if err := flush(); err != nil {
				answer(err)
				return
			}
		}
		hdr.Name = h.spelled(v.ID, hdr.Name, "")
		// A batched file takes the source's name rule exactly as a single
		// PUT does: a name the source already serves is refused, and the
		// files before it stay committed.
		if err := h.sourceNameRefusal(v, hdr.Name); err != nil {
			stop(entryRefusal(hdr.Name, quotaFor(a, err)))
			return
		}
		if err := textShareRefusal(v, hdr.Name, false); err != nil {
			stop(entryRefusal(hdr.Name, quotaFor(a, err)))
			return
		}
		if err := h.pathRefusal(a, v.ID, hdr.Name); err != nil {
			stop(entryRefusal(hdr.Name, quotaFor(a, err)))
			return
		}
		held, err := h.db.File(v.ID, hdr.Name)
		if err != nil && !errors.Is(err, metadb.ErrNotFound) {
			stop(entryRefusal(hdr.Name, err))
			return
		}
		replacing := err == nil && !held.Pending
		// An entry replacing a committed file commits on its own, as a
		// single PUT does, its bytes synced before its rename: in a run, a
		// crash would leave its new bytes under the old row's size and hash
		// until the run's rows were written. So does every entry of a text
		// share, whose one file each entry is checked against.
		if v.Text || replacing {
			if err := flush(); err != nil {
				answer(err)
				return
			}
			f, err := h.commitBatchEntry(u, v, a, hdr, tr)
			if err != nil {
				answer(err)
				return
			}
			action := auditlog.ActFileAdded
			if replacing {
				action = auditlog.ActFileReplaced
			}
			add(f, action)
			// v.Files is a snapshot taken before the loop started: a text
			// share holding no file yet would otherwise pass
			// textShareRefusal on every entry, this batch's own earlier
			// commits never being reflected in it. Folding each commit back
			// in is what makes a second, distinct path in the SAME batch
			// refuse against the one this batch already gave the share.
			if v.Text {
				v.Files = []fileView{{File: f}}
			}
			continue
		}
		// The same admission the single-file PUT makes, the run's entries
		// counted as committed; the hold ends once the bytes have landed.
		hold, err := h.admitAhead(u, v.ID, hdr.Name, hdr.Size, run.bytes, len(run.entries))
		if err != nil {
			stop(entryRefusal(hdr.Name, quotaFor(a, err)))
			return
		}
		written, err := h.fs.WriteUnsynced(v.ID, hdr.Name, hold.Reader(io.LimitReader(tarBody{tr}, hdr.Size)))
		hold.Release()
		if err == nil && written.Size != hdr.Size {
			h.fs.DiscardWritten(v.ID, hdr.Name, written)
			stop(refuse(http.StatusBadRequest, "", hdr.Name+": batch entry shorter than its header"))
			return
		}
		if err != nil {
			stop(entryRefusal(hdr.Name, quotaFor(a, err)))
			return
		}
		run.add(h.fs, hdr.Name, written)
	}
	if err := flush(); err != nil {
		answer(err)
		return
	}
	// One line per batch (not per file): low volume, and it's the only way an
	// operator can tell batched uploads from per-file ones in the logs.
	log.Printf("batch: share %s committed %d files, %d bytes", v.ID, len(committed), total)
	answer(nil)
}

// commitBatchEntry commits one batch entry on its own, through the same
// admission, staging and commit the single-file PUT makes, so it is
// indistinguishable from an individually uploaded file: its row declared
// before its first byte, its part synced, renamed and its row written. The
// entry is not resumable: one body, one part, one commit. The error is the
// batch's answer for the entry.
func (h *handler) commitBatchEntry(u metadb.User, v shareView, a shareAccess, hdr *tar.Header, tr *tar.Reader) (metadb.File, error) {
	hold, err := h.admitBytes(u, v.ID, hdr.Name, hdr.Size)
	if err != nil {
		return metadb.File{}, entryRefusal(hdr.Name, quotaFor(a, err))
	}
	// A row this entry declares is this entry's to withdraw if its bytes
	// never land: a stream that dies must leave no entry nothing will ever
	// fill. Its one-shot part goes with it.
	slug, withdraw, err := h.declareOwn(v.ID, hdr.Name, hdr.Size, a.commitRights())
	if err != nil {
		hold.Release()
		return metadb.File{}, entryRefusal(hdr.Name, quotaFor(a, err))
	}
	written, err := h.fs.WriteOwned(v.ID, hdr.Name, hold.Reader(io.LimitReader(tarBody{tr}, hdr.Size)))
	hold.Release()
	if afterEntryWrite != nil {
		afterEntryWrite()
	}
	if err == nil && written.Size != hdr.Size {
		h.fs.DiscardWritten(v.ID, hdr.Name, written)
		withdraw()
		return metadb.File{}, refuse(http.StatusBadRequest, "", hdr.Name+": batch entry shorter than its header")
	}
	if err != nil {
		withdraw()
		return metadb.File{}, entryRefusal(hdr.Name, quotaFor(a, err))
	}
	f, err := h.commitUpload(metadb.CommitInput{ShareID: v.ID, Path: hdr.Name, Rights: a.commitRights()}, written, slug)
	if err != nil {
		// A commit whose sync failed left the file under its pending row,
		// for the retry or the stalled sweep: withdrawing the row would
		// leave a file no row names. A part another upload staged over this
		// entry's is that upload's to commit or discard.
		if !errors.Is(err, sharefs.ErrNotDurable) {
			h.fs.DiscardWritten(v.ID, hdr.Name, written)
			withdraw()
		}
		return metadb.File{}, entryRefusal(hdr.Name, quotaFor(a, err))
	}
	return f, nil
}

// beforeRunCommit and afterRunCommit, when set, run just before and just
// after a run's sharefs.CommitRun: the gaps a test lands another upload in.
var beforeRunCommit, afterRunCommit func()

// afterEntryWrite, when set, runs between a batch entry's write and its
// commit on its own (commitBatchEntry); afterInboxWrite between an inbox
// upload's write and its commit or cleanup.
var afterEntryWrite, afterInboxWrite func()

// batchRun is a batch's entries staged and not yet committed: paths new or
// pending in the share, each part written whole and not yet synced, in the
// stream's order, every path once (by its lock's key).
type batchRun struct {
	entries []sharefs.RunEntry
	keys    map[string]bool
	bytes   int64
}

// runKey is the name rel's path lock goes by in fs: folded on a volume that
// folds case.
func runKey(fs *sharefs.FS, rel string) string {
	if fs.FoldsCase() {
		return shareid.FoldPath(rel)
	}
	return rel
}

// holds reports whether the run holds rel, or a path one lock with it.
func (r *batchRun) holds(fs *sharefs.FS, rel string) bool { return r.keys[runKey(fs, rel)] }

// add appends rel's part, staged as w describes, to the run.
func (r *batchRun) add(fs *sharefs.FS, rel string, w sharefs.Written) {
	if r.keys == nil {
		r.keys = map[string]bool{}
	}
	r.keys[runKey(fs, rel)] = true
	r.entries = append(r.entries, sharefs.RunEntry{Rel: rel, Expect: w.Size, Written: w})
	r.bytes += w.Size
}

// commitRun commits the run's entries into share id and empties the run:
// their pending rows declared in one transaction (metadb.DeclareFiles),
// then their bytes synced and placed and their rows written in segments
// (sharefs.CommitRun, rows through metadb.CommitUploads), a path another
// upload committed meanwhile, as the share spells it now, in a segment of
// its own. It answers the files committed, the run's first ones, and when
// that is not every entry the refusal of the first that did not commit, as
// the batch answers it. Every entry after the committed ones loses the part
// this batch staged and the pending row this run declared, under its path's
// lock, and nothing another upload staged or declared since; a sync that
// fails leaves its segment's files under their pending rows instead.
func (h *handler) commitRun(id string, a shareAccess, run *batchRun) ([]metadb.File, error) {
	entries := run.entries
	*run = batchRun{}
	if len(entries) == 0 {
		return nil, nil
	}
	rights := a.commitRights()
	decl := make([]metadb.Declare, len(entries))
	for i, e := range entries {
		decl[i] = metadb.Declare{Path: e.Rel, Size: e.Expect}
	}
	declared, err := h.db.DeclareFiles(id, decl, rights)
	for _, e := range entries[len(declared):] {
		h.fs.DiscardWritten(id, e.Rel, e.Written)
	}
	ours := map[string]string{} // the slugs of the rows this run inserted, by path
	for i, d := range declared {
		if d.Created {
			ours[entries[i].Rel] = d.Slug
		}
	}
	if beforeRunCommit != nil {
		beforeRunCommit()
	}
	var files []metadb.File
	cs, cerr := h.fs.CommitRun(id, entries[:len(declared)], sharefs.RunHooks{
		Committed: func(es []sharefs.RunEntry) ([]bool, error) {
			held := make([]bool, len(es))
			for i, e := range es {
				f, err := h.db.File(id, h.spelled(id, e.Rel, ""))
				switch {
				case err == nil:
					held[i] = !f.Pending
				case !errors.Is(err, metadb.ErrNotFound):
					return nil, err
				}
			}
			return held, nil
		},
		Record: func(es []sharefs.RunEntry, cs []sharefs.Committed) (int, error) {
			ins := make([]metadb.CommitInput, len(cs))
			for i, c := range cs {
				ins[i] = metadb.CommitInput{ShareID: id, Path: es[i].Rel, Size: c.Size, SHA256: c.SHA256, Mime: c.Mime, Rights: rights}
			}
			written, _, err := h.db.CommitUploads(ins)
			files = append(files, written...)
			return len(written), err
		},
		Drop: func(e sharefs.RunEntry, _ error) {
			// Only a row this run inserted is withdrawn, by its slug: a row
			// declared before it (a manifest's) keeps its slug for the
			// retry, or for the stalled sweep.
			// A committed row whose file a refused commit could not put
			// back is lostFile's, told under the same lock.
			if slug, ok := ours[e.Rel]; ok {
				_ = h.db.RemovePendingSlug(id, slug)
			}
		},
	})
	if afterRunCommit != nil {
		afterRunCommit()
	}
	n := len(cs)
	files = files[:n]
	for i := range files {
		h.prep.forgetFile(id, entries[i].Rel)
	}
	if n == len(entries) {
		return files, nil
	}
	if n < len(declared) {
		err = cerr
	}
	if err == nil {
		err = errors.New("the batch's files were not committed")
	}
	return files, entryRefusal(entries[n].Rel, quotaFor(a, err))
}

// uploadBatchStaged stages each regular entry of tr into publish pid as the
// staged single-file PUT does, under the batch's caps and with a plain
// batch's admission (against the share's owner) and name refusals; no row
// is declared and nothing commits. What each path needs is the commit's to
// decide; a grantee's entry the path rule already refuses is refused before
// its bytes. The answer lists every staged entry with "staged":true.
func (h *handler) uploadBatchStaged(w http.ResponseWriter, tr *tar.Reader, meter *tarMeter, v shareView, a shareAccess, pid string) {
	stagedFiles := make([]stagedOut, 0, 16)
	var total int64
	batch := batchReader{tr: tr, meter: meter}
	for {
		hdr, err := batch.next(relPath, len(stagedFiles), total)
		if err != nil {
			writeBatchResult(w, stagedFiles, err)
			return
		}
		if hdr == nil {
			break
		}
		name := hdr.Name
		if err := h.sourceNameRefusal(v, name); err != nil {
			writeBatchResult(w, stagedFiles, entryRefusal(name, quotaFor(a, err)))
			return
		}
		if a.pathDecides() {
			if err := h.pathRefusal(a, v.ID, h.spelled(v.ID, name, "")); err != nil {
				writeBatchResult(w, stagedFiles, entryRefusal(name, err))
				return
			}
		}
		hold, err := h.admitStaged(a.OwnerUser, v.ID, pid, name, hdr.Size)
		if err != nil {
			writeBatchResult(w, stagedFiles, entryRefusal(name, quotaFor(a, err)))
			return
		}
		// A body shorter than its header is refused, and its part
		// removed, inside WriteStaged while the path's lock is held.
		s, err := h.fs.WriteStaged(v.ID, pid, name, hold.Reader(io.LimitReader(tarBody{tr}, hdr.Size)), hdr.Size)
		hold.Release()
		if errors.Is(err, sharefs.ErrShortBody) {
			writeBatchResult(w, stagedFiles, refuse(http.StatusBadRequest, "",
				name+": batch entry shorter than its header"))
			return
		}
		if err != nil {
			writeBatchResult(w, stagedFiles, entryRefusal(name, quotaFor(a, h.stagedRefusal(v.ID, pid, err))))
			return
		}
		total += s.Size
		stagedFiles = append(stagedFiles, toStagedOut(s))
	}
	log.Printf("batch: share %s staged %d files, %d bytes", v.ID, len(stagedFiles), total)
	writeBatchResult(w, stagedFiles, nil)
}

// batchReader walks a batch's tar stream up to the point an entry is the
// loop's to admit.
type batchReader struct {
	tr      *tar.Reader
	meter   *tarMeter
	entries int
}

// next returns the batch's next regular file with hdr.Name passed through
// spell, skipping directory entries, or a nil header at the end of the stream.
// It refuses, in this order, a broken stream, oversized meta headers, too many
// entries, an entry of another type, a path too deep, and then a file past the
// caps given files already taken and their total bytes.
func (b *batchReader) next(spell func(string) string, files int, total int64) (*tar.Header, error) {
	for {
		hdr, err := b.tr.Next()
		if errors.Is(err, io.EOF) {
			return nil, nil
		}
		if err != nil {
			return nil, b.meter.nextRefusal(err)
		}
		b.entries++
		b.meter.entry(hdr)
		if err := b.meter.metaRefusal(); err != nil {
			return nil, err
		}
		if b.entries > batchMaxEntries {
			return nil, refuse(http.StatusRequestEntityTooLarge, "",
				"batch holds more than the limit of entries")
		}
		if hdr.Typeflag == tar.TypeDir {
			continue // directories are implied by the file paths
		}
		if hdr.Typeflag != tar.TypeReg {
			return nil, refuse(http.StatusBadRequest, "",
				"batch may only contain regular files (got type "+string(rune(hdr.Typeflag))+" for "+hdr.Name+")")
		}
		hdr.Name = spell(hdr.Name)
		if tooDeep(hdr.Name) {
			return nil, entryRefusal(hdr.Name, errPathTooDeep)
		}
		if files >= batchMaxFiles {
			return nil, refuse(http.StatusRequestEntityTooLarge, "",
				"batch holds more than the limit of files")
		}
		if total+hdr.Size > batchMaxBytes {
			return nil, refuse(http.StatusRequestEntityTooLarge, "",
				"batch exceeds the per-request byte limit")
		}
		return hdr, nil
	}
}

// tarRefusal is a broken batch stream's refusal: the request body's own
// failure as it is (408 body-incomplete or 400 bad-body), and a tar stream
// that breaks inside a body that arrived whole as 400 bad-body.
func tarRefusal(err error) error {
	var r *refusal
	if errors.As(err, &r) {
		return r
	}
	return errBadBody("the batch's tar stream ends early: " + err.Error())
}

// tarBody reads one batch entry's bytes, answering a stream that breaks
// inside the entry as tarRefusal does.
type tarBody struct{ r io.Reader }

func (t tarBody) Read(p []byte) (int, error) {
	n, err := t.r.Read(p)
	if err != nil && err != io.EOF {
		err = tarRefusal(err)
	}
	return n, err
}

// writeBatchResult always reports the files that DID commit (or, into a
// publish, that were staged), because a partial batch must not look like
// nothing happened, or a retry would re-send everything. A nil err is the
// 200 of a batch that landed whole; otherwise err's status, and its code
// when it has one, the same code the single-file route sends.
func writeBatchResult[F fileOut | stagedOut](w http.ResponseWriter, files []F, err error) {
	out := map[string]any{"files": files, "committed": len(files)}
	status := http.StatusOK
	if err != nil {
		r := refusalOf(err)
		status, out["error"] = r.status, r.msg
		if r.code != "" {
			out["code"] = r.code
		}
	}
	writeJSON(w, status, out)
}

// entryRefusal is err as the refusal of one named batch entry: the same
// status and code, the message prefixed with the entry's name.
func entryRefusal(name string, err error) error {
	r := refusalOf(err)
	return refuse(r.status, r.code, name+": "+r.msg)
}
