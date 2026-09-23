// The /api/restore/* routes: the destination half of backup-and-restore
// (docs/api.md). They mirror the migrate import's mechanics (verbatim record
// PUT preserving IDs and slugs, resumable content PUT, missing-hash set
// difference) behind ORDINARY bearer auth on a WORKING server: per-account,
// non-destructive, quota-enforced, with the sweepers left running.
package api

import (
	"archive/tar"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"path"
	"strconv"
	"strings"
	"time"

	"hyperdrop/server/internal/dropfs"
	"hyperdrop/server/internal/dropid"
	"hyperdrop/server/internal/linked"
	"hyperdrop/server/internal/metadb"
)

// restoreBodyLimit caps the JSON bodies (drop records, hash lists). Content
// bodies are streamed and not subject to it.
const restoreBodyLimit = 32 << 20

// restorePreflight answers whether an archive could land at all BEFORE its
// gigabytes upload: schema, drop ceiling and quota headroom in one round
// trip. Advisory; the content and record routes stay authoritative.
func (h *handler) restorePreflight(w http.ResponseWriter, r *http.Request) {
	u := reqUser(r)
	var in struct {
		Schema     int   `json:"schema"`
		Drops      int64 `json:"drops"`
		TotalBytes int64 `json:"totalBytes"`
	}
	if !decodeJSONBody(w, r, restoreBodyLimit, &in) {
		return
	}
	// The record format is versioned by the data schema, exactly as the
	// migrate handshake versions it: no cross-schema reading, ever.
	if in.Schema != metadb.SchemaVersion {
		writeErrorCode(w, http.StatusConflict, "schema-mismatch",
			"this server stores schema "+strconv.Itoa(metadb.SchemaVersion)+
				", the backup carries schema "+strconv.Itoa(in.Schema))
		return
	}
	// No capacity check here: only the record route knows whether an id adds
	// a drop or overwrites one, and an idempotent re-run adds none.
	// totalBytes is the bytes the caller is ABOUT TO UPLOAD (their missing
	// set), so a re-run whose content all landed asks about zero.
	if err := h.restoreAdmission(u, in.TotalBytes); err != nil {
		writeDBError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// restoreAdmission refuses restore bytes an account has no room for:
// committed usage plus already-staged bytes plus addBytes must fit the quota,
// and the disk's system reserve must hold. Staging is how a restore holds
// bytes before any drop record exists, so without this an account could fill
// the disk through staging alone (the guest-containment rule).
func (h *handler) restoreAdmission(u metadb.User, addBytes int64) error {
	if addBytes <= 0 {
		return nil
	}
	staged := h.fs.IncomingBytes(dropfs.KindRestore, u.Username)
	if u.QuotaBytes > 0 {
		usage, err := h.db.Usage(u.Username)
		if err != nil {
			return err
		}
		if usage.Bytes+staged+addBytes > u.QuotaBytes {
			left := max(u.QuotaBytes-usage.Bytes-staged, 0)
			return fmt.Errorf("%w: %s of your %s quota is left and this restore needs %s",
				metadb.ErrQuota, byteText(left), byteText(u.QuotaBytes), byteText(addBytes))
		}
	}
	space, err := h.fs.Space()
	if err != nil {
		return nil // an unreadable disk is not evidence the restore cannot land
	}
	// Twice the bytes, because they land twice: content is staged under
	// this transfer's own directory and COPIED into each drop that names
	// it, and the staged copy stays until the age sweep reclaims it (another
	// path, or another re-run, may name the same hash). Both halves have to
	// fit at once.
	need := 2 * addBytes
	if usable := space.Free - space.Reserve; need > usable {
		return fmt.Errorf("%w: it has %s usable and this restore needs %s, the bytes staged and the copy of them the drop keeps",
			dropfs.ErrNoSpace, byteText(max(usable, 0)), byteText(need))
	}
	return nil
}

// restoreCapacity refuses a record the account has no room for: the bytes
// the record names, crediting whatever the id it replaces already holds for
// this owner, against the quota.
//
// The staged content was admitted as it arrived, but a record can name
// content this account already holds and upload nothing at all, so the row
// is where the quota is finally enforced. Migration enforces none: it
// reproduces a volume that was already within its own limit, and it carries
// the account that limit belongs to.
func (h *handler) restoreCapacity(u metadb.User, rec, prev metadb.DropRecord) error {
	var size int64
	for _, f := range rec.Files {
		size += f.Size
	}
	if u.QuotaBytes <= 0 {
		return nil
	}
	// Overwrite credit: re-restoring the same record must not be charged
	// twice, or a converged re-run fails on an account that exactly fits.
	var held int64
	if prev.Owner == u.Username {
		for _, f := range prev.Files {
			held += f.Size
		}
	}
	usage, err := h.db.Usage(u.Username)
	if err != nil {
		return err
	}
	if usage.Bytes-held+size > u.QuotaBytes {
		left := max(u.QuotaBytes-usage.Bytes+held, 0)
		return fmt.Errorf("%w: %s of your %s quota is left and this drop needs %s",
			metadb.ErrQuota, byteText(left), byteText(u.QuotaBytes), byteText(size))
	}
	return nil
}

// restoreBlobsMissing reports which of the archive's content this server
// still needs: the set difference that makes a re-run a cheap delta.
// Discloses nothing the encoded-result commit does not already.
func (h *handler) restoreBlobsMissing(w http.ResponseWriter, r *http.Request) {
	u := reqUser(r)
	var in struct {
		Hashes []string `json:"hashes"`
	}
	if !decodeJSONBody(w, r, restoreBodyLimit, &in) {
		return
	}
	missing, err := missingHashes(h.db, h.fs, dropfs.KindRestore, u.Username, in.Hashes)
	if err != nil {
		writeDBError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"missing": missing})
}

func (h *handler) restorePutBlob(w http.ResponseWriter, r *http.Request) {
	u := reqUser(r)
	hash := r.PathValue("hash")
	offset, ok := headerInt(w, r, "Upload-Offset")
	if !ok {
		return
	}
	total, ok := headerInt(w, r, "Upload-Total")
	if !ok {
		return
	}
	// Admission BEFORE the bytes: staging holds data no drop record owns
	// yet, so without this an account could fill the disk through staging.
	add := total - h.fs.IncomingOffset(dropfs.KindRestore, u.Username, hash)
	if err := h.restoreAdmission(u, add); err != nil {
		writeDBError(w, err)
		return
	}
	body, cleanup, _, err := decodeBody(w, r)
	if err != nil {
		return // decodeBody already wrote the response
	}
	defer cleanup()

	writeStagedResult(w, h.fs, dropfs.KindRestore, u.Username, hash, body, offset, total)
}

// writeStagedResult stages one hash's bytes and answers the resumable PUT the
// restore and the migration import both speak: 201 once the content is
// complete and verified, 202 with the offset while it is not.
func writeStagedResult(w http.ResponseWriter, fs *dropfs.FS, kind, owner, hash string,
	body io.Reader, offset, total int64) {
	switch done, err := fs.StageIncoming(kind, owner, hash, body, offset, total); {
	case err == nil && done:
		writeJSON(w, http.StatusCreated, map[string]any{"hash": hash, "complete": true})
	case err == nil:
		writeJSON(w, http.StatusAccepted, map[string]any{
			"hash": hash, "complete": false, "offset": fs.IncomingOffset(kind, owner, hash)})
	case errors.Is(err, dropfs.ErrIncomingOffset):
		// Report the offset this server actually has, so the client re-syncs
		// in one round trip instead of guessing.
		writeJSON(w, http.StatusConflict, map[string]any{
			"error": err.Error(), "code": "offset",
			"offset": fs.IncomingOffset(kind, owner, hash)})
	case errors.Is(err, dropfs.ErrIncomingCorrupt):
		writeErrorCode(w, http.StatusBadRequest, "corrupt", err.Error())
	default:
		writeDBError(w, err)
	}
}

func (h *handler) restorePutDrop(w http.ResponseWriter, r *http.Request) {
	u := reqUser(r)
	var rec metadb.DropRecord
	if !decodeJSONBody(w, r, restoreBodyLimit, &rec) {
		return
	}
	if rec.ID != r.PathValue("id") || !dropid.ValidID(rec.ID) {
		writeError(w, http.StatusBadRequest, "drop id in the body does not match the path")
		return
	}
	// A restore creates the CALLER's drops, whatever account name the archive
	// was taken under.
	rec.Owner = u.Username
	if !h.restoreSources(w, u, &rec) {
		return
	}
	// A record that expired since the backup was taken would be sweep food
	// the moment it landed; refusing names the reason instead.
	if rec.ExpiresAt != nil && !rec.ExpiresAt.After(time.Now()) {
		writeErrorCode(w, http.StatusConflict, "expired",
			"this drop's expiry has passed since the backup was taken")
		return
	}
	// An id another account already holds is refused rather than taken over:
	// a restore is non-destructive on a live multi-user server. An id
	// nothing holds is the ordinary case; anything else is this server
	// failing to answer, not the caller.
	switch d, err := h.db.DropCapped(rec.ID, 1); {
	case err == nil && d.Owner != u.Username:
		writeErrorCode(w, http.StatusConflict, "owned-elsewhere",
			"a different account already holds this drop id on this server")
		return
	case err != nil && !errors.Is(err, metadb.ErrNotFound):
		writeDBError(w, err)
		return
	}
	admit := func(prev metadb.DropRecord) error { return h.restoreCapacity(u, rec, prev) }
	importRecord(h.db, h.fs, w, dropfs.KindRestore, u.Username, rec, admit, func() {
		v, err := h.view(rec.ID)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusCreated, h.resolvedRow(v))
	})
}

// restoreSources applies create's path rules to every linked source a
// restored record names and settles each source's revoke on the server's
// terms, writing any refusal itself. A malformed or hidden source, or one no
// server root lists, is refused exactly as create refuses it. A source the
// restoring account's allowlist does not grant is not refused, so a backup
// taken before the allowlist narrowed still comes back, but it lands
// revoked whatever the record says: it keeps the record's revoke moment when
// it carries one, and takes this one otherwise. A granted source keeps the
// revoke the record carries, or none.
func (h *handler) restoreSources(w http.ResponseWriter, u metadb.User, rec *metadb.DropRecord) bool {
	now := time.Now().UTC()
	for i := range rec.Sources {
		src := &rec.Sources[i]
		if status, code, msg := h.sourcePathRefusal(src.Path); status != 0 {
			writeErrorCode(w, status, code, msg)
			return false
		}
		if src.RevokedAt == nil && !linked.Granted(u.IsAdmin(), u.SourceRoots, src.Path) {
			src.RevokedAt = &now
		}
	}
	return true
}

// importRecord lands one record and the files it names, then calls done.
//
// Where every file's bytes will come from is settled BEFORE any row is
// written, for two reasons. A record whose content is not here yet must
// leave the server exactly as it found it, so the client uploads what the
// refusal names and calls again. And a record REPLACING one of the same id
// takes its predecessor's rows away, so a hash only that drop held has to be
// located while those rows still stand.
//
// Rows go in first, each file follows, and the paths the previous record
// named and this one does not are removed: bytes no row points at are bytes
// no quota counts.
//
// admit is the caller's last refusal before anything is written, handed the
// record this one replaces (the zero value for an id nothing holds); nil
// admits everything.
func importRecord(db *metadb.DB, fs *dropfs.FS, w http.ResponseWriter, kind, owner string,
	rec metadb.DropRecord, admit func(prev metadb.DropRecord) error, done func()) {
	prev, err := db.Export(rec.ID)
	if err != nil && !errors.Is(err, metadb.ErrNotFound) {
		writeDBError(w, err)
		return
	}
	if admit != nil {
		if err := admit(prev); err != nil {
			writeDBError(w, err)
			return
		}
	}
	plan, err := planContent(db, fs, kind, owner, rec)
	if err != nil {
		writeDBError(w, err)
		return
	}
	if len(plan.missing) > 0 {
		// Naming the hashes lets the client fix it in one round trip.
		writeJSON(w, http.StatusConflict, map[string]any{
			"error": strconv.Itoa(len(plan.missing)) + " file(s) not yet uploaded",
			"code":  "missing-blobs", "missing": plan.missing})
		return
	}
	stale := stalePaths(prev, rec)
	if err := db.Import(rec); err != nil {
		// Only the anonymous path can mean this: a restore forces the owner
		// to the caller, who exists by definition.
		if errors.Is(err, metadb.ErrConflict) && owner == "" {
			writeErrorCode(w, http.StatusConflict, "unknown-owner", err.Error())
			return
		}
		writeDBError(w, err)
		return
	}
	if err := adoptRecord(fs, kind, owner, rec, plan); err != nil {
		writeDBError(w, err)
		return
	}
	for _, rel := range stale {
		if err := fs.RemoveFile(rec.ID, rel); err != nil {
			log.Printf("import %s: removing %s: %v", rec.ID, rel, err)
		}
	}
	done()
}

// stalePaths names the stored files the record being replaced holds and the
// incoming one does not: an id being replaced keeps its directory, and the
// paths the new record drops would otherwise stay there forever.
func stalePaths(prev, rec metadb.DropRecord) []string {
	keep := make(map[string]bool, len(rec.Files))
	for _, f := range rec.Files {
		keep[f.Path] = true
	}
	var out []string
	for _, f := range prev.Files {
		if !keep[f.Path] {
			out = append(out, f.Path)
		}
	}
	return out
}

// contentPlan says, per hash, where the bytes for it come from: this
// transfer's staging, or a file some row points at right now.
type contentPlan struct {
	missing []string
	staged  map[string]bool
	copyOf  map[string]fileLoc
}

// fileLoc is one stored file the rows name.
type fileLoc struct{ dropID, rel string }

// planContent settles a record's content before its rows are written; see
// importRecord for why the order matters. A hash held nowhere lands in
// missing, deduplicated and in first-appearance order so the upload sequence
// is stable across retries.
//
// An empty owner accepts any account's copy, which is what a migration
// rebuilding a whole volume needs; a restore names the account, because one
// account's bytes are not evidence for another's.
func planContent(db *metadb.DB, fs *dropfs.FS, kind, owner string,
	rec metadb.DropRecord) (contentPlan, error) {
	plan := contentPlan{staged: map[string]bool{}, copyOf: map[string]fileLoc{}}
	seen := map[string]bool{}
	for _, f := range rec.Files {
		if f.SHA256 == "" || seen[f.SHA256] {
			continue
		}
		seen[f.SHA256] = true
		if fs.HasIncoming(kind, owner, f.SHA256) {
			plan.staged[f.SHA256] = true
			continue
		}
		loc, held, err := heldLocation(db, fs, owner, f.SHA256)
		if err != nil {
			return contentPlan{}, err
		}
		if !held {
			plan.missing = append(plan.missing, f.SHA256)
			continue
		}
		plan.copyOf[f.SHA256] = loc
	}
	return plan, nil
}

// heldLocation names a stored file whose bytes are HERE for hash, or false
// when the rows name none: a row can outlive the file it names (a drop
// whose bytes were lost, a directory removed under the server), and a plan
// that trusts such a row writes rows for content nothing can serve and
// leaves the client no way to send it. The second ask skips the drop the
// first named, so one broken row cannot hide a good copy beside it.
func heldLocation(db *metadb.DB, fs *dropfs.FS, owner, hash string) (fileLoc, bool, error) {
	except := ""
	for range 2 {
		dropID, rel, err := db.HashLocation(owner, hash, except)
		if errors.Is(err, metadb.ErrNotFound) {
			return fileLoc{}, false, nil
		}
		if err != nil {
			return fileLoc{}, false, err
		}
		if _, err := fs.Stat(dropID, rel); err == nil {
			return fileLoc{dropID: dropID, rel: rel}, true, nil
		}
		except = dropID
	}
	return fileLoc{}, false, nil
}

// missingHashes answers the probe route: which of the offered hashes this
// server can neither read from a committed file nor find staged for this
// transfer, deduplicated and in first-appearance order.
func missingHashes(db *metadb.DB, fs *dropfs.FS, kind, owner string, hashes []string) ([]string, error) {
	var offered []string
	seen := map[string]bool{}
	for _, hash := range hashes {
		if !seen[hash] {
			seen[hash] = true
			offered = append(offered, hash)
		}
	}
	if len(offered) == 0 {
		return nil, nil
	}
	var absent []string
	if owner != "" {
		gone, err := db.MissingHashes(owner, offered)
		if err != nil {
			return nil, err
		}
		rowless := make(map[string]bool, len(gone))
		for _, hash := range gone {
			rowless[hash] = true
		}
		// A hash the rows report is only here if one of the files those
		// rows name still has its bytes: the probe answers what the client
		// must send, so a location that cannot be read is a hash to ask for.
		for _, hash := range offered {
			if rowless[hash] {
				absent = append(absent, hash)
				continue
			}
			_, held, err := heldLocation(db, fs, owner, hash)
			if err != nil {
				return nil, err
			}
			if !held {
				absent = append(absent, hash)
			}
		}
	} else {
		for _, hash := range offered {
			_, held, err := heldLocation(db, fs, "", hash)
			if err != nil {
				return nil, err
			}
			if !held {
				absent = append(absent, hash)
			}
		}
	}
	var missing []string
	for _, hash := range absent {
		if !fs.HasIncoming(kind, owner, hash) {
			missing = append(missing, hash)
		}
	}
	return missing, nil
}

// adoptRecord gives every file of an imported record its bytes: the staged
// content when this transfer carried it, otherwise a copy of the file the
// plan located. The staged copy STAYS, because another path of this record
// or of the next one may name the same hash.
func adoptRecord(fs *dropfs.FS, kind, owner string, rec metadb.DropRecord, plan contentPlan) error {
	for _, f := range rec.Files {
		if f.SHA256 == "" {
			continue
		}
		if plan.staged[f.SHA256] {
			if _, err := fs.Adopt(kind, owner, f.SHA256, rec.ID, f.Path); err != nil {
				return err
			}
			continue
		}
		from, ok := plan.copyOf[f.SHA256]
		if !ok {
			return fmt.Errorf("%w: no content for %s", metadb.ErrNotFound, f.Path)
		}
		if from.dropID == rec.ID && from.rel == f.Path {
			continue // the row names the file that already holds it
		}
		if _, err := fs.CopyFile(from.dropID, from.rel, rec.ID, f.Path); err != nil {
			return err
		}
	}
	return nil
}

// restorePutSidecars puts back one drop's gallery tiles. Body is a tar of
// `thumbs/<slug>.jpg` entries.
//
// A separate route from the drop record rather than a field on it, for the
// reason the tiles are separate in the first place: they are bytes, not
// metadata, and a 2,000-photo gallery's tiles are 80 MB that has no business
// inside a JSON record. One tar per drop keeps it to one request, one meta
// read and one notification.
//
// The drop must already exist: this runs after PUT /api/restore/drops/{id}.
func (h *handler) restorePutSidecars(w http.ResponseWriter, r *http.Request) {
	v, _, ok := h.ownedDropMeta(w, r)
	if !ok {
		return
	}
	readSidecarTar(h.fs, w, r, v.ID, func(slug string) bool { return h.dropHoldsSlug(v, slug) },
		func(hdr *tar.Header) string { return thumbSidecarSlug(hdr.Name) })
}

// thumbSidecarSlug answers the slug an archive entry names, or "" when the
// name is not one tile's, which is the whole of what a restore or a
// migration accepts here.
func thumbSidecarSlug(name string) string {
	slug := strings.TrimSuffix(path.Base(name), ".jpg")
	if name != dropfs.ThumbSidecarName(slug) {
		return ""
	}
	return slug
}
