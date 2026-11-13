package api

import (
	"errors"
	"fmt"
	"hyperdrop/server/internal/linked"
	"hyperdrop/server/internal/metadb"
	"hyperdrop/server/internal/shareid"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// Manifest bounds for share creation. maxManifestFiles is how many entries
// one create request may declare, and createBodyLimit is the budget it is
// sized against: an entry costs about 90 bytes on the wire, so 10,000 of
// them is under a megabyte and the 4 MB body holds a full manifest with
// room for the rest of the request. Past that count a create stops
// describing a share anybody is going to watch land.
const (
	maxManifestFiles = 10000
	createBodyLimit  = 4 << 20
)

// kindInbox is the ?kind= value that scopes a listing to inboxes.
const kindInbox = "receive"

// Bounds for a STREAM share's manifest, which is the whole share: every file
// the relay will ever serve is described in the create (or addFiles) request,
// with mime and mtime beside path and size, and nothing arrives later. The
// stored caps above size an OPTIONAL early-links manifest a client skips for
// a big folder; a stream client cannot skip it, and an ordinary project
// folder (node_modules, .git) runs to tens of thousands of files. What bounds
// a stream manifest is the registry's memory (about 250 B an entry for the
// life of the relay, so ~25 MB at the cap, times the per-owner share cap) and
// the listing page rendered from it (about 330 B a row); the byte bound
// leaves room for the long paths a dependency tree has.
const (
	liveShareManifestMaxFiles = 100000
	liveShareBodyLimit        = 64 << 20
)

func (h *handler) createShare(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name   string `json:"name"`
		Folder bool   `json:"folder"`
		// Entry: the relpath /share/{id} opens instead of the listing. Set at
		// creation, when the manifest's files are all still pending, so it
		// is validated as a path and resolved against the files at serve
		// time.
		Entry            string `json:"entry"`
		Password         string `json:"password"`
		ExpiresInSeconds int64  `json:"expiresInSeconds"`
		// ReserveBytes: the client's total upload size, admission-checked
		// against free space minus other uploads' live reservations, so two
		// clients can't both start into space that fits only one.
		ReserveBytes int64 `json:"reserveBytes"`
		// Files: optional manifest. Each entry becomes a pending file row
		// with a pre-minted slug, so links exist before the upload starts.
		Files []struct {
			Path string `json:"path"`
			Size int64  `json:"size"`
		} `json:"files"`
		// Media creates a GALLERY: /share/{id} renders the pictures instead
		// of the file listing. Declared here and nowhere else, because the
		// client acts on it before the first byte is uploaded.
		Media bool `json:"media"`
		// Listing forces the file listing on a share of ONE file, which
		// /share/{id} otherwise redirects straight to.
		Listing bool `json:"listing"`
		// Inbox creates an INBOX: a container strangers fill through the
		// public /receive/{id} page. Note is the page's message; the caps bound
		// what the request accepts in total (defaults when 0).
		Inbox bool `json:"receive"`
		// Text creates a TEXT share: one text file, opened as that file.
		Text     bool   `json:"text"`
		Note     string `json:"note"`
		MaxBytes int64  `json:"maxBytes"`
		MaxFiles int    `json:"maxFiles"`
		// Source creates a LINKED share of a folder or file already on the
		// server's disk: no manifest, no receive flag and no reservation,
		// because there is nothing to upload.
		Source string `json:"source"`
		// Sources makes ONE linked share of several picks at once; each
		// lists under its own name. Exclusive with Source.
		Sources []string `json:"sources"`
	}
	// A LimitReader would truncate an oversized manifest into invalid JSON and
	// report it as a syntax error, which is exactly how a 765k-file folder
	// share fails to explain itself. MaxBytesReader makes the size the error.
	if body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, createBodyLimit)); err != nil {
		writeErrorCode(w, http.StatusRequestEntityTooLarge, "body-too-large",
			fmt.Sprintf("share request too large (limit %d bytes): send at most %d files in the manifest",
				createBodyLimit, maxManifestFiles))
		return
	} else if len(body) > 0 {
		if err := decodeRequest(body, &req); err != nil {
			writeError(w, http.StatusBadRequest, badJSONMessage(err))
			return
		}
	}
	req.Entry = relPath(req.Entry)
	for i := range req.Files {
		req.Files[i].Path = relPath(req.Files[i].Path)
	}
	if len(req.Files) > maxManifestFiles {
		writeErrorCode(w, http.StatusRequestEntityTooLarge, "manifest-too-big",
			fmt.Sprintf("manifest has %d files, the limit is %d: create the share without a manifest and upload into it",
				len(req.Files), maxManifestFiles))
		return
	}
	for _, f := range req.Files {
		if tooDeep(f.Path) {
			writeRefusal(w, errPathTooDeep)
			return
		}
	}
	if req.Entry != "" && !shareid.ValidRelPath(req.Entry) {
		writeError(w, http.StatusBadRequest, "entry must be a relative path inside the share")
		return
	}
	// A name is optional at creation (a client may simply not send one), but
	// one that arrives must be usable: the same rule the rename path applies.
	if req.Name != "" {
		clean, err := cleanShareName(req.Name)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		req.Name = clean
	}
	// A gallery is a published page, and both of these answer the same
	// question it does: an inbox is never served publicly at all, and
	// an entry names some other page as the landing one.
	if err := (linkOpens{Listing: req.Listing, Entry: req.Entry != "",
		Gallery: req.Media, Inbox: req.Inbox, Text: req.Text}).refuse(); err != nil {
		writeRefusal(w, err)
		return
	}
	if req.Source != "" && len(req.Sources) > 0 {
		writeErrorCode(w, http.StatusBadRequest, "bad-source", "give source or sources, not both")
		return
	}
	sources := req.Sources
	if req.Source != "" {
		sources = []string{req.Source}
	}
	if len(sources) > 0 {
		if req.Inbox {
			writeErrorCode(w, http.StatusBadRequest, "source-exclusive",
				"an inbox takes no sources")
			return
		}
		anyDir, err := h.sourceListRefusal(reqUser(r), sources)
		if err != nil {
			writeRefusal(w, err)
			return
		}
		// A share of several sources, or of a source beside uploads, is a
		// folder: it lists more than one thing.
		req.Folder = req.Folder || anyDir || len(sources) > 1 || len(req.Files) > 0
		specs := make([]linked.SourceSpec, 0, len(sources))
		for _, src := range sources {
			specs = append(specs, linked.SourceSpec{Path: src})
		}
		for _, f := range req.Files {
			if err := h.sourceSpecNameRefusal(specs, f.Path); err != nil {
				writeRefusal(w, err)
				return
			}
		}
	}
	if req.Inbox {
		// A request carries none of a share's publish-side machinery: no
		// manifest (nothing is known up front), no entry page (its content
		// is never served publicly), no expiry (close is the off switch),
		// and no reservation (the owner is not about to upload).
		if len(req.Files) > 0 || req.Entry != "" || req.ExpiresInSeconds != 0 || req.ReserveBytes != 0 {
			writeError(w, http.StatusBadRequest, "an inbox takes no manifest, entry, expiry or reservation")
			return
		}
		// The name titles the upload page, so unlike a share there is no
		// filename to fall back on.
		if req.Name == "" {
			writeError(w, http.StatusBadRequest, "an inbox needs a name")
			return
		}
		req.Note = strings.TrimSpace(req.Note)
		if err := inboxNoteRefusal(req.Note); err != nil {
			writeRefusal(w, err)
			return
		}
		// The caps are opt-in: 0 stays 0 (unlimited), the owner's quota
		// being the standing bound. A file cap above the server's bound is
		// stored as that bound, the most any inbox takes.
		if req.MaxBytes < 0 || req.MaxFiles < 0 {
			writeError(w, http.StatusBadRequest, "negative cap")
			return
		}
		req.MaxFiles = min(req.MaxFiles, metadb.InboxMaxFiles)
	} else if req.Note != "" || req.MaxBytes != 0 || req.MaxFiles != 0 {
		writeError(w, http.StatusBadRequest, "note and caps apply to Receive Inboxes only")
		return
	}
	u := reqUser(r)
	// Quotas cap how much a guest can STORE; this caps how fast they can
	// create.
	if !h.allowCreate(w, u) {
		return
	}
	opts := metadb.CreateOptions{Name: req.Name, Owner: u.Username, Folder: req.Folder,
		Entry:   req.Entry,
		Media:   req.Media,
		Listing: req.Listing,
		Inbox:   req.Inbox, Text: req.Text, Note: req.Note,
		MaxBytes: req.MaxBytes, MaxFiles: req.MaxFiles,
		Sources: sources}
	for _, f := range req.Files {
		opts.Files = append(opts.Files, metadb.PendingFile{Path: f.Path, Size: f.Size})
	}
	hash, ok := hashPassword(w, req.Password)
	if !ok {
		return
	}
	opts.PasswordHash = hash
	if req.Password != "" {
		plain := req.Password
		opts.SealPassword = func(id string) ([]byte, error) { return h.sealPassword(id, hash, plain) }
	}
	opts.ExpiresAt = expiryAt(time.Now(), req.ExpiresInSeconds)
	d, err := h.db.CreateShare(opts)
	if err != nil {
		writeRefusal(w, err)
		return
	}
	// The sources were admitted against the allowlist this request carried;
	// asked again now the share exists, a narrowing that committed in
	// between refuses the create as the admission would have (ungranted).
	if lost, err := h.ungranted(u.Username, sources); err != nil || len(lost) > 0 {
		_ = h.db.DeleteShare(d.ID)
		if err == nil {
			err = refuse(http.StatusForbidden, "source-forbidden", "this account may not share from "+lost[0])
		}
		writeRefusal(w, err)
		return
	}
	v := h.viewFrom(d)
	if d.Linked() {
		// The create response carries the first walk of the source, the
		// same as any later read: a client that lists what it just made
		// must see the files without a second round trip. A share the
		// server just created but cannot read back is an error: a later
		// GET would 500 the same way.
		if v.SourceMissing {
			_ = h.db.DeleteShare(d.ID)
			writeError(w, http.StatusInternalServerError, "source is unreadable")
			return
		}
		// linkOpens.refuse only checks the exclusivity of Entry/Listing/
		// Gallery/Inbox; a linked share's files are only known after this walk,
		// so gallery playability is gated here instead, exactly as PATCH
		// gates it against an ordinary share's already-uploaded files.
		if req.Media {
			if err := galleryRefusal(v); err != nil {
				_ = h.db.DeleteShare(d.ID)
				writeRefusal(w, err)
				return
			}
		}
	}
	if req.ReserveBytes > 0 {
		err := h.ownerRoom(u, d.ID, "", req.ReserveBytes)
		if err == nil {
			err = h.fs.Reserve(d.ID, u.Username, req.ReserveBytes)
		}
		if err != nil {
			_ = h.db.DeleteShare(d.ID)
			switch {
			case errors.Is(err, metadb.ErrQuota):
				writeErrorCode(w, http.StatusInsufficientStorage, "quota", err.Error())
			default:
				// The one upload failure a server OWNER can act on, so it
				// carries a code the app can name a remedy for.
				writeErrorCode(w, http.StatusInsufficientStorage, "no-space",
					spaceMessage(err, u.IsAdmin()))
			}
			return
		}
	}
	writeJSON(w, http.StatusCreated, h.resolvedRow(v))
}

// getShare returns one share by ID, the single-share read the client uses
// after a replace/edit, so it doesn't fetch the whole listing for one entry.
// It is the one route that answers `password`, to the owner's bearer only
// (ownedShare refuses anyone else, an admin included) and under no-store; a
// copy that does not open leaves it out and the share reads as set.
func (h *handler) getShare(w http.ResponseWriter, r *http.Request) {
	v, _, ok := h.ownedShare(w, r)
	if !ok {
		return
	}
	out := h.resolvedRow(v)
	if pw := h.readablePassword(v.Share); pw != "" {
		out.Password = pw
		w.Header().Set("Cache-Control", "no-store")
	}
	writeJSON(w, http.StatusOK, out)
}

// Listing page bounds: an absent/invalid limit gets metadb.DefaultListLimit;
// nothing can ask for more than metadb.MaxListLimit rows in one response.
// Clients page with offset until they have total.
//
// File bounds on a listing. Rows bound the page in SHARES; these bound it in
// FILES. Without them, 500 rows over 20,000-file shares would build ten
// million file entries for one response, about 4 GB, reachable from the
// app's ordinary Shares screen.
//
// Two ceilings, because neither covers the other. The per-share cap stops one
// fat share; the page budget stops many medium ones (metadb.MaxListLimit rows
// at the per-share cap is still 200,000 entries). A row past the cap reports
// its true fileCount and totalSize with filesTruncated set, and clients fetch
// the whole record with GET /api/shares/{id}, which is never capped.
//
// Vars, not consts, only so tests can shrink them; nothing on the request path
// writes them.
var (
	listMaxFilesPerShare = metadb.DefaultMaxFilesPerShare
	listMaxFilesPerPage  = metadb.DefaultMaxFilesPerPage
)

// listShares returns one page of the caller's own shares, newest first, every
// role scoped the same way, an admin included. Response: {shares, total,
// offset, totalBytes} - total counts everything the query matches (so
// clients know how far the pages go), and totalBytes is the committed bytes
// of those same matches.
func (h *handler) listShares(w http.ResponseWriter, r *http.Request) {
	u := reqUser(r)
	query := r.URL.Query()
	q := metadb.ListQuery{Name: query.Get("q"), Limit: metadb.DefaultListLimit,
		MaxFiles: listMaxFilesPerShare, MaxPageFiles: listMaxFilesPerPage,
		After: query.Get("after")}
	// The default listing is ordinary shares only; inboxes are their own
	// scope (?kind=receive), so no existing consumer ever sees them.
	switch kind := query.Get("kind"); kind {
	case "", kindInbox:
		q.Kind = kind
	default:
		writeError(w, http.StatusBadRequest, "kind takes receive")
		return
	}
	q.Owner = u.Username
	if v, err := strconv.Atoi(query.Get("offset")); err == nil && v > 0 {
		q.Offset = v
	}
	if v, err := strconv.Atoi(query.Get("limit")); err == nil && v > 0 {
		q.Limit = min(v, metadb.MaxListLimit)
	}
	page, err := h.db.List(q)
	if errors.Is(err, metadb.ErrBadRequest) {
		writeError(w, http.StatusBadRequest, "invalid cursor")
		return
	}
	if err != nil {
		writeRefusal(w, err)
		return
	}
	out := make([]shareOut, 0, len(page.Shares))
	for _, d := range page.Shares {
		out = append(out, h.resolvedRow(h.viewFrom(d)))
	}
	resp := map[string]any{
		"shares": out, "total": page.Total, "offset": q.Offset, "totalBytes": page.TotalBytes,
	}
	if page.NextCursor != "" {
		resp["nextCursor"] = page.NextCursor
	}
	writeJSON(w, http.StatusOK, resp)
}

func (h *handler) deleteShare(w http.ResponseWriter, r *http.Request) {
	if _, _, ok := h.ownedShareMeta(w, r); !ok {
		return
	}
	if err := h.removeShare(r.PathValue("id")); err != nil {
		writeRefusal(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
