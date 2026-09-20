package api

import (
	"net/http"
	"sort"
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"

	"hyperdrop/server/internal/dropid"
	"hyperdrop/server/internal/linked"
	"hyperdrop/server/internal/metadb"
)

// The pieces every drop-mutating handler needs. createDrop, updateDrop and
// patchLiveDrop share one copy: three copies is how the opens rule ends up
// spelled three times with three different levels of completeness.

// linkOpens is the state of the ONE question a drop's View link answers: the
// file itself, the file listing, a page in the drop, or a gallery. A catch
// link settles it too, its content never being served publicly at all.
//
// Asked of the RESULTING state rather than of what is stored, so one request
// can move a website straight to a gallery.
type linkOpens struct {
	Listing bool
	Entry   bool
	Gallery bool
	// Catch applies at creation only: a drop never becomes a catch
	// afterwards.
	Catch bool
	// Text applies at creation only, like Catch: a drop never becomes a text drop afterwards.
	Text bool
}

// refuse names the pair of answers that cannot both be given, or "" when at
// most one was.
//
// The wording is per PAIR on purpose. "a gallery is not a file listing" tells
// the caller which two of the fields it sent collided; a single "pass one"
// would leave them to work out which.
func (o linkOpens) refuse() string {
	switch {
	case o.Text && o.Catch:
		return "a drop is a text drop or a catch, never both"
	case o.Text && (o.Gallery || o.Entry || o.Listing):
		return "a text drop opens as its file and takes no entry, gallery or listing"
	case o.Gallery && o.Catch:
		return "a drop is a gallery or a catch, never both"
	case o.Listing && o.Catch:
		return "a catch has no file listing: its content is never served publicly"
	case o.Entry && o.Catch:
		return "a catch has no entry page: its content is never served publicly"
	case o.Gallery && o.Entry:
		return "a gallery has no entry page: the gallery is the page"
	case o.Listing && o.Gallery:
		return "a gallery is not a file listing"
	case o.Listing && o.Entry:
		return "a page is not a file listing"
	}
	return ""
}

// refuseOpens writes the 400 and reports whether the handler should stop.
func refuseOpens(w http.ResponseWriter, o linkOpens) bool {
	if msg := o.refuse(); msg != "" {
		writeError(w, http.StatusBadRequest, msg)
		return true
	}
	return false
}

// dropPasswordHash bcrypts a drop password. An empty password hashes to ""
// rather than to a hash of nothing: "" is what every caller stores to mean
// "no password".
func dropPasswordHash(password string) (string, error) {
	if password == "" {
		return "", nil
	}
	b, err := bcrypt.GenerateFromPassword([]byte(password), bcryptHashCost)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

// hashPassword is dropPasswordHash for a handler holding the writer: it
// answers the 500 itself and reports whether the caller should carry on.
func hashPassword(w http.ResponseWriter, password string) (string, bool) {
	hash, err := dropPasswordHash(password)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "hashing password")
		return "", false
	}
	return hash, true
}

// viewFrom lifts the row a write just returned into the view its answer is
// composed from, so an edit reports what it wrote without reading it back.
func (h *handler) viewFrom(d metadb.Drop) dropView {
	v := viewOf(d)
	h.linkedView(d, &v)
	return v
}

// anyOption reports whether an edit carries a field at all, so a request
// that only cancels or only schedules writes no row.
func anyOption(o metadb.UpdateOptions) bool {
	return o.SetPassword || o.SetExpiry || o.SetName || o.SetEntry || o.SetMedia ||
		o.SetListing || o.SetClosed || o.SetNote || o.SetNotify || o.SetFolder || o.SeenAt != nil
}

// applyEdit validates one edit against the drop it names and applies it,
// answering the drop as it stands afterwards. A refusal answers the status,
// the machine-readable code ("" when the refusal has none) and the message;
// a status of 0 means the edit applied. PATCH and the batch edit share it,
// so one drop and a thousand answer the same refusals in the same order.
//
// passwordHash is the caller's bcrypt of req.Password, an argument rather
// than a computation here because a batch hashes ONE password for every drop
// it edits.
func (h *handler) applyEdit(v dropView, u metadb.User, req dropUpdate,
	passwordHash string) (dropView, int, string, string) {
	refuse := func(status int, code, msg string) (dropView, int, string, string) {
		return dropView{}, status, code, msg
	}
	if !req.any() {
		return refuse(http.StatusBadRequest, "", "nothing to change")
	}
	// A text drop's View answer is its file. Asked before the opens rule, so
	// the caller learns the kind that refused rather than a pair that did.
	if v.Text && (req.Entry != nil || req.Media != nil || req.Listing != nil) {
		return refuse(http.StatusConflict, "text-drop", "a text drop opens as its file: entry, media and listing cannot change")
	}
	// The gallery IS the landing page, so the two settings answer the same
	// question. Asked of the RESULTING state rather than of what is stored,
	// so one request can move a website straight to a gallery.
	opens := linkOpens{Listing: v.Listing, Entry: v.Entry != "", Gallery: v.Media}
	if req.Media != nil {
		opens.Gallery = *req.Media
	}
	if req.Entry != nil {
		opens.Entry = *req.Entry != ""
	}
	if req.Listing != nil {
		opens.Listing = *req.Listing
	}
	if msg := opens.refuse(); msg != "" {
		return refuse(http.StatusBadRequest, "", msg)
	}
	if v.Catch && (len(req.Linked) > 0 || req.Sources != nil) {
		return refuse(http.StatusBadRequest, "source-exclusive", "a catch takes no sources")
	}
	// anyDir settles the folder flag below: a drop that points at a folder
	// reads as one, whatever it was created from.
	var sourcesHoldAFolder bool
	if req.Sources != nil {
		anyDir, status, code, msg := h.sourceListRefusal(u, *req.Sources)
		if status != 0 {
			return refuse(status, code, msg)
		}
		sourcesHoldAFolder = anyDir
	}
	if v.Catch {
		// A request's content is never published, so the publish-side fields
		// cannot apply: no entry page, no expiry, and nothing schedulable
		// (open/closed takes effect the moment it is set).
		if req.publishOnly() {
			return refuse(http.StatusBadRequest, "",
				"a catch takes no entry, gallery, listing, expiry or scheduled change")
		}
	} else if req.catchOnly() {
		return refuse(http.StatusBadRequest, "",
			"closed, note, notify and seenAt apply to catches only")
	}
	// After the catch refusal above, so a catch is turned away for
	// being one rather than for having no pictures to show.
	if req.Media != nil && *req.Media && !v.Media {
		if code, msg := galleryRefusal(v); code != "" {
			return refuse(http.StatusBadRequest, code, msg)
		}
	}
	if req.Note != nil && len(strings.TrimSpace(*req.Note)) > catchNoteLimit {
		return refuse(http.StatusBadRequest, "", "note too long (limit 500 characters)")
	}
	if req.Entry != nil && *req.Entry != "" && !dropid.ValidRelPath(*req.Entry) {
		return refuse(http.StatusBadRequest, "", "entry must be a relative path inside the drop")
	}
	if req.ApplyInSeconds < 0 || (req.ExpiresInSeconds != nil && *req.ExpiresInSeconds < 0) {
		return refuse(http.StatusBadRequest, "", "negative duration")
	}
	var newName string
	if req.Name != nil {
		clean, err := cleanDropName(*req.Name)
		if err != nil {
			return refuse(http.StatusBadRequest, "", err.Error())
		}
		newName = clean
	}
	switch req.CancelPending {
	case "", metadb.ScheduledPassword, metadb.ScheduledExpiry, "all":
	default:
		return refuse(http.StatusBadRequest, "", "cancelPending must be password, expiry, or all")
	}
	// The filters are composed before anything is written, so a source the
	// request cannot fix refuses the whole edit rather than half of it.
	var filters []metadb.FilterEdit
	if len(req.Linked) > 0 {
		sources := v.SourceList()
		if req.Sources != nil {
			sources = *req.Sources
		}
		var status int
		var code, msg string
		if filters, status, code, msg = h.filterEdits(sources, req.Linked); status != 0 {
			return refuse(status, code, msg)
		}
	}
	// The max-lifetime clamp follows the drop OWNER's limit: an admin
	// editing a user's drop cannot exceed what that user could set.
	ownerTTL := u.MaxDropTTLSeconds
	if v.Owner != u.Username {
		ownerTTL = 0
		if owner, err := h.db.User(v.Owner); err == nil {
			ownerTTL = owner.MaxDropTTLSeconds
		}
	}
	now := time.Now().UTC().Truncate(time.Second)
	opts, actions := req.options(newName, passwordHash, ownerTTL, now)
	// The flag says how a listing page draws the drop: a folder mark for a
	// drop that holds a tree, a file mark for one file. Sources that hold a
	// folder, several sources (each listing under its own name) and an
	// upload beside them each make it a tree. It never goes back: a drop
	// that has held several files is not one file again.
	if req.Sources != nil {
		folder := v.Folder || sourcesHoldAFolder || len(*req.Sources) > 1 || len(v.StoredFiles()) > 0
		opts.SetFolder, opts.Folder = folder != v.Folder, folder
	}
	if req.CancelPending != "" {
		if _, err := h.db.CancelScheduled(v.ID, req.CancelPending); err != nil {
			return refuse(dbErrStatus(err))
		}
	}
	// Sources first, so a source added in the same request is one the
	// filters below can name, and the slug map is moved onto the names the
	// new list produces BEFORE the rows change, so a link already copied
	// keeps pointing at its file.
	if req.Sources != nil {
		if err := h.realignSlugs(v.ID, v.SourceList(), *req.Sources); err != nil {
			return refuse(dbErrStatus(err))
		}
		if _, err := h.db.SetSources(v.ID, *req.Sources); err != nil {
			return refuse(dbErrStatus(err))
		}
	}
	if anyOption(opts) {
		if _, err := h.db.UpdateDrop(v.ID, opts); err != nil {
			return refuse(dbErrStatus(err))
		}
	}
	if len(filters) > 0 {
		if _, err := h.db.EditFilter(v.ID, filters); err != nil {
			return refuse(dbErrStatus(err))
		}
	}
	// One write for both schedulable fields, so a combined password and
	// expiry edit cannot half-persist.
	if len(actions) > 0 {
		if _, err := h.db.Schedule(v.ID, actions...); err != nil {
			return refuse(dbErrStatus(err))
		}
	}
	edited, err := h.view(v.ID)
	if err != nil {
		return refuse(dbErrStatus(err))
	}
	return edited, 0, "", ""
}

// filterEdits turns the PATCH `linked` map into the edits the rows take,
// walking a source the request FIXES so the stored list is what the folder
// holds right now. Sorted by source, so two edits in one request apply the
// same way twice and a refusal names the same one.
func (h *handler) filterEdits(sources []string,
	edits map[string]linkedSourceEdit) ([]metadb.FilterEdit, int, string, string) {
	held := make(map[string]bool, len(sources))
	for _, s := range sources {
		held[s] = true
	}
	out := make([]metadb.FilterEdit, 0, len(edits))
	for source, e := range edits {
		out = append(out, e.edit(source))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Source < out[j].Source })
	for i := range out {
		if !held[out[i].Source] {
			return nil, http.StatusBadRequest, "not-a-source",
				"not one of this drop's sources: " + out[i].Source
		}
		if !out[i].SetFixed || !out[i].Fixed {
			continue
		}
		rels, status, code, msg := h.walkSource(out[i].Source)
		if status != 0 {
			return nil, status, code, msg
		}
		out[i].FixedList = rels
	}
	return out, 0, "", ""
}

// walkSource lists what one source holds right now, for the `linked` edit
// that FIXES it to that list. A folder whose walk does not fit is refused
// rather than pinned to a window of itself, which would hide the rest of it
// without saying so.
func (h *handler) walkSource(source string) ([]string, int, string, string) {
	l, readable := linked.Compose(h.roots, []linked.SourceSpec{{Path: source}}, linked.MaxWalk)
	if !readable {
		return nil, http.StatusNotFound, "not-found", "drop not found"
	}
	if l.Truncated {
		return nil, http.StatusBadRequest, "source-too-big-to-fix",
			"the folder holds too many files to share as a fixed list"
	}
	rels := make([]string, 0, len(l.Entries))
	for _, e := range l.Entries {
		rels = append(rels, e.Rel)
	}
	return rels, 0, "", ""
}

// removeFiles removes rows first, then the bytes and tiles they named. A
// crash between leaves files nothing serves, which the boot pass does not
// walk for; that is the documented worst case, and the alternative order
// would serve rows whose bytes are gone.
func (h *handler) removeFiles(id string, paths []string) (metadb.Drop, error) {
	before, err := h.db.Drop(id)
	if err != nil {
		return metadb.Drop{}, err
	}
	slugs := map[string]string{}
	for _, f := range before.Files {
		slugs[f.Path] = f.Slug
	}
	d, err := h.db.RemoveFiles(id, paths)
	if err != nil {
		return metadb.Drop{}, err
	}
	for _, p := range paths {
		_ = h.fs.RemoveFile(id, p)
		if s := slugs[p]; s != "" {
			h.fs.RemoveThumb(id, s)
		}
	}
	return d, nil
}
