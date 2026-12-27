package api

import (
	"errors"
	"net/http"
	"strconv"
	"time"

	"hyperdrop/server/internal/metadb"
	"hyperdrop/server/internal/shareid"
)

const (
	// maxPlacesPerRequest bounds one save: a playing video sends one place, a
	// device catching up sends many.
	maxPlacesPerRequest = 100
	// placeSavesPerMinute is how many saves an account may send in a minute,
	// a full one counting as one.
	placeSavesPerMinute = 120
)

type placeIn struct {
	Share       string `json:"share"`
	Slug        string `json:"slug"`
	Size        int64  `json:"size"`
	CommittedMS int64  `json:"committedMs"`
	AtMS        int64  `json:"atMs"`
	AgoMS       int64  `json:"agoMs"`
}

// putPositions answers POST /api/me/positions: where the caller stopped in
// one or several videos and sounds. agoMs says how long ago each stop was
// made, so its time is this server's and two devices whose clocks disagree
// still compare; a stop older than the one held changes nothing.
func (h *handler) putPositions(w http.ResponseWriter, r *http.Request) {
	u, now := reqUser(r), time.Now()
	if retry, ok := h.limits.places.allow(u.Username, now); !ok {
		writeRetry(w, http.StatusTooManyRequests, "rate-limited", "too many saved positions just now",
			int(retry.Round(time.Second)/time.Second))
		return
	}
	var in struct {
		Account string    `json:"account"`
		Places  []placeIn `json:"places"`
	}
	if !decodeJSONBody(w, r, 64<<10, &in) {
		return
	}
	if !samePlaceAccount(w, in.Account, u) {
		return
	}
	if len(in.Places) == 0 || len(in.Places) > maxPlacesPerRequest {
		writeErrorCode(w, http.StatusBadRequest, "invalid", "places: 1 to 100 of them")
		return
	}
	for _, p := range in.Places {
		if min(p.Size, p.CommittedMS, p.AtMS, p.AgoMS) < 0 {
			writeErrorCode(w, http.StatusBadRequest, "invalid", "a place holds no negative number")
			return
		}
	}
	type answer struct {
		Share  string      `json:"share"`
		Slug   string      `json:"slug"`
		Result placeResult `json:"result"`
	}
	out := make([]answer, 0, len(in.Places))
	may := map[string]bool{}
	for _, p := range in.Places {
		open, asked := may[p.Share]
		if !asked {
			var err error
			if open, err = h.mayHoldPlace(r, u, p.Share); err != nil {
				writeRefusal(w, err)
				return
			}
			may[p.Share] = open
		}
		result := placeNotFound
		if open && shareid.ValidSlug(p.Slug) {
			// Bounded before it is multiplied, which would overflow a
			// Duration; a place that old is swept anyway.
			ago := time.Duration(min(p.AgoMS, metadb.PlacesFor.Milliseconds())) * time.Millisecond
			var err error
			result, err = h.places.put(metadb.PlayPlace{
				PlaceKey: metadb.PlaceKey{Username: u.Username, ShareID: p.Share, Slug: p.Slug},
				Account:  u.CreatedAt,
				Size:     p.Size, CommittedMS: p.CommittedMS, AtMS: p.AtMS, SavedAt: now.Add(-ago),
			})
			if err != nil {
				writeRefusal(w, err)
				return
			}
		}
		out = append(out, answer{p.Share, p.Slug, result})
	}
	writeJSON(w, http.StatusOK, map[string]any{"places": out})
}

// getPosition answers GET /api/me/positions/{share}/{slug}: the caller's
// name, where they stopped in that file and how long ago, or the name alone
// when they hold no place in the version of it that size and committedMs
// name.
func (h *handler) getPosition(w http.ResponseWriter, r *http.Request) {
	size, sizeErr := strconv.ParseInt(r.URL.Query().Get("size"), 10, 64)
	committed, committedErr := strconv.ParseInt(r.URL.Query().Get("committedMs"), 10, 64)
	if sizeErr != nil || committedErr != nil {
		writeErrorCode(w, http.StatusBadRequest, "invalid", "size and committedMs: the file's, as numbers")
		return
	}
	u, id, slug := reqUser(r), r.PathValue("share"), r.PathValue("slug")
	if !samePlaceAccount(w, r.URL.Query().Get("account"), u) {
		return
	}
	open, err := h.mayHoldPlace(r, u, id)
	if err != nil {
		writeRefusal(w, err)
		return
	}
	if !open || !shareid.ValidSlug(slug) {
		writeRefusal(w, metadb.ErrNotFound)
		return
	}
	p, ok, err := h.places.get(metadb.PlaceKey{Username: u.Username, ShareID: id, Slug: slug}, u.CreatedAt)
	if err != nil {
		writeRefusal(w, err)
		return
	}
	// The apps read one commit time, given in nanoseconds, into milliseconds
	// that may differ by one.
	if d := p.CommittedMS - committed; !ok || p.Size != size || d < -1 || d > 1 {
		writeJSON(w, http.StatusOK, map[string]any{"account": u.Username})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"account": u.Username, "atMs": p.AtMS, "agoMs": max(time.Since(p.SavedAt).Milliseconds(), 0),
	})
}

// samePlaceAccount answers 409 account-changed, and false, when the request
// names an account other than u. A browser's session can become another
// person's in another tab while a player is open: the player names the account
// its first answer named, and what it keeps stays that account's.
func samePlaceAccount(w http.ResponseWriter, named string, u metadb.User) bool {
	if named == "" || named == u.Username {
		return true
	}
	writeErrorCode(w, http.StatusConflict, "account-changed", "this browser is signed in to another account now")
	return false
}

// mayHoldPlace reports whether u may save and read a place in share id with
// this request: a share u views in their apps, or one whose public page the
// request opens now, its password already given in this browser. An inbox is
// its owner's alone. A caller answers false as it answers a missing share.
func (h *handler) mayHoldPlace(r *http.Request, u metadb.User, id string) (bool, error) {
	if !shareid.ValidID(id) {
		return false, nil
	}
	v, err := h.viewMeta(id)
	if errors.Is(err, metadb.ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if _, ok := h.views(v, u.Username); ok {
		return true, nil
	}
	v, o := h.visibleShareID(id, func(string) (shareView, error) { return v, nil })
	if v, o = h.withGrant(r, v, o); o != gateVisible {
		return false, nil
	}
	return v.PasswordHash == "" || v.grant.ok() || h.validAccess(r, id, v.PasswordGen), nil
}
