package api

import (
	"net/http"
	"time"

	"hyperdrop/server/internal/metadb"
)

// teamsOnNow reports whether Teams is on. A setting that cannot be read
// reads as off, so a gate built on it fails closed.
func (h *handler) teamsOnNow() bool {
	on, err := h.db.TeamsOn()
	return err == nil && on
}

// teamsOn gates a route that exists only on a Teams server: with Teams off it
// answers 404 teams-off to every caller, admin or not, signed in or not,
// before the wrapped handler authenticates anyone.
func (h *handler) teamsOn(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !h.teamsOnNow() {
			writeRefusal(w, metadb.ErrTeamsOff)
			return
		}
		next(w, r)
	}
}

// postTeams is POST /api/server/teams, the one switch between a simple
// server and Teams. {"on": true, "everyone": bool, "team": [accounts]} turns
// it on: Everyone is created (enabled per "everyone") and holds the listed
// accounts and every admin. {"on": false} turns it off. Both take the
// caller's step-up (currentPassword, and totp when the account has a second
// factor), checked after the body is known to be well formed. The answer is
// the settings document of GET /api/server/settings.
func (h *handler) postTeams(w http.ResponseWriter, r *http.Request) {
	var in struct {
		On       *bool    `json:"on"`
		Everyone bool     `json:"everyone"`
		Team     []string `json:"team"`
		stepUpCreds
	}
	if !decodeJSONBody(w, r, 1<<16, &in) {
		return
	}
	if in.On == nil || (!*in.On && (in.Everyone || len(in.Team) > 0)) {
		writeErrorCode(w, http.StatusBadRequest, "invalid",
			`expected {"on": true, "everyone": true or false, "team": ["<username>", ...]} or {"on": false}`)
		return
	}
	if !h.requireCurrentPasswordAndCode(w, r, in.CurrentPassword, in.TOTP) {
		return
	}
	var err error
	if *in.On {
		err = h.db.TurnTeamsOn(in.Everyone, in.Team, reqUser(r).Username, time.Now())
	} else {
		err = h.db.TurnTeamsOff(time.Now())
	}
	if err != nil {
		writeRefusal(w, err)
		return
	}
	writeJSON(w, http.StatusOK, h.settings())
}
