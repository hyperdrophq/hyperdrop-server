package api

import (
	"errors"
	"io"
	"log"
	"net/http"
	"time"

	"hyperdrop/server/internal/metadb"
)

// teamsOnNow reports whether Teams is on. A setting that cannot be read is
// logged and reads as off, so a gate built on it fails closed.
func (h *handler) teamsOnNow() bool {
	on, err := h.db.TeamsOn()
	if err != nil {
		log.Printf("teams: reading the switch: %v; Teams reads as off", err)
		return false
	}
	return on
}

// teamsOn gates a route that exists only on a Teams server: with Teams off it
// answers 404 teams-off to every caller, admin or not, signed in or not,
// before the wrapped handler authenticates anyone. It wraps the route's own
// gate or handler: h.teamsOn(h.admin(x)), h.teamsOn(h.auth(x)), or
// h.teamsOn(http.HandlerFunc(x)) for a public route.
func (h *handler) teamsOn(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !h.teamsOnNow() {
			writeRefusal(w, metadb.ErrTeamsOff)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// postTeams is POST /api/server/teams, the one switch between a simple
// server and Teams. {"on": true, "everyone": bool, "team": [accounts]} turns
// it on: Everyone is created (enabled per "everyone") and holds the listed
// accounts and every admin. {"on": false} turns it off. Both take the
// caller's step-up (currentPassword, and totp when the account has a second
// factor), checked after the body is known to be well formed and after the
// refusals the request would get anyway (an unknown account, a company login
// still on), so those spend no code. The answer is
// the settings document of GET /api/server/settings.
func (h *handler) postTeams(w http.ResponseWriter, r *http.Request) {
	var in struct {
		On       *bool    `json:"on"`
		Everyone bool     `json:"everyone"`
		Team     []string `json:"team"`
		stepUpCreds
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 64<<10))
	if err == nil {
		err = decodeRequest(body, &in)
	}
	if err != nil || in.On == nil || (!*in.On && (in.Everyone || len(in.Team) > 0)) {
		msg := `expected {"on": true, "everyone": true or false, "team": ["<username>", ...]} or {"on": false}`
		if err != nil {
			if named := badJSONMessage(err); named != "invalid JSON" {
				msg = named
			}
		}
		writeErrorCode(w, http.StatusBadRequest, "invalid", msg)
		return
	}
	// A refusal the request would get anyway comes before the step-up, so it
	// spends no code.
	if *in.On {
		for _, name := range in.Team {
			if _, err := h.db.User(name); errors.Is(err, metadb.ErrUserNotFound) {
				writeErrorCode(w, http.StatusNotFound, "user-not-found", "There is no account named "+name+".")
				return
			} else if err != nil {
				writeRefusal(w, err)
				return
			}
		}
	} else if on, err := h.db.ProviderEnabled(); err != nil {
		writeRefusal(w, err)
		return
	} else if on {
		writeRefusal(w, metadb.ErrProviderOn)
		return
	}
	if !h.requireCurrentPasswordAndCode(w, r, in.CurrentPassword, in.TOTP) {
		return
	}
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
