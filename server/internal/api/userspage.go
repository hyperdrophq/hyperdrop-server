package api

import (
	"errors"
	"net/http"
	"net/url"
	"strconv"

	"golang.org/x/text/unicode/norm"

	"hyperdrop/core/compatwindow"
	"hyperdrop/server/internal/metadb"
)

// usersSummaryOut counts the whole server's accounts, whatever the page and
// the search: all of them, the administrators, those that owe a second
// factor (none confirmed, and no company login vouching for them), and
// those whose newest app is too new for this server.
type usersSummaryOut struct {
	Accounts         int `json:"accounts"`
	Admins           int `json:"admins"`
	WithoutTwoFactor int `json:"withoutTwoFactor"`
	Waiting          int `json:"waiting"`
}

// usersPageOut is one page of GET /api/users.
type usersPageOut struct {
	Users      []userOut       `json:"users"`
	NextCursor string          `json:"nextCursor,omitempty"`
	Total      int             `json:"total"`
	Summary    usersSummaryOut `json:"summary"`
}

// pagedUsers reports whether a GET /api/users asks for a page: it names
// limit, after or q.
func pagedUsers(q url.Values) bool { return q.Has("limit") || q.Has("after") || q.Has("q") }

// clientWaits reports whether an app of the version waits for this server
// to be updated: the server is below the app's window, the verdict the
// server refuses that app's requests with (refuseClientOutsideWindow).
func (h *handler) clientWaits(version string) bool {
	return compatwindow.Compatible(version, h.version) == compatwindow.ServerOutdated
}

// listUsersPage is GET /api/users with limit, after or q: one page of the
// accounts by username, the order of the whole list, at most limit of them
// (metadb.DefaultUsersLimit without one, never more than
// metadb.MaxUsersLimit). q, taken in NFC, keeps the accounts whose username
// or name (the company login's or the one an administrator set) contains
// it, ignoring case. The row's company
// logins, groups, usage and newest app are read for the page's accounts
// alone →
// {"users": [...], "nextCursor"?, "total", "summary": {"accounts", "admins", "withoutTwoFactor", "waiting"}}.
// total counts the accounts q matches and summary the whole server's. An
// after that is no cursor, or a q past metadb.UsersQueryMax characters, is
// 400 invalid.
func (h *handler) listUsersPage(w http.ResponseWriter, query url.Values) {
	page, err := h.db.UsersPage(metadb.UsersQuery{Q: norm.NFC.String(query.Get("q")), After: query.Get("after"),
		Limit: limitParam(query, metadb.DefaultUsersLimit, metadb.MaxUsersLimit)})
	if errors.Is(err, metadb.ErrBadRequest) {
		writeErrorCode(w, http.StatusBadRequest, "invalid", "after is not a cursor of this list, or q is over "+
			strconv.Itoa(metadb.UsersQueryMax)+" characters")
		return
	}
	if err != nil {
		writeRefusal(w, err)
		return
	}
	names := make([]string, len(page.Users))
	for i, u := range page.Users {
		names[i] = u.Username
	}
	ids := map[string][]metadb.AccountIdentity{}
	if len(names) > 0 {
		if ids, err = h.db.AccountIdentities(names...); err != nil {
			writeRefusal(w, err)
			return
		}
	}
	bound, err := h.db.IdentityNames(names)
	if err != nil {
		writeRefusal(w, err)
		return
	}
	groups, err := h.db.GroupIDsOf(names)
	if err != nil {
		writeRefusal(w, err)
		return
	}
	counts, err := h.db.UsersSummary()
	if err != nil {
		writeRefusal(w, err)
		return
	}
	waiting, err := h.db.AccountsOnClients(h.clientWaits)
	if err != nil {
		writeRefusal(w, err)
		return
	}
	out := usersPageOut{Users: make([]userOut, 0, len(page.Users)), NextCursor: page.Next, Total: page.Total,
		Summary: usersSummaryOut{Accounts: counts.Accounts, Admins: counts.Admins,
			WithoutTwoFactor: counts.WithoutTwoFactor, Waiting: waiting}}
	for _, u := range page.Users {
		o := h.userOutNamed(u, bound)
		o.Identities = identitiesOut(ids[u.Username])
		o.Groups = groups[u.Username]
		out.Users = append(out.Users, o)
	}
	writeJSON(w, http.StatusOK, out)
}
