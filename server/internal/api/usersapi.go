package api

import (
	"errors"
	"log"
	"net/http"
	"strconv"
	"time"

	"golang.org/x/text/unicode/norm"

	"hyperdrop/core/accountrule"
	"hyperdrop/server/internal/auditlog"
	"hyperdrop/server/internal/linked"
	"hyperdrop/server/internal/metadb"
)

// Admin user management. Two roles exist, "admin" and "user", and both are
// set at creation and editable afterwards. An admin cannot lock themselves
// out through the API: demoting, disabling, expiring or deleting the
// CALLER's own account is refused (403 self-target). The store keeps the
// rest of the guarantee that a server holds an active admin: an edit or a
// delete that would leave none, or would take away the last admin whose
// access never expires, is refused 409 last-admin (metadb.ErrLastAdmin), so
// two admins acting on each other at once, or expiring each other, cannot
// leave the server without one.
//
// The second rule is STEP-UP on every edit that hands out an admin identity:
// creating an admin, promoting an account to admin, setting an admin's
// password, and clearing an admin's second factor all need the CALLER's
// step-up in the body (requireStepUp): its authenticator code as totp when
// it has a second factor, else its password as currentPassword. A bearer
// token alone must not be able
// to produce an admin whose password and factor the token holder chose,
// because such an account passes the step-up on POST /api/server/update, and
// that route grants root on the box.

// listUsers is GET /api/users: every account by username →
// {"users": [...]}, or, when the request names limit, after or q, one page
// of them (listUsersPage).
func (h *handler) listUsers(w http.ResponseWriter, r *http.Request) {
	if query := r.URL.Query(); pagedUsers(query) {
		h.listUsersPage(w, query)
		return
	}
	list, err := h.db.Users()
	if err != nil {
		writeRefusal(w, err)
		return
	}
	ids, err := h.db.AccountIdentities()
	if err != nil {
		writeRefusal(w, err)
		return
	}
	groups, err := h.db.GroupIDsByAccount()
	if err != nil {
		writeRefusal(w, err)
		return
	}
	listed := make([]string, len(list))
	for i, u := range list {
		listed[i] = u.Username
	}
	bound, err := h.db.IdentityNames(listed)
	if err != nil {
		writeRefusal(w, err)
		return
	}
	out := make([]userOut, 0, len(list))
	for _, u := range list {
		o := h.userOutNamed(u, bound)
		o.Identities = identitiesOut(ids[u.Username])
		o.Groups = groups[u.Username]
		out = append(out, o)
	}
	writeJSON(w, http.StatusOK, map[string]any{"users": out})
}

// adminUserOut is u as the admin account routes answer it: toUserOut with
// the account's company identities.
func (h *handler) adminUserOut(u metadb.User) (userOut, error) {
	ids, err := h.db.AccountIdentities(u.Username)
	if err != nil {
		return userOut{}, err
	}
	bound, err := h.db.IdentityNames([]string{u.Username})
	if err != nil {
		return userOut{}, err
	}
	out := h.userOutNamed(u, bound)
	out.Identities = identitiesOut(ids[u.Username])
	return out, h.withGroups(&out)
}

// userSettingsReq is the shared settings body for create and PATCH. Pointer
// fields: absent = leave unchanged (create treats absent as zero/off).
type userSettingsReq struct {
	QuotaBytes         *int64     `json:"quotaBytes"`
	NoEmbed            *bool      `json:"noEmbed"`
	Disabled           *bool      `json:"disabled"`
	AccountExpiresAt   *time.Time `json:"accountExpiresAt"`
	ClearAccountExpiry bool       `json:"clearAccountExpiry"`
	SourceRoots        *[]string  `json:"sourceRoots"`
	// Role is "admin" or "user"; absent leaves it unchanged (create reads
	// absent as "user").
	Role *string `json:"role"`
	// ConfirmRevoke accepts the revoke a narrower allowlist (or a demotion)
	// causes on the account's existing linked shares; without it such an
	// edit is refused 409 revokes-shares with the list of what would be lost.
	ConfirmRevoke bool `json:"confirmRevoke"`
	// Groups sets the account's groups to exactly these ids, Everyone kept;
	// on a create it replaces the default groups.
	Groups *[]string `json:"groups"`
	// DisplayName is the account's real name, set by an administrator, in
	// NFC; absent leaves it, "" clears it. An account a company login
	// supplies a name for refuses a name (409 display-name-fixed) and takes
	// a clear, which removes the stored name hidden behind the login's.
	DisplayName *string `json:"displayName"`
}

// errDisplayNameFixed is the 409 a non-empty displayName earns for an
// account whose company login supplies a non-empty name.
var errDisplayNameFixed = refuse(http.StatusConflict, "display-name-fixed", "This account's name comes from its company login.")

// errBadRole is the 400 a role outside the two known ones earns.
var errBadRole = refuse(http.StatusBadRequest, "bad-role", `role must be "admin" or "user"`)

// checkChosenPassword refuses a chosen password outside metadb's bounds or
// one of the most common passwords.
func checkChosenPassword(pw string) error {
	switch err := metadb.CheckChosenPassword(pw); {
	case errors.Is(err, metadb.ErrPasswordTooShort):
		return refuse(http.StatusBadRequest, "password-too-short", err.Error())
	case errors.Is(err, metadb.ErrPasswordTooLong):
		return refuse(http.StatusBadRequest, "password-too-long", err.Error())
	case errors.Is(err, metadb.ErrPasswordCommon):
		return refuse(http.StatusBadRequest, "", metadb.ErrPasswordCommon.Error())
	}
	return nil
}

// settings validates the request into the rows' form, refusing with a 400.
func (r userSettingsReq) settings() (metadb.Settings, error) {
	if r.Role != nil && !metadb.ValidRole(*r.Role) {
		return metadb.Settings{}, errBadRole
	}
	if r.QuotaBytes != nil && *r.QuotaBytes < 0 {
		return metadb.Settings{}, refuse(http.StatusBadRequest, "", "negative quotaBytes")
	}
	if r.SourceRoots != nil {
		for _, rel := range *r.SourceRoots {
			if !linked.ValidRel(rel) {
				return metadb.Settings{}, refuse(http.StatusBadRequest, "bad-source",
					"sourceRoots entry "+strconv.Quote(rel)+" is not a root-relative path")
			}
			if linked.Hidden(rel) {
				return metadb.Settings{}, refuse(http.StatusBadRequest, "bad-source", "sourceRoots entry names a hidden folder")
			}
		}
	}
	var display *string
	if r.DisplayName != nil {
		clean, err := accountrule.CleanDisplayName(norm.NFC.String(*r.DisplayName))
		if err != nil {
			return metadb.Settings{}, refuse(http.StatusBadRequest, "bad-display-name", err.Error())
		}
		display = &clean
	}
	return metadb.Settings{DisplayName: display, QuotaBytes: r.QuotaBytes, NoEmbed: r.NoEmbed, Disabled: r.Disabled,
		AccountExpiresAt: r.AccountExpiresAt, ClearAccountExpiry: r.ClearAccountExpiry,
		SourceRoots: r.SourceRoots, Role: r.Role}, nil
}

// locksOutCaller reports whether a PATCH aimed at the caller's own account
// would take its admin access away: a demotion, a suspension, or an expiry
// (a future one included, since the moment it lands there would be no admin
// left to undo it). Clearing an expiry and every limit stay allowed.
func locksOutCaller(req userSettingsReq) bool {
	return (req.Role != nil && *req.Role != metadb.RoleAdmin) ||
		(req.Disabled != nil && *req.Disabled) ||
		req.AccountExpiresAt != nil
}

// writeSelfTarget is the refusal for an admin aiming a lock-out at their own
// account. Coded, so a client can tell it from a plain permission refusal.
func writeSelfTarget(w http.ResponseWriter) {
	writeErrorCode(w, http.StatusForbidden, "self-target",
		"you cannot demote, suspend, expire, delete or turn off sign-in for your own account; ask another admin")
}

// stepUpCreds is the caller's own proof of identity on a change a stolen device
// token must not be able to make: one that hands out an account, an admin
// identity or a server folder, or that destroys an account or takes another
// admin's access away. It names the CALLER, never the account being edited:
// the code alone on an account with a second factor, the password alone on
// one without (requireStepUp).
type stepUpCreds struct {
	CurrentPassword string `json:"currentPassword"`
	TOTP            string `json:"totp"`
}

// grantsAdminIdentity reports whether an edit of target hands out an admin
// identity: a promotion to admin, or a new password on an account that is
// already an admin (the caller's own included).
func grantsAdminIdentity(target metadb.User, role *string, setsPassword bool) bool {
	promotes := role != nil && *role == metadb.RoleAdmin && !target.IsAdmin()
	return promotes || (target.IsAdmin() && setsPassword)
}

// locksOutAdmin reports whether an edit of target takes an admin's access
// away: a demotion, a suspension or an expiry of an account that is an
// admin. Like deleting one, it takes the caller's step-up, so a stolen
// admin token cannot shut every other admin out on its own. The same edits
// on a plain account, and an admin's limits, ask nothing.
func locksOutAdmin(target metadb.User, req userSettingsReq) bool {
	return target.IsAdmin() && locksOutCaller(req)
}

// widensSources reports whether an edit gives target a server folder its
// allowlist does not already grant. An administrator is granted every folder, so
// its list opens nothing; taking folders away is never a widening.
func widensSources(target metadb.User, s metadb.Settings) bool {
	if target.IsAdmin() || s.SourceRoots == nil {
		return false
	}
	for _, root := range *s.SourceRoots {
		if !linked.Granted(false, target.SourceRoots, root) {
			return true
		}
	}
	return false
}

func (h *handler) createUser(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Username string `json:"username"`
		// Password "" = the server generates one and returns it once.
		Password string `json:"password"`
		userSettingsReq
		stepUpCreds
	}
	if !decodeJSONBody(w, r, 64<<10, &req) {
		return
	}
	if req.Username == "" {
		writeError(w, http.StatusBadRequest, "username is required")
		return
	}
	if req.Password != "" {
		if err := checkChosenPassword(req.Password); err != nil {
			writeRefusal(w, err)
			return
		}
	}
	role := metadb.RoleUser
	if req.Role != nil {
		role = *req.Role
	}
	if !metadb.ValidRole(role) {
		writeRefusal(w, errBadRole)
		return
	}
	// A user with no quota is not merely generous: an unset limit skips the
	// per-owner admission check entirely, so the only thing between that
	// account and a full disk is the system reserve floor. Creation therefore
	// refuses to guess: send a quota, or 0 to mean "no limit" deliberately.
	// An admin is trusted with the disk already (no create rate limit, every
	// server root), so an absent quota there means no limit.
	if req.QuotaBytes == nil && role == metadb.RoleUser {
		writeErrorCode(w, http.StatusBadRequest, "quota-required",
			"set a storage quota for this account (quotaBytes; send 0 for no limit)")
		return
	}
	s, err := req.settings()
	if err != nil {
		writeRefusal(w, err)
		return
	}
	s.Role = nil
	if err := h.accountGroups(&s, req.Groups, reqUser(r).Username, ""); err != nil {
		writeRefusal(w, err)
		return
	}
	// Refused before the step-up, which spends the caller's code.
	if err := h.db.NewNameRefusal(req.Username); err != nil {
		writeRefusal(w, err)
		return
	}
	if !h.requireStepUp(w, r, req.CurrentPassword, req.TOTP) {
		return
	}
	password, generated := req.Password, false
	if password == "" {
		password, generated = metadb.GeneratePassword(), true
	}
	u, asked, err := h.db.CreateUser(req.Username, password, role, s)
	if err != nil {
		writeRefusal(w, err)
		return
	}
	h.auditAccount(r, auditlog.ActUserCreated, u.Username)
	user := h.toUserOut(u)
	if err := h.withGroups(&user); err != nil {
		log.Printf("users: %s: reading the account's groups: %v", u.Username, err)
	}
	out := map[string]any{"user": user}
	if generated {
		out["password"] = password
	}
	if err := h.mintInviteInto(out, u.Username); err != nil {
		writeRefusal(w, err)
		return
	}
	if asked {
		h.offerWhoAnswer(out, r)
	}
	writeJSON(w, http.StatusCreated, out)
}

func (h *handler) getUser(w http.ResponseWriter, r *http.Request) {
	u, err := h.db.User(r.PathValue("name"))
	if err != nil {
		writeRefusal(w, err)
		return
	}
	out, err := h.adminUserOut(u)
	if err != nil {
		writeRefusal(w, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func (h *handler) updateUser(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	var req struct {
		userSettingsReq
		// ResetPassword: mint a new generated password (returned once) and
		// revoke every device token the user has.
		ResetPassword bool `json:"resetPassword"`
		// Password non-empty: set exactly this password instead of a
		// generated one, with the same token revocation. It is never echoed
		// back; the caller already holds it.
		Password string `json:"password"`
		// SignInOff true turns the account's sign-in off: every device and
		// session of it is signed out, its password and invite stop working,
		// and its links keep serving. False turns it back on, after which
		// the account signs in with a company login or a password set in
		// this edit or a later one.
		SignInOff *bool `json:"signInOff"`
		stepUpCreds
	}
	if !decodeJSONBody(w, r, 64<<10, &req) {
		return
	}
	if req.ResetPassword && req.Password != "" {
		writeError(w, http.StatusBadRequest, "send either resetPassword or password, not both")
		return
	}
	setsPassword := req.ResetPassword || req.Password != ""
	turnsOff := req.SignInOff != nil && *req.SignInOff
	if turnsOff && setsPassword {
		writeError(w, http.StatusBadRequest, "send either signInOff:true or a password, not both")
		return
	}
	// A web session setting its own account's password here would sign
	// itself out and receive an invite for that account: its own password
	// changes through PATCH /api/me/password, which re-issues the cookie.
	if (req.ResetPassword || req.Password != "") && name == reqUser(r).Username &&
		h.callerToken(r).Kind == metadb.TokenKindWeb {
		writeErrorCode(w, http.StatusForbidden, "use-change-password",
			"change your own password in Account, Change password")
		return
	}
	if req.Password != "" {
		if err := checkChosenPassword(req.Password); err != nil {
			writeRefusal(w, err)
			return
		}
	}
	s, err := req.settings()
	if err != nil {
		writeRefusal(w, err)
		return
	}
	if name == reqUser(r).Username && (locksOutCaller(req.userSettingsReq) || turnsOff) {
		writeSelfTarget(w)
		return
	}
	if err := h.accountGroups(&s, req.Groups, reqUser(r).Username, name); err != nil {
		writeRefusal(w, err)
		return
	}
	current, err := h.db.User(name)
	if err != nil {
		writeRefusal(w, err)
		return
	}
	if s.DisplayName != nil && *s.DisplayName != "" {
		bound, err := h.db.IdentityNames([]string{name})
		if err != nil {
			writeRefusal(w, err)
			return
		}
		if bound[name] != "" {
			writeRefusal(w, errDisplayNameFixed)
			return
		}
	}
	groupsBefore := h.auditGroupsOf(name, req.Groups != nil)
	// The refusals the edit would meet in its write whatever the step-up
	// says are answered here, so they spend no code.
	if err := h.knownEditRefusal(current, req.Role, req.SignInOff, setsPassword); err != nil {
		writeRefusal(w, err)
		return
	}
	// Turning an account's sign-in off or back on takes the step-up; asking
	// for the state it is already in asks nothing.
	changesSignIn := req.SignInOff != nil && *req.SignInOff != (current.SignInOffAt != nil)
	// A missing step-up is refused before anything else is decided, but the
	// credentials are only CHECKED after the revoke question below: checking
	// spends the authenticator code, and a 409 that the client answers with
	// confirmRevoke must not leave it holding a code the server has already
	// accepted.
	stepUp := grantsAdminIdentity(current, req.Role, setsPassword) ||
		widensSources(current, s) || locksOutAdmin(current, req.userSettingsReq) || changesSignIn
	// Setting the caller's own password here asks what PATCH
	// /api/me/password asks: the current password and, with a second
	// factor, the code. The code alone never replaces the password it
	// guards.
	ownPassword := setsPassword && name == reqUser(r).Username
	if ownPassword && req.CurrentPassword == "" {
		writeStepUpRequired(w, ownStepUpAsk(reqUser(r)))
		return
	}
	if stepUp && h.stepUpUnsent(w, r, req.CurrentPassword, req.TOTP) {
		return
	}
	flips, losses, err := h.sourceAccessChanges(current, s)
	if err != nil {
		writeRefusal(w, err)
		return
	}
	if len(losses) > 0 && !req.ConfirmRevoke {
		writeJSON(w, http.StatusConflict, map[string]any{
			"error": "this change takes folders away that the account has already shared; confirm to unpublish them",
			"code":  "revokes-shares", "shares": losses})
		return
	}
	if ownPassword {
		if !h.requireCurrentPasswordAndCode(w, r, req.CurrentPassword, req.TOTP) {
			return
		}
	} else if stepUp && !h.requireStepUp(w, r, req.CurrentPassword, req.TOTP) {
		return
	}
	// A new password for any account takes the caller's step-up.
	if !stepUp && !ownPassword && setsPassword &&
		!h.requireStepUp(w, r, req.CurrentPassword, req.TOTP) {
		return
	}
	// The password is set in the transaction that applies the settings, so
	// an edit is applied whole or not at all.
	password := req.Password
	if req.ResetPassword {
		password = metadb.GeneratePassword()
	}
	if password != "" {
		s.Password = &password
	}
	s.SignInOff = req.SignInOff
	// A demotion that drops a bound administrator's password gives its
	// sign-ins an end at a login whose sign-ins end on a schedule.
	s.LimitedLogin = h.limited
	// A sign-in state judged unchanged, in an edit that checked no step-up,
	// is refused by the write if the row has moved since.
	s.SignInOffUnstepped = req.SignInOff != nil && !stepUp && !setsPassword
	// A password set or a lock-out that needed no step-up was decided on a
	// role read before this write; the write refuses it when the row is an
	// admin by then (a promotion landing in between).
	unstepped := !stepUp && (password != "" || locksOutCaller(req.userSettingsReq))
	u, err := h.db.UpdateUserAccess(name, s, flips, unstepped)
	if errors.Is(err, metadb.ErrStepUpRequired) {
		writeStepUpRequired(w, stepUpAsk(reqUser(r)))
		return
	}
	if err != nil {
		writeRefusal(w, err)
		return
	}
	if password != "" {
		h.forgetSignInGuesses(u.Username)
	}
	h.auditUserEdit(r, current, u, groupsBefore, req.Groups != nil, password != "")
	// The edit is committed from here on, and the answer reports it: a
	// generated password exists nowhere else, so nothing after this point
	// may turn the answer into an error. The second revoke pass and the
	// invite are logged when they fail; the answer then carries no invite.
	if err := h.revokeLateSources(name, s); err != nil {
		log.Printf("users: %s: second revoke pass: %v", name, err)
	}
	user, err := h.adminUserOut(u)
	if err != nil {
		log.Printf("users: %s: reading the account's identities: %v", name, err)
		user = h.toUserOut(u)
	}
	out := map[string]any{"user": user}
	if req.ResetPassword {
		out["password"] = password
	}
	// A new password is a new invite: the one-time link the admin sends
	// beside it. Minted after the password is set, since setting one clears
	// the invite it replaces.
	if setsPassword {
		if err := h.mintInviteInto(out, name); err != nil {
			log.Printf("users: %s: minting the invite: %v", name, err)
		}
	}
	writeJSON(w, http.StatusOK, out)
}

// knownEditRefusal answers what an edit of current would be refused for
// in its write whatever the caller's step-up: turning off the sign-in of an
// administrator whose standing the server needs (409 last-admin, the
// question a delete asks), leaving an account holding the password marker
// an administrator able to sign in without giving it a password (a
// promotion, or an administrator's sign-in turned back on: 409
// provider-bound), demoting an administrator bound to a company login that
// is on while giving it a password (409 provider-bound), and a password for
// an account whose sign-in is off and stays off (409 sign-in-off). The write
// asks each again.
func (h *handler) knownEditRefusal(current metadb.User, role *string, signInOff *bool, setsPassword bool) error {
	off := current.SignInOffAt != nil
	if signInOff != nil && *signInOff && !off && current.IsAdmin() {
		if err := h.db.DeleteKeepsAnAdmin(current.Username); err != nil {
			return err
		}
	}
	promotes := role != nil && *role == metadb.RoleAdmin && !current.IsAdmin()
	stays := current.IsAdmin() && (role == nil || *role == metadb.RoleAdmin)
	turnsOn := off && signInOff != nil && !*signInOff
	if (promotes || (stays && turnsOn)) && !setsPassword && current.SlackOnly() {
		if err := h.db.MarkerAdminRefusal(current.Username); err != nil {
			return err
		}
	}
	if current.IsAdmin() && role != nil && *role == metadb.RoleUser && setsPassword {
		if err := h.db.DemotedPasswordRefusal(current.Username); err != nil {
			return err
		}
	}
	if off && setsPassword && (signInOff == nil || *signInOff) {
		return metadb.ErrSignInOff
	}
	return nil
}

// deleteUser removes the account AND all its shares, bytes included.
func (h *handler) deleteUser(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	var req stepUpCreds
	if !decodeOptionalJSONBody(w, r, 64<<10, &req) {
		return
	}
	if name == reqUser(r).Username {
		writeSelfTarget(w)
		return
	}
	if _, err := h.db.User(name); err != nil {
		writeRefusal(w, err)
		return
	}
	// Asked before the shares go, which nothing undoes; DeleteUser asks
	// again in the write that removes the row.
	if err := h.db.DeleteKeepsAnAdmin(name); err != nil {
		writeRefusal(w, err)
		return
	}
	// Last of the checks, since it spends the caller's code.
	if !h.requireStepUp(w, r, req.CurrentPassword, req.TOTP) {
		return
	}
	// The shares go first: an account that still owns one cannot be
	// deleted at all.
	if err := h.deleteUserShares(name); err != nil {
		writeRefusal(w, err)
		return
	}
	if err := h.db.DeleteUser(name); errors.Is(err, metadb.ErrConflict) {
		writeErrorCode(w, http.StatusConflict, "user-has-shares",
			"this account still owns shares")
		return
	} else if err != nil {
		writeRefusal(w, err)
		return
	}
	// Live shares live in the registry, not the rows, and are keyed by the
	// name: one left running would pass to the next account of that name.
	h.liveShareReg.DeleteOwner(name)
	h.places.dropUser(name)
	h.auditAccount(r, auditlog.ActUserDeleted, name)
	w.WriteHeader(http.StatusNoContent)
}

// deleteUserShares removes every share the account owns, ordinary ones and
// inboxes alike, rows before bytes. Each pass re-reads the first page, so
// the loop shortens by a page per round and needs no cursor.
func (h *handler) deleteUserShares(name string) error {
	for _, kind := range []string{"", kindInbox} {
		for {
			page, err := h.db.List(metadb.ListQuery{Owner: name, Kind: kind, MaxFiles: 1})
			if err != nil {
				return err
			}
			if len(page.Shares) == 0 {
				break
			}
			for _, d := range page.Shares {
				// A share gone between the page and the delete is gone.
				if err := h.removeShare(d.ID); err != nil && !errors.Is(err, metadb.ErrNotFound) {
					return err
				}
			}
		}
	}
	return nil
}

// userShareOut is one row of an account's shares as an administrator lists
// them to hand them to someone else.
type userShareOut struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Bytes   int64  `json:"bytes"`
	Receive bool   `json:"receive"`
	Linked  bool   `json:"linked"`
}

// userShares is GET /api/users/{name}/shares?limit=&after=, an
// administrator's read: a page of the account's shares, Receive Inboxes
// included, newest first, each its id, name, committed bytes and whether it
// is an inbox or shows a server folder, which is what handing them to someone
// else needs (POST /api/shares/{id}/owner, one call per share). limit is the
// owner's listing's (default 500, at most 2,000; an unusable value is
// ignored), after the previous page's nextCursor (400 invalid cursor for
// anything else). An account that does not exist is 404
// user-not-found.
func (h *handler) userShares(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if _, err := h.db.User(name); err != nil {
		writeRefusal(w, err)
		return
	}
	query := r.URL.Query()
	limit := 0
	if v, err := strconv.Atoi(query.Get("limit")); err == nil && v > 0 {
		limit = v
	}
	shares, next, err := h.db.OwnedShares(name, query.Get("after"), limit)
	if errors.Is(err, metadb.ErrBadRequest) {
		writeError(w, http.StatusBadRequest, "invalid cursor")
		return
	}
	if err != nil {
		writeRefusal(w, err)
		return
	}
	out := make([]userShareOut, 0, len(shares))
	for _, s := range shares {
		out = append(out, userShareOut{ID: s.ID, Name: s.Name, Bytes: s.Bytes, Receive: s.Inbox, Linked: s.Linked})
	}
	resp := map[string]any{"shares": out}
	if next != "" {
		resp["nextCursor"] = next
	}
	writeJSON(w, http.StatusOK, resp)
}
