package api

import (
	"net/http"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"hyperdrop/server/internal/auditlog"
	"hyperdrop/server/internal/liveshare"
	companylogin "hyperdrop/server/internal/login"
	"hyperdrop/server/internal/metadb"
)

// The Administration, Directory and Shares entries. Each is written beside
// the change it records, once the change is stored; a change refused
// writes nothing. Every helper returns at once with the log off, before it
// reads or builds anything.

// auditGroupSynced records what a sync did to the members of g: by the
// request r (an administrator's sync now, or the follow that starts one),
// or by the company login's directory when r is nil (the group pass, the
// daily sync). A sync that added and removed no one writes nothing.
func (h *handler) auditGroupSynced(r *http.Request, g metadb.Group, res groupSync) {
	if !h.auditLog.On() || res.err != nil || len(res.out.Added)+len(res.out.Removed) == 0 {
		return
	}
	names := make([]string, 0, min(len(res.out.Added)+len(res.out.Removed), auditlog.GroupSyncedNamesMax))
	for _, list := range [][]string{res.out.Added, res.out.Removed} {
		for _, n := range list {
			if len(names) == auditlog.GroupSyncedNamesMax {
				break
			}
			names = append(names, n)
		}
	}
	w := auditWhat{Target: g.Name, Detail: auditlog.GroupSynced{Added: len(res.out.Added),
		Removed: len(res.out.Removed), Names: names}}
	if r == nil {
		h.auditBy(auditlog.KindDirectory, auditlog.ActGroupSynced, w)
		return
	}
	h.audit(r, auditlog.ActGroupSynced, w)
}

// auditGroupsOf is the groups the account name is in, read only when the
// log is on and asked (an edit that names its groups); nil otherwise, or
// when they cannot be read.
func (h *handler) auditGroupsOf(name string, asked bool) []metadb.Group {
	if !h.auditLog.On() || !asked {
		return nil
	}
	gs, err := h.db.GroupsOf(name)
	if err != nil {
		return nil
	}
	return gs
}

// auditUserEdit records an administrator's edit of the account old, which
// the write left as now: role-changed, sign-in-off or sign-in-on,
// user-edited for each of its limits that changed, source-roots-changed, a
// group-member entry per group joined or left when the edit named its
// groups (groupsAsked; before is the groups it was in), and password-reset
// when the edit set a password.
func (h *handler) auditUserEdit(r *http.Request, old, now metadb.User, before []metadb.Group, groupsAsked, passwordSet bool) {
	if !h.auditLog.On() {
		return
	}
	name := now.Username
	if old.Role != now.Role {
		h.audit(r, auditlog.ActRoleChanged, auditWhat{Target: name,
			Detail: auditlog.FieldChanged{Field: "role", Old: old.Role, New: now.Role}})
	}
	switch wasOff, isOff := old.SignInOffAt != nil, now.SignInOffAt != nil; {
	case !wasOff && isOff:
		h.audit(r, auditlog.ActSignInOff, auditWhat{Target: name})
	case wasOff && !isOff:
		h.audit(r, auditlog.ActSignInOn, auditWhat{Target: name})
	}
	edited := func(field, o, n string) {
		if o != n {
			h.audit(r, auditlog.ActUserEdited, auditWhat{Target: name,
				Detail: auditlog.FieldChanged{Field: field, Old: o, New: n}})
		}
	}
	edited("quotaBytes", strconv.FormatInt(old.QuotaBytes, 10), strconv.FormatInt(now.QuotaBytes, 10))
	edited("noEmbed", strconv.FormatBool(old.NoEmbed), strconv.FormatBool(now.NoEmbed))
	edited("disabled", strconv.FormatBool(old.Disabled), strconv.FormatBool(now.Disabled))
	edited("accountExpiresAt", auditTime(old.AccountExpiresAt), auditTime(now.AccountExpiresAt))
	if o, n := strings.Join(old.SourceRoots, ", "), strings.Join(now.SourceRoots, ", "); o != n {
		h.audit(r, auditlog.ActSourceRootsChanged, auditWhat{Target: name,
			Detail: auditlog.FieldChanged{Field: "sourceRoots", Old: o, New: n}})
	}
	if groupsAsked {
		h.auditMemberships(r, name, before, h.auditGroupsOf(name, true))
	}
	if passwordSet {
		h.audit(r, auditlog.ActPasswordReset, auditWhat{Target: name})
	}
}

// auditMemberships records the account name joining each group in after
// and not in before, then leaving each in before and not in after, each
// naming the group.
func (h *handler) auditMemberships(r *http.Request, name string, before, after []metadb.Group) {
	in := func(gs []metadb.Group, id string) bool {
		return slices.ContainsFunc(gs, func(g metadb.Group) bool { return g.ID == id })
	}
	for _, g := range after {
		if !in(before, g.ID) {
			h.auditMember(r, auditlog.ActGroupMemberAdded, name, g.Name)
		}
	}
	for _, g := range before {
		if !in(after, g.ID) {
			h.auditMember(r, auditlog.ActGroupMemberRemoved, name, g.Name)
		}
	}
}

// auditMember records the account name added to or removed from (action)
// the group named group.
func (h *handler) auditMember(r *http.Request, action, name, group string) {
	if !h.auditLog.On() {
		return
	}
	d := auditlog.FieldChanged{Field: "group", New: group}
	if action == auditlog.ActGroupMemberRemoved {
		d = auditlog.FieldChanged{Field: "group", Old: group}
	}
	h.audit(r, action, auditWhat{Target: name, Detail: d})
}

// auditTime is t as an entry's value: RFC 3339 in UTC, "" for none.
func auditTime(t *time.Time) string {
	if t == nil {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

// auditGroupRenamed records the group named old renamed to name, when the
// name is another.
func (h *handler) auditGroupRenamed(r *http.Request, old, name string) {
	if !h.auditLog.On() || old == name {
		return
	}
	h.audit(r, auditlog.ActGroupRenamed, auditWhat{Target: old,
		Detail: auditlog.FieldChanged{Field: "name", Old: old, New: name}})
}

// auditGroupFollows records the group g, as it was before the change, made
// to follow the user group labelled label ("" for none), when that is not
// what it followed.
func (h *handler) auditGroupFollows(r *http.Request, g metadb.Group, label string) {
	old := ""
	if g.ProviderID != "" {
		old = g.ExternalLabel
	}
	if !h.auditLog.On() || old == label {
		return
	}
	h.audit(r, auditlog.ActGroupFollows, auditWhat{Target: g.Name,
		Detail: auditlog.FieldChanged{Field: "follows", Old: old, New: label}})
}

// auditGroupName is the name of the group id, read only when the log is
// on; "" otherwise, or when it cannot be read.
func (h *handler) auditGroupName(id string) string {
	if !h.auditLog.On() {
		return ""
	}
	g, err := h.db.Group(id)
	if err != nil {
		return ""
	}
	return g.Name
}

// auditInGroup reports whether the account name is in the group id, read
// only when the log is on (false otherwise).
func (h *handler) auditInGroup(name, id string) bool {
	if !h.auditLog.On() {
		return false
	}
	gs, err := h.db.GroupsOf(name)
	if err != nil {
		return false
	}
	return slices.ContainsFunc(gs, func(g metadb.Group) bool { return g.ID == id })
}

// settingFields says which of PATCH /api/server/settings's switches a
// request names, in settingNames' order.
type settingFields [7]bool

// settingNames is the field each switch of PATCH /api/server/settings is
// recorded under, in the order its entries are written.
var settingNames = [7]string{"autoUpdate", "webApp", "desktopSignIn", "requireTwoFactor",
	"defaultGroups", "codeSignIn", "whoSeesWhom"}

// auditSettingValues is the value of each switch named, as an entry
// records it, read only when the log is on (nil otherwise). The default
// groups are their names, joined.
func (h *handler) auditSettingValues(named settingFields) []string {
	if !h.auditLog.On() {
		return nil
	}
	out := make([]string, len(named))
	for i, asked := range named {
		if !asked {
			continue
		}
		switch settingNames[i] {
		case "autoUpdate":
			out[i] = strconv.FormatBool(h.updates.Facts().AutoUpdate)
		case "webApp":
			out[i] = strconv.FormatBool(h.webOn())
		case "desktopSignIn":
			out[i] = strconv.FormatBool(h.desktopSignInOn())
		case "requireTwoFactor":
			_, on := h.requireTwoFactorSince()
			out[i] = strconv.FormatBool(on)
		case "defaultGroups":
			out[i] = h.groupNames(h.db.DefaultGroups())
		case "codeSignIn":
			out[i] = strconv.FormatBool(h.codeSignInOn())
		case "whoSeesWhom":
			if mode, _, err := h.db.WhoSeesWhomSetting(); err == nil {
				out[i] = string(mode)
			}
		}
	}
	return out
}

// groupNames is the names of the groups ids, joined; "" when err is set or
// they cannot be read.
func (h *handler) groupNames(ids []string, err error) string {
	if err != nil {
		return ""
	}
	_, byID, err := h.groupsNamed(ids)
	if err != nil {
		return ""
	}
	names := make([]string, 0, len(ids))
	for _, id := range ids {
		names = append(names, byID[id].Name)
	}
	return strings.Join(names, ", ")
}

// auditSettingsChanged records setting-changed for each switch whose value
// before the request (before) is not its value after (after).
func (h *handler) auditSettingsChanged(r *http.Request, before, after []string) {
	if !h.auditLog.On() || len(before) != len(settingNames) || len(after) != len(settingNames) {
		return
	}
	for i, field := range settingNames {
		if before[i] != after[i] {
			h.auditSetting(r, field, before[i], after[i])
		}
	}
}

// auditSetting records the setting field changed from old to value.
func (h *handler) auditSetting(r *http.Request, field, old, value string) {
	if !h.auditLog.On() {
		return
	}
	h.audit(r, auditlog.ActSettingChanged, auditWhat{
		Detail: auditlog.SettingChanged{Field: field, Old: old, New: value}})
}

// auditOn reports whether the audit log records: the guard of a read made
// only for an entry.
func (h *handler) auditOn() bool { return h.auditLog.On() }

// auditSharingPause records sharing paused or resumed (paused) when that
// is not what it was (was).
func (h *handler) auditSharingPause(r *http.Request, was, paused bool) {
	if !h.auditLog.On() || was == paused {
		return
	}
	action := auditlog.ActSharingResumed
	if paused {
		action = auditlog.ActSharingPaused
	}
	h.audit(r, action, auditWhat{})
}

// auditWebVersion is the version of the web bundle installed, read only
// when the log is on; "" otherwise or when none is.
func (h *handler) auditWebVersion() string {
	if !h.auditLog.On() {
		return ""
	}
	cur, ok := h.dep.Web.Current()
	if !ok {
		return ""
	}
	return cur.Version
}

// loginName is how an entry names the company login p: its label, else
// its kind's name, else the product its kind is (loginKind.vendor), else
// "OpenID Connect".
func loginName(p metadb.LoginProvider) string {
	if p.Label != "" {
		return p.Label
	}
	if name := kindName(p); name != "" {
		return name
	}
	if k, ok := kindOf(p.Kind); ok && k.vendor != "" {
		return k.vendor
	}
	return "OpenID Connect"
}

// auditLogin records action about the company login p, with detail d.
func (h *handler) auditLogin(r *http.Request, action string, p metadb.LoginProvider, d auditlog.Detail) {
	if !h.auditLog.On() {
		return
	}
	h.audit(r, action, auditWhat{Target: loginName(p), Detail: d})
}

// auditLoginSetting records the setting field of the company login p
// changed from old to value, when they differ.
func (h *handler) auditLoginSetting(r *http.Request, p metadb.LoginProvider, field, old, value string) {
	if !h.auditLog.On() || old == value {
		return
	}
	h.auditLogin(r, auditlog.ActLoginSetting, p, auditlog.FieldChanged{Field: field, Old: old, New: value})
}

// auditLoginGroups records the default groups of the company login p, as
// it was read before the change, set to ids, by the groups' names.
func (h *handler) auditLoginGroups(r *http.Request, p metadb.LoginProvider, ids []string) {
	if !h.auditLog.On() {
		return
	}
	h.auditLoginSetting(r, p, "defaultGroups", h.groupNames(p.DefaultGroups, nil), h.groupNames(ids, nil))
}

// auditPick records action about the pick k, named by its display name,
// else its subject.
func (h *handler) auditPick(r *http.Request, action string, k metadb.Pick) {
	if !h.auditLog.On() {
		return
	}
	name := k.DisplayName
	if name == "" {
		name = k.Subject
	}
	h.audit(r, action, auditWhat{Target: name})
}

// auditPickOf is the pick of subject at the login id, read only when the
// log is on; had is false otherwise, or when there is none.
func (h *handler) auditPickOf(id, subject string) (k metadb.Pick, had bool) {
	if !h.auditLog.On() {
		return metadb.Pick{}, false
	}
	k, err := h.db.PickOf(id, subject)
	return k, err == nil
}

// auditAdopted records the administrator name's test sign-in at the
// company login id succeeding and its credentials adopted, by their
// browser, and their identity there linked when the test bound it (bound).
// The login is read again, so the entries name it as the adoption left it.
func (h *handler) auditAdopted(r *http.Request, name, id string, bound bool) {
	if !h.auditLog.On() {
		return
	}
	p, err := h.db.LoginProvider(id)
	if err != nil {
		return
	}
	login := loginName(p)
	for _, action := range []string{auditlog.ActLoginTested, auditlog.ActLoginCredentialsAdopted} {
		h.audit(r, action, auditWhat{Actor: name, Via: auditlog.ViaWebSession, Target: login})
	}
	if bound {
		h.auditLinked(r, name, auditlog.ViaWebSession, name, login)
	}
}

// auditLinked records the account target's identity at the login named
// login linked, by actor (via how they came; "" for the request's own).
func (h *handler) auditLinked(r *http.Request, actor, via, target, login string) {
	if !h.auditLog.On() {
		return
	}
	h.audit(r, auditlog.ActIdentityLinked, auditWhat{Actor: actor, Via: via, Target: target,
		Detail: auditlog.FieldChanged{Field: "identity", New: login}})
}

// auditBound reports whether the account name is bound to subject at the
// login providerID already, read only when the log is on (true otherwise,
// so nothing is recorded).
func (h *handler) auditBound(name, providerID, subject string) bool {
	if !h.auditLog.On() {
		return true
	}
	id, err := h.db.IdentityOf(name)
	return err == nil && id.ProviderID == providerID && id.Subject == subject
}

// auditLoginNamed is how an entry names the login id (loginName), read
// only when the log is on; "" otherwise or when it cannot be read.
func (h *handler) auditLoginNamed(id string) string {
	if !h.auditLog.On() {
		return ""
	}
	p, err := h.db.LoginProvider(id)
	if err != nil {
		return ""
	}
	return loginName(p)
}

// auditProvisioned records the account name created by a company sign-in,
// as the server's.
func (h *handler) auditProvisioned(name string) {
	if !h.auditLog.On() {
		return
	}
	h.auditBy(auditlog.KindSystem, auditlog.ActAccountProvisioned, auditWhat{Target: name})
}

// auditMembership records the directory's answer about the account name,
// found by by (the recheck or the daily sync): member-left for a person it
// does not call a member (leaver) who was one or held a sign-in it ended
// (left), member-returned for a member whose last recorded answer was not
// (wasMember false). Any other answer changes nothing and writes nothing.
func (h *handler) auditMembership(name string, leaver, left, wasMember bool, by string) {
	if !h.auditLog.On() {
		return
	}
	switch {
	case leaver && left:
		h.auditBy(auditlog.KindDirectory, auditlog.ActMemberLeft, auditWhat{Target: name,
			Detail: auditlog.MemberChange{By: by}})
	case !leaver && !wasMember:
		h.auditBy(auditlog.KindDirectory, auditlog.ActMemberReturned, auditWhat{Target: name,
			Detail: auditlog.MemberChange{By: by}})
	}
}

// auditSweep records the daily sync's answers checks, stored, about the
// people bound (bound), held naming those who held a sign-in.
func (h *handler) auditSweep(bound []metadb.Identity, held map[string]bool, checks []metadb.CheckResult) {
	if !h.auditLog.On() {
		return
	}
	by := make(map[string]metadb.Identity, len(bound))
	for _, id := range bound {
		by[id.Subject] = id
	}
	for _, c := range checks {
		id, ok := by[c.Subject]
		if !ok {
			continue
		}
		was := lastKnownMember(id)
		h.auditMembership(id.Username, companylogin.Status(c.Status) != companylogin.StatusMember,
			held[c.Subject] || was, was, "sync")
	}
}

// shareKind is the kind a share-created entry names: text, linked (a share
// of server folders), gallery or files.
func shareKind(v shareView) string {
	switch {
	case v.Text:
		return "text"
	case len(v.Sources) > 0:
		return "linked"
	case v.Media:
		return "gallery"
	}
	return "files"
}

// auditShare records action about the share v, with detail d.
func (h *handler) auditShare(r *http.Request, action string, v shareView, d auditlog.Detail) {
	if !h.auditLog.On() {
		return
	}
	h.audit(r, action, auditWhat{Share: &v, Detail: d})
}

// auditShareCreated records the share v created: an inbox as inbox-created,
// any other share as share-created with its kind and whether its links
// are on.
func (h *handler) auditShareCreated(r *http.Request, v shareView) {
	if !h.auditLog.On() {
		return
	}
	if v.Inbox {
		h.auditShare(r, auditlog.ActInboxCreated, v, nil)
		return
	}
	kind := shareKind(v)
	if v.LiveShare {
		kind = "live"
	}
	h.auditShare(r, auditlog.ActShareCreated, v, auditlog.ShareMade{Kind: kind, Links: !v.LinksOff()})
}

// opensOf is what the View link of v opens, as an opens-changed entry
// names it: page, gallery, listing or file.
func opensOf(v shareView) string {
	switch {
	case v.Entry != "":
		return "page"
	case v.Media:
		return "gallery"
	case v.Listing || v.FileCount != 1:
		return "listing"
	}
	return "file"
}

// auditShareEdit records what an edit changed of the share before, which
// it left as after, scheduling actions: a rename (naming the share by the
// name it had), its links, its password and its expiry (each scheduled
// change by when it applies), what its View link opens when the edit named
// it (opensAsked), an inbox closed or reopened, and each source added or
// removed. Every entry but the rename names the share as the edit left it.
func (h *handler) auditShareEdit(r *http.Request, before, after shareView, actions []metadb.Scheduled, opensAsked bool) {
	if !h.auditLog.On() {
		return
	}
	if before.Name != after.Name {
		h.auditShare(r, auditlog.ActShareRenamed, before, auditlog.FieldChanged{Field: "name", Old: before.Name, New: after.Name})
	}
	switch {
	case !before.LinksOff() && after.LinksOff():
		h.auditShare(r, auditlog.ActLinksOff, after, nil)
	case before.LinksOff() && !after.LinksOff():
		h.auditShare(r, auditlog.ActLinksOn, after, nil)
	}
	if before.PasswordHash != after.PasswordHash {
		action := auditlog.ActPasswordSet
		if after.PasswordHash == "" {
			action = auditlog.ActPasswordCleared
		}
		h.auditShare(r, action, after, nil)
	}
	if o, n := auditTime(before.ExpiresAt), auditTime(after.ExpiresAt); o != n {
		h.auditShare(r, auditlog.ActExpirySet, after, auditlog.FieldChanged{Field: "expiresAt", Old: o, New: n})
	}
	for _, a := range actions {
		when := auditlog.FieldChanged{Field: "scheduled", New: a.ApplyAt.UTC().Format(time.RFC3339)}
		switch {
		case a.Kind == metadb.ScheduledPassword && a.Clear:
			h.auditShare(r, auditlog.ActPasswordCleared, after, when)
		case a.Kind == metadb.ScheduledPassword:
			h.auditShare(r, auditlog.ActPasswordSet, after, when)
		case a.Kind == metadb.ScheduledExpiry:
			h.auditShare(r, auditlog.ActExpirySet, after, when)
		}
	}
	if o, n := opensOf(before), opensOf(after); opensAsked && o != n {
		h.auditShare(r, auditlog.ActOpensChanged, after, auditlog.FieldChanged{Field: "opens", Old: o, New: n})
	}
	switch {
	case !before.Closed && after.Closed:
		h.auditShare(r, auditlog.ActInboxClosed, after, nil)
	case before.Closed && !after.Closed:
		h.auditShare(r, auditlog.ActInboxReopened, after, nil)
	}
	h.auditSources(r, after, sourcePaths(before.Sources), sourcePaths(after.Sources))
}

// auditSources records each source of the share v in after and not in
// before as added, then each in before and not in after as removed.
func (h *handler) auditSources(r *http.Request, v shareView, before, after []string) {
	for _, p := range after {
		if !slices.Contains(before, p) {
			h.auditShare(r, auditlog.ActSourceAdded, v, auditlog.FieldChanged{Field: "source", New: p})
		}
	}
	for _, p := range before {
		if !slices.Contains(after, p) {
			h.auditShare(r, auditlog.ActSourceRemoved, v, auditlog.FieldChanged{Field: "source", Old: p})
		}
	}
}

// auditHidden is the paths each source of the share id hides before the
// edits filters apply, read only when the log is on and the edits hide or
// show something (nil otherwise).
func (h *handler) auditHidden(id string, filters []metadb.FilterEdit) map[string][]string {
	if !h.auditLog.On() {
		return nil
	}
	named := slices.ContainsFunc(filters, func(e metadb.FilterEdit) bool { return len(e.Hide)+len(e.Show) > 0 })
	if !named {
		return nil
	}
	held, err := h.db.Filters(id)
	if err != nil {
		return nil
	}
	out := make(map[string][]string, len(held))
	for source, f := range held {
		out[source] = f.Hidden
	}
	return out
}

// auditLinkedFilters records each path the edits filters hid that the share
// v did not hide before (hidden, by source) as linked-hidden, and each they
// showed that it did hide as linked-shown. The path is the source's with the
// entry's relative path.
func (h *handler) auditLinkedFilters(r *http.Request, v shareView, filters []metadb.FilterEdit, hidden map[string][]string) {
	if !h.auditLog.On() || hidden == nil {
		return
	}
	for _, e := range filters {
		for _, rel := range e.Hide {
			if !slices.Contains(hidden[e.Source], rel) {
				h.auditShare(r, auditlog.ActLinkedHidden, v, auditlog.FieldChanged{Field: "path", New: path.Join(e.Source, rel)})
			}
		}
		for _, rel := range e.Show {
			if slices.Contains(hidden[e.Source], rel) {
				h.auditShare(r, auditlog.ActLinkedShown, v, auditlog.FieldChanged{Field: "path", Old: path.Join(e.Source, rel)})
			}
		}
	}
}

// auditFile records action about the file f of the share v.
func (h *handler) auditFile(r *http.Request, action string, v shareView, f metadb.File) {
	if !h.auditLog.On() {
		return
	}
	h.audit(r, action, auditWhat{Share: &v, File: &fileView{File: f}})
}

// auditHeld is which of the paths of the share id hold a committed file,
// read only when the log is on (nil otherwise).
func (h *handler) auditHeld(id string, paths []string) map[string]bool {
	if !h.auditLog.On() {
		return nil
	}
	held := make(map[string]bool, len(paths))
	for _, p := range paths {
		if f, err := h.db.File(id, p); err == nil && !f.Pending {
			held[p] = true
		}
	}
	return held
}

// auditPublished records what a publish of the share v committed (res):
// each file made live as replaced when its path held a committed file
// before (held) and added otherwise, then each file it deleted.
func (h *handler) auditPublished(r *http.Request, v shareView, res metadb.PublishResult, held map[string]bool) {
	if !h.auditLog.On() {
		return
	}
	for _, f := range res.Files {
		action := auditlog.ActFileAdded
		if held[f.Path] {
			action = auditlog.ActFileReplaced
		}
		h.auditFile(r, action, v, f)
	}
	for _, f := range res.Deleted {
		h.auditFile(r, auditlog.ActFileRemoved, v, f)
	}
}

// auditFileKeys is the file keys the share id holds, by slug, read only
// when the log is on (nil otherwise, or when they cannot be read).
func (h *handler) auditFileKeys(id string) map[string]string {
	if !h.auditLog.On() {
		return nil
	}
	keys, err := h.db.FileKeys(id)
	if err != nil {
		return nil
	}
	return keys
}

// auditFileLinks records action about the file link of each file of the
// share v whose slug keys names and had does not, each naming the file and
// never its key.
func (h *handler) auditFileLinks(r *http.Request, action string, v shareView, keys, had map[string]string) {
	if !h.auditLog.On() {
		return
	}
	for _, f := range v.Files {
		_, now := keys[f.Slug]
		_, before := had[f.Slug]
		if now && !before {
			h.audit(r, action, auditWhat{Share: &v, File: &fileView{File: metadb.File{Path: f.Path, Slug: f.Slug}}})
		}
	}
}

// auditGrant records action about the grant of the share v to the person
// or group (kind) name, shown as display, holding rights: a person by
// account name, a group by its name (display, else its id).
func (h *handler) auditGrant(r *http.Request, action string, v shareView, kind, name, display string, rights metadb.Rights) {
	if !h.auditLog.On() {
		return
	}
	d := auditlog.GrantChanged{Kind: "person", Level: "view", Others: rights.Share}
	if kind == metadb.GrantGroup {
		d.Kind = "group"
		if display != "" {
			name = display
		}
	}
	switch rights = rights.Leveled(); {
	case rights.Edit:
		d.Level = "edit"
	case rights.Add:
		d.Level = "add"
	}
	h.audit(r, action, auditWhat{Share: &v, Target: name, Detail: d})
}

// auditGrantOf is the grant of the share id to the person or group (kind)
// name, read only when the log is on (the zero grant otherwise, or when
// there is none).
func (h *handler) auditGrantOf(id, kind, name string) metadb.Grant {
	if !h.auditLog.On() {
		return metadb.Grant{}
	}
	gs, err := h.db.Grants(id)
	if err != nil {
		return metadb.Grant{}
	}
	for _, g := range gs {
		if g.Kind == kind && g.Name == name {
			return g
		}
	}
	return metadb.Grant{}
}

// auditLiveShare is the live share id when the account owner holds it,
// read only when the log is on (held false otherwise).
func (h *handler) auditLiveShare(id, owner string) (rec liveshare.Record, held bool) {
	if !h.auditLog.On() {
		return liveshare.Record{}, false
	}
	rec, ok := h.liveShareReg.Get(id)
	return rec, ok && rec.Owner == owner
}

// auditLiveFiles records what an edit of a live share changed of its files,
// from before to after: each path it now describes and did not as added,
// each it describes with another size or time as replaced, then each it
// no longer describes as removed.
func (h *handler) auditLiveFiles(r *http.Request, before, after liveshare.Record) {
	if !h.auditLog.On() {
		return
	}
	v := liveShareView(after)
	was := make(map[string]liveshare.File, len(before.Files))
	for _, f := range before.Files {
		was[f.Path] = f
	}
	is := make(map[string]bool, len(after.Files))
	for _, f := range after.Files {
		is[f.Path] = true
		old, ok := was[f.Path]
		switch {
		case !ok:
			h.auditFile(r, auditlog.ActFileAdded, v, metadb.File{Path: f.Path, Slug: f.Slug})
		case old.Size != f.Size || !old.MTime.Equal(f.MTime):
			h.auditFile(r, auditlog.ActFileReplaced, v, metadb.File{Path: f.Path, Slug: f.Slug})
		}
	}
	for _, f := range before.Files {
		if !is[f.Path] {
			h.auditFile(r, auditlog.ActFileRemoved, v, metadb.File{Path: f.Path, Slug: f.Slug})
		}
	}
}
