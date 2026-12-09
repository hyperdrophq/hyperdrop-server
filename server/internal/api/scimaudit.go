package api

import (
	"log"
	"net/http"

	"hyperdrop/server/internal/auditlog"
	"hyperdrop/server/internal/metadb"
)

// The SCIM endpoint's audit entries. A request's entries are written from
// the SCIMEffect its write answered, after that write's transaction has
// committed, and name the company login's directory as their actor: kind
// directory, the login's name (loginName), via scim, and the address and
// User-Agent of the provider's request. Nothing of the token reaches one.

// auditDirectory records action made by the directory of the company login
// p through the SCIM request r. With the log off it returns at once, before
// it reads anything from the request.
func (h *handler) auditDirectory(r *http.Request, p metadb.LoginProvider, action string, w auditWhat) {
	if !h.auditLog.On() {
		return
	}
	e := h.auditEntryBy(auditlog.KindDirectory, action, w)
	e.Actor = loginName(p)
	e.Via = auditlog.ViaSCIM
	e.Address = clientIP(r)
	e.Agent = auditlog.CleanAgent(r.UserAgent())
	h.appendAudit(e)
}

// auditSCIMEffect records what the SCIM request r's write did beyond the
// SCIM rows (e), as the directory of the login p: the account it made
// (account-provisioned), the account whose person it stopped letting in
// (member-left) or let back in (member-returned), and each HyperDrop group
// it made, renamed, deleted or changed the members of (group-created,
// group-renamed, group-deleted, group-synced). A zero effect writes
// nothing.
func (h *handler) auditSCIMEffect(r *http.Request, p metadb.LoginProvider, e metadb.SCIMEffect) {
	if !h.auditLog.On() {
		return
	}
	if e.Made != "" {
		h.auditDirectory(r, p, auditlog.ActAccountProvisioned, auditWhat{Target: e.Made})
	}
	if e.Left {
		h.auditDirectory(r, p, auditlog.ActMemberLeft, auditWhat{Target: e.Account,
			Detail: auditlog.MemberChange{By: "scim"}})
	}
	if e.Returned {
		h.auditDirectory(r, p, auditlog.ActMemberReturned, auditWhat{Target: e.Account,
			Detail: auditlog.MemberChange{By: "scim"}})
	}
	auditGroupChanges(e.Groups, func(action string, w auditWhat) { h.auditDirectory(r, p, action, w) })
}

// auditGroupChanges hands record, in order, the entries each HyperDrop group
// change in changes makes: group-created, group-renamed, group-deleted and
// group-synced, as a SCIM write's effect records them.
func auditGroupChanges(changes []metadb.SCIMGroupChange, record func(action string, w auditWhat)) {
	for _, c := range changes {
		if c.Created {
			record(auditlog.ActGroupCreated, auditWhat{Target: c.Name})
		}
		if c.OldName != "" && c.OldName != c.Name {
			record(auditlog.ActGroupRenamed, auditWhat{Target: c.OldName,
				Detail: auditlog.FieldChanged{Field: "name", Old: c.OldName, New: c.Name}})
		}
		if c.Deleted {
			record(auditlog.ActGroupDeleted, auditWhat{Target: c.Name})
		}
		if len(c.Added)+len(c.Removed) > 0 {
			record(auditlog.ActGroupSynced, auditWhat{Target: c.Name, Detail: groupSyncedDetail(c.Added, c.Removed)})
		}
	}
}

// auditBoundGroups records the changes a connect or a disconnect made to the
// HyperDrop groups (metadb.BindIdentityGroups, UnbindIdentityGroups) as the
// request r's, by actor through via as auditEntry reads them ("" for the
// request's own).
func (h *handler) auditBoundGroups(r *http.Request, actor, via string, changes []metadb.SCIMGroupChange) {
	if !h.auditLog.On() {
		return
	}
	auditGroupChanges(changes, func(action string, w auditWhat) {
		w.Actor, w.Via = actor, via
		h.audit(r, action, w)
	})
}

// scimEffectZero reports whether e changed nothing beyond the SCIM rows.
func scimEffectZero(e metadb.SCIMEffect) bool {
	return e.Made == "" && e.Unbound == "" && !e.Left && !e.Returned && len(e.Groups) == 0
}

// scimAudit records the effect e of the SCIM request r's write for the login
// providerID, reading the login only when the log is on and e changed
// something.
func (h *handler) scimAudit(r *http.Request, providerID string, e metadb.SCIMEffect) {
	if !h.auditLog.On() || scimEffectZero(e) {
		return
	}
	p, err := h.scimDB().LoginProvider(providerID)
	if err != nil {
		log.Printf("audit log: reading company login %s for its SCIM entries: %v", providerID, err)
		return
	}
	h.auditSCIMEffect(r, p, e)
}

// groupSyncedDetail is the detail of a group-synced entry: the counts of
// added and removed, and up to GroupSyncedNamesMax names, the added first.
func groupSyncedDetail(added, removed []string) auditlog.GroupSynced {
	names := make([]string, 0, min(len(added)+len(removed), auditlog.GroupSyncedNamesMax))
	for _, list := range [][]string{added, removed} {
		for _, n := range list {
			if len(names) == auditlog.GroupSyncedNamesMax {
				break
			}
			names = append(names, n)
		}
	}
	return auditlog.GroupSynced{Added: len(added), Removed: len(removed), Names: names}
}
