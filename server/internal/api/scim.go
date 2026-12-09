package api

import (
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"strings"

	"hyperdrop/server/internal/metadb"
	"hyperdrop/server/internal/scim"
)

// The SCIM 2.0 endpoint (RFC 7644) a company login's directory pushes its
// people and groups to, at /scim/v2 on the app origin, every route behind
// scimAuth. It reads bytes with the scim package, which is the server's one
// tolerant decoder, and writes the rows through metadb's SCIM storage, which
// decides what a push does to accounts and groups. An id from a path names
// a row only after scim.ValidID accepts it: any other is 404 before any
// query. No bulk, sort, ETags, /Me or password change.

// scimQueryValue is q's first value of name, in any case.
func scimQueryValue(q url.Values, name string) string {
	if v := q.Get(name); v != "" {
		return v
	}
	for k, v := range q {
		if strings.EqualFold(k, name) && len(v) > 0 {
			return v[0]
		}
	}
	return ""
}

// scimFail answers err in SCIM's shape: a refusal of the scim package as
// itself; a malformed or unknown id 404; a name or id another resource of
// the directory holds 409 uniqueness; a match value that cannot identify a
// person 409; a directory at its bound 403 naming the bound; the login gone
// 401; anything else 500 with no detail.
func scimFail(w http.ResponseWriter, err error, res scim.Resource) {
	var se *scim.Error
	switch {
	case errors.As(err, &se):
		scim.WriteError(w, se)
	case errors.Is(err, metadb.ErrNoSuchSCIM):
		scim.WriteError(w, &scim.Error{Status: http.StatusNotFound, Detail: "no such resource"})
	case errors.Is(err, metadb.ErrSCIMUniqueness):
		detail := "another user of this directory holds this userName or externalId"
		if res == scim.Groups {
			detail = "another group of this directory holds this displayName"
		}
		scim.WriteError(w, &scim.Error{Status: http.StatusConflict, Type: "uniqueness", Detail: detail})
	case errors.Is(err, metadb.ErrSCIMUnusableMatch):
		scim.WriteError(w, &scim.Error{Status: http.StatusConflict, Detail: "this person's matching value cannot identify them"})
	case errors.Is(err, metadb.ErrSCIMFull):
		detail := fmt.Sprintf("a directory keeps at most %d users", metadb.SCIMMaxUsers)
		if res == scim.Groups {
			detail = fmt.Sprintf("a directory keeps at most %d groups, each of at most %d members",
				metadb.SCIMMaxGroups, scim.MaxMembers)
		}
		scim.WriteError(w, &scim.Error{Status: http.StatusForbidden, Detail: detail})
	case errors.Is(err, metadb.ErrNoSuchProvider), errors.Is(err, metadb.ErrNoSCIMToken):
		scimUnauthorized(w)
	default:
		log.Printf("scim: %v", err)
		scim.WriteError(w, &scim.Error{Status: http.StatusInternalServerError})
	}
}

// scimNotFound answers 404 in SCIM's shape.
func scimNotFound(w http.ResponseWriter) {
	scim.WriteError(w, &scim.Error{Status: http.StatusNotFound, Detail: "no such resource"})
}

// scimID is the request's {id} when scim.ValidID accepts it; otherwise it
// answers 404 and reports false.
func scimID(w http.ResponseWriter, r *http.Request) (string, bool) {
	id := r.PathValue("id")
	if !scim.ValidID(id) {
		scimNotFound(w)
		return "", false
	}
	return id, true
}

// scimBody is the request body scimAuth read and bounded.
func scimBody(r *http.Request) []byte {
	b, _ := io.ReadAll(r.Body)
	return b
}

// scimListArgs reads a list request's filter and page for resource res, or
// answers the refusal and reports false.
func scimListArgs(w http.ResponseWriter, r *http.Request, res scim.Resource) (metadb.SCIMFilter, scim.Page, bool) {
	q := r.URL.Query()
	f, err := scim.ParseFilter(scimQueryValue(q, "filter"), res)
	if err != nil {
		scimFail(w, err, res)
		return metadb.SCIMFilter{}, scim.Page{}, false
	}
	page, err := scim.ParsePage(q)
	if err != nil {
		scimFail(w, err, res)
		return metadb.SCIMFilter{}, scim.Page{}, false
	}
	return metadb.SCIMFilter{Attr: f.Attr, Value: f.Value}, page, true
}

// The users.

// scimUserOf is the stored user u as the scim package writes it.
func scimUserOf(u metadb.SCIMUser) scim.User {
	active := u.Active
	return scim.User{ID: u.ID, ExternalID: u.ExternalID, UserName: u.UserName, DisplayName: u.DisplayName,
		GivenName: u.GivenName, FamilyName: u.FamilyName, Formatted: u.Formatted, Email: u.Email, EmailType: u.EmailType,
		Active: &active}
}

// scimUserInputOf is what the decoded user u says, with what it carried
// marked sent and the refusal of a bad externalId it held back.
func scimUserInputOf(u scim.User) metadb.SCIMUserInput {
	return metadb.SCIMUserInput{UserName: u.UserName, ExternalID: u.ExternalID, DisplayName: u.DisplayName,
		GivenName: u.GivenName, FamilyName: u.FamilyName, Formatted: u.Formatted, Email: u.Email,
		EmailType: u.EmailType, Active: u.Active, Sent: u.Sent, BadExternalID: u.BadExternalID}
}

// scimUserFromInput is an update's current values as a scim.User, nothing
// marked sent.
func scimUserFromInput(in metadb.SCIMUserInput) scim.User {
	return scim.User{UserName: in.UserName, ExternalID: in.ExternalID, DisplayName: in.DisplayName,
		GivenName: in.GivenName, FamilyName: in.FamilyName, Formatted: in.Formatted, Email: in.Email,
		EmailType: in.EmailType, Active: in.Active}
}

func (h *handler) scimUserJSON(r *http.Request, u metadb.SCIMUser) map[string]any {
	return scim.UserJSON(scimUserOf(u), scim.Meta{Location: scimBase(r, h) + "/Users/" + u.ID,
		Created: u.CreatedAt, LastModified: u.ModifiedAt})
}

// scimUsers answers GET /scim/v2/Users: a ListResponse of the page the
// filter selects.
func (h *handler) scimUsers(w http.ResponseWriter, r *http.Request, providerID string) {
	f, page, ok := scimListArgs(w, r, scim.Users)
	if !ok {
		return
	}
	users, total, err := h.scimDB().SCIMUsers(providerID, f, page.StartIndex, page.Count)
	if err != nil {
		scimFail(w, err, scim.Users)
		return
	}
	out := make([]map[string]any, 0, len(users))
	for _, u := range users {
		out = append(out, h.scimUserJSON(r, u))
	}
	scim.Write(w, http.StatusOK, scim.ListJSON(out, total, page.StartIndex))
}

// scimUser answers GET /scim/v2/Users/{id}.
func (h *handler) scimUser(w http.ResponseWriter, r *http.Request, providerID string) {
	id, ok := scimID(w, r)
	if !ok {
		return
	}
	u, err := h.scimDB().SCIMUser(providerID, id)
	if err != nil {
		scimFail(w, err, scim.Users)
		return
	}
	scim.Write(w, http.StatusOK, h.scimUserJSON(r, u))
}

// scimUserCreate answers POST /scim/v2/Users: 201 with the user and its
// Location.
func (h *handler) scimUserCreate(w http.ResponseWriter, r *http.Request, providerID string) {
	in, err := scim.DecodeUser(scimBody(r))
	if err != nil {
		scimFail(w, err, scim.Users)
		return
	}
	u, eff, err := h.scimDB().SCIMCreateUser(providerID, scimUserInputOf(in), h.scimNow(), scimHeld(r))
	if err != nil {
		scimFail(w, err, scim.Users)
		return
	}
	h.scimAudit(r, providerID, eff)
	body := h.scimUserJSON(r, u)
	w.Header().Set("Location", scimBase(r, h)+"/Users/"+u.ID)
	scim.Write(w, http.StatusCreated, body)
}

// scimUserWrite runs the update change makes of the current user against
// the user {id} and answers 200 with the user.
func (h *handler) scimUserWrite(w http.ResponseWriter, r *http.Request, providerID, id string, change func(*scim.User) error) {
	u, eff, err := h.scimDB().SCIMUpdateUser(providerID, id, func(in *metadb.SCIMUserInput) error {
		cur := scimUserFromInput(*in)
		if err := change(&cur); err != nil {
			return err
		}
		*in = scimUserInputOf(cur)
		return nil
	}, h.scimNow(), scimHeld(r))
	if err != nil {
		scimFail(w, err, scim.Users)
		return
	}
	h.scimAudit(r, providerID, eff)
	scim.Write(w, http.StatusOK, h.scimUserJSON(r, u))
}

// scimUserPut answers PUT /scim/v2/Users/{id}: the attributes the body
// carries are written, every other keeps its value.
func (h *handler) scimUserPut(w http.ResponseWriter, r *http.Request, providerID string) {
	id, ok := scimID(w, r)
	if !ok {
		return
	}
	next, err := scim.DecodeUser(scimBody(r))
	if err != nil {
		scimFail(w, err, scim.Users)
		return
	}
	h.scimUserWrite(w, r, providerID, id, func(cur *scim.User) error {
		cur.Merge(next)
		return nil
	})
}

// scimUserPatch answers PATCH /scim/v2/Users/{id}: the operations applied
// to the current user, what they touched written.
func (h *handler) scimUserPatch(w http.ResponseWriter, r *http.Request, providerID string) {
	id, ok := scimID(w, r)
	if !ok {
		return
	}
	ops, err := scim.DecodePatch(scimBody(r))
	if err != nil {
		scimFail(w, err, scim.Users)
		return
	}
	h.scimUserWrite(w, r, providerID, id, func(cur *scim.User) error {
		return scim.ApplyUserPatch(cur, ops)
	})
}

// scimUserDelete answers DELETE /scim/v2/Users/{id}: 204.
func (h *handler) scimUserDelete(w http.ResponseWriter, r *http.Request, providerID string) {
	id, ok := scimID(w, r)
	if !ok {
		return
	}
	eff, err := h.scimDB().SCIMDeleteUser(providerID, id, h.scimNow(), scimHeld(r))
	if err != nil {
		scimFail(w, err, scim.Users)
		return
	}
	h.scimAudit(r, providerID, eff)
	w.WriteHeader(http.StatusNoContent)
}

// The groups.

// scimGroupJSON is g as a client reads it, its members left out when the
// request excludes them (excludedAttributes=members).
func (h *handler) scimGroupJSON(r *http.Request, g metadb.SCIMGroup) map[string]any {
	sg := scim.Group{ID: g.ID, ExternalID: g.ExternalID, DisplayName: g.DisplayName, Members: g.Members}
	return scim.GroupJSON(sg, scim.Meta{Location: scimBase(r, h) + "/Groups/" + g.ID,
		Created: g.CreatedAt, LastModified: g.ModifiedAt}, !scimNoMembers(r))
}

// scimNoMembers reports whether the request excludes the groups' members.
func scimNoMembers(r *http.Request) bool { return scim.Excludes(r.URL.Query(), "members") }

// scimGroups answers GET /scim/v2/Groups: a ListResponse of the page the
// filter selects. The page is read without members; unless the request
// excludes them, each group's members are read and written one group at a
// time (scim.WriteList), so an answer holds at most one group's members
// (scim.MaxMembers), as GET /Groups/{id} does, never a page's. A group
// deleted between the two reads is answered with no members. A members read
// failing after the first byte cuts the connection.
func (h *handler) scimGroups(w http.ResponseWriter, r *http.Request, providerID string) {
	f, page, ok := scimListArgs(w, r, scim.Groups)
	if !ok {
		return
	}
	db := h.scimDB()
	groups, total, err := db.SCIMGroups(providerID, f, page.StartIndex, page.Count, false)
	if err != nil {
		scimFail(w, err, scim.Groups)
		return
	}
	members := !scimNoMembers(r)
	err = scim.WriteList(w, total, page.StartIndex, len(groups), func(i int) (map[string]any, error) {
		g := groups[i]
		groups[i] = metadb.SCIMGroup{}
		if members {
			full, err := db.SCIMGroup(providerID, g.ID, true)
			switch {
			case errors.Is(err, metadb.ErrNoSuchSCIM):
				g.Members = []string{}
			case err != nil:
				return nil, err
			default:
				g = full
			}
		}
		return h.scimGroupJSON(r, g), nil
	})
	if err == nil || r.Context().Err() != nil {
		return
	}
	log.Printf("scim: a group list failed after its first byte, so its connection is cut: %v", err)
	panic(http.ErrAbortHandler)
}

// scimGroup answers GET /scim/v2/Groups/{id}.
func (h *handler) scimGroup(w http.ResponseWriter, r *http.Request, providerID string) {
	id, ok := scimID(w, r)
	if !ok {
		return
	}
	g, err := h.scimDB().SCIMGroup(providerID, id, !scimNoMembers(r))
	if err != nil {
		scimFail(w, err, scim.Groups)
		return
	}
	scim.Write(w, http.StatusOK, h.scimGroupJSON(r, g))
}

// scimGroupCreate answers POST /scim/v2/Groups: 201 with the group and its
// Location.
func (h *handler) scimGroupCreate(w http.ResponseWriter, r *http.Request, providerID string) {
	in, err := scim.DecodeGroup(scimBody(r))
	if err != nil {
		scimFail(w, err, scim.Groups)
		return
	}
	g, eff, err := h.scimDB().SCIMCreateGroup(providerID, metadb.SCIMGroupInput{DisplayName: in.DisplayName,
		ExternalID: in.ExternalID, Members: in.Members, Sent: in.Sent}, h.scimNow(), scimHeld(r))
	if err != nil {
		scimFail(w, err, scim.Groups)
		return
	}
	h.scimAudit(r, providerID, eff)
	body := h.scimGroupJSON(r, g)
	w.Header().Set("Location", scimBase(r, h)+"/Groups/"+g.ID)
	scim.Write(w, http.StatusCreated, body)
}

// scimGroupWrite runs the update change makes of the current group against
// the group {id} and answers 200 with the group.
func (h *handler) scimGroupWrite(w http.ResponseWriter, r *http.Request, providerID, id string, change func(*scim.Group) error) {
	g, eff, err := h.scimDB().SCIMUpdateGroup(providerID, id, func(in *metadb.SCIMGroupInput) error {
		cur := scim.Group{DisplayName: in.DisplayName, ExternalID: in.ExternalID, Members: in.Members}
		if err := change(&cur); err != nil {
			return err
		}
		*in = metadb.SCIMGroupInput{DisplayName: cur.DisplayName, ExternalID: cur.ExternalID, Members: cur.Members,
			Sent: cur.Sent}
		return nil
	}, h.scimNow(), scimHeld(r))
	h.scimGroupWritten(w, r, providerID, g, eff, err)
}

// scimGroupWritten answers a group update: its refusal, or 200 with the
// group g once the write's audit entries are made from eff.
func (h *handler) scimGroupWritten(w http.ResponseWriter, r *http.Request, providerID string, g metadb.SCIMGroup, eff metadb.SCIMEffect, err error) {
	if err != nil {
		scimFail(w, err, scim.Groups)
		return
	}
	h.scimAudit(r, providerID, eff)
	scim.Write(w, http.StatusOK, h.scimGroupJSON(r, g))
}

// scimGroupPut answers PUT /scim/v2/Groups/{id}: the attributes the body
// carries are written, every other keeps its value.
func (h *handler) scimGroupPut(w http.ResponseWriter, r *http.Request, providerID string) {
	id, ok := scimID(w, r)
	if !ok {
		return
	}
	next, err := scim.DecodeGroup(scimBody(r))
	if err != nil {
		scimFail(w, err, scim.Groups)
		return
	}
	h.scimGroupWrite(w, r, providerID, id, func(cur *scim.Group) error {
		cur.Merge(next)
		return nil
	})
}

// scimGroupPatch answers PATCH /scim/v2/Groups/{id}: the operations applied
// to the current group, what they touched written. A patch that only adds
// and removes named members (scim.GroupMemberPatch) writes those members
// alone (SCIMPatchGroupMembers); any other reads and writes the whole group.
// Both answer alike.
func (h *handler) scimGroupPatch(w http.ResponseWriter, r *http.Request, providerID string) {
	id, ok := scimID(w, r)
	if !ok {
		return
	}
	ops, err := scim.DecodePatch(scimBody(r))
	if err != nil {
		scimFail(w, err, scim.Groups)
		return
	}
	if p, ok := scim.GroupMemberPatch(ops); ok {
		g, eff, err := h.scimDB().SCIMPatchGroupMembers(providerID, id, p, !scimNoMembers(r), h.scimNow(), scimHeld(r))
		h.scimGroupWritten(w, r, providerID, g, eff, err)
		return
	}
	h.scimGroupWrite(w, r, providerID, id, func(cur *scim.Group) error {
		return scim.ApplyGroupPatch(cur, ops)
	})
}

// scimGroupDelete answers DELETE /scim/v2/Groups/{id}: 204.
func (h *handler) scimGroupDelete(w http.ResponseWriter, r *http.Request, providerID string) {
	id, ok := scimID(w, r)
	if !ok {
		return
	}
	eff, err := h.scimDB().SCIMDeleteGroup(providerID, id, h.scimNow(), scimHeld(r))
	if err != nil {
		scimFail(w, err, scim.Groups)
		return
	}
	h.scimAudit(r, providerID, eff)
	w.WriteHeader(http.StatusNoContent)
}

// Discovery (RFC 7644 § 4).

// scimServiceProviderConfig answers GET /scim/v2/ServiceProviderConfig.
func (h *handler) scimServiceProviderConfig(w http.ResponseWriter, r *http.Request, _ string) {
	scim.Write(w, http.StatusOK, scim.ServiceProviderConfig(scimBase(r, h)))
}

// scimResourceTypes answers GET /scim/v2/ResourceTypes.
func (h *handler) scimResourceTypes(w http.ResponseWriter, r *http.Request, _ string) {
	scim.Write(w, http.StatusOK, scim.ResourceTypes(scimBase(r, h)))
}

// scimResourceType answers GET /scim/v2/ResourceTypes/{name}: User or
// Group.
func (h *handler) scimResourceType(w http.ResponseWriter, r *http.Request, _ string) {
	scimOneOf(w, scim.ResourceTypes(scimBase(r, h)), r.PathValue("name"))
}

// scimSchemas answers GET /scim/v2/Schemas.
func (h *handler) scimSchemas(w http.ResponseWriter, r *http.Request, _ string) {
	scim.Write(w, http.StatusOK, scim.Schemas(scimBase(r, h)))
}

// scimSchema answers GET /scim/v2/Schemas/{name}: the user or group schema
// by its URN.
func (h *handler) scimSchema(w http.ResponseWriter, r *http.Request, _ string) {
	scimOneOf(w, scim.Schemas(scimBase(r, h)), r.PathValue("name"))
}

// scimOneOf answers the resource of the ListResponse list whose id is id,
// or 404.
func scimOneOf(w http.ResponseWriter, list map[string]any, id string) {
	resources, _ := list["Resources"].([]map[string]any)
	for _, res := range resources {
		if rid, _ := res["id"].(string); rid == id {
			scim.Write(w, http.StatusOK, res)
			return
		}
	}
	scimNotFound(w)
}

// scimOther answers every other path under /scim/v2/: /Bulk and /Me 501,
// as the endpoint offers neither, anything else 404.
func (h *handler) scimOther(w http.ResponseWriter, r *http.Request, _ string) {
	first, _, _ := strings.Cut(r.PathValue("path"), "/")
	switch {
	case strings.EqualFold(first, "Bulk"):
		scim.WriteError(w, &scim.Error{Status: http.StatusNotImplemented, Detail: "this endpoint offers no bulk operations"})
		return
	case strings.EqualFold(first, "Me"):
		scim.WriteError(w, &scim.Error{Status: http.StatusNotImplemented, Detail: "this endpoint offers no /Me"})
		return
	}
	scimNotFound(w)
}
