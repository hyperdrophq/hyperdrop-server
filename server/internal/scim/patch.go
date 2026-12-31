package scim

import (
	"bytes"
	"encoding/json"
	"strings"
)

// Op is one PATCH operation (RFC 7644 § 3.5.2). Op is "add", "replace" or
// "remove", lowercased; Path is "" for an operation on the resource itself.
type Op struct {
	Op    string          `json:"op"`
	Path  string          `json:"path"`
	Value json.RawMessage `json:"value"`
}

type patchBody struct {
	Operations []Op `json:"Operations"`
}

// DecodePatch reads a PATCH body's operations, already bounded by the caller
// to MaxBody. An op other than add, replace or remove, in any case, is
// invalidSyntax; more than MaxOps operations is invalidValue.
func DecodePatch(body []byte) ([]Op, error) {
	var b patchBody
	if e := decodeObject(body, &b); e != nil {
		return nil, invalidSyntax("the body is not a PatchOp message")
	}
	if len(b.Operations) > MaxOps {
		return nil, invalidValue("a patch carries at most %d operations", MaxOps)
	}
	for i := range b.Operations {
		op := &b.Operations[i]
		op.Op = strings.ToLower(strings.TrimSpace(op.Op))
		if op.Op != "add" && op.Op != "replace" && op.Op != "remove" {
			return nil, invalidSyntax("operation %d is not add, replace or remove", i+1)
		}
		op.Path = strings.TrimSpace(op.Path)
	}
	return b.Operations, nil
}

// ApplyUserPatch applies ops to u in order. The paths it reads are active,
// userName, externalId, displayName, name and its givenName, familyName and
// formatted, emails, and emails[type eq "work"].value; a path-less add or
// replace whose value is an object applies each of its keys, dotted keys
// included. Any other path is skipped.
//
// A bad value of active, userName or displayName refuses the whole patch,
// except a displayName that shows nothing, which is dropped (dropBlankName),
// and so does removing active or userName; on a refusal u is unchanged. A
// bad externalId sent by any operation is held back: u keeps the externalId
// it had and carries the refusal as BadExternalID (holdBadExternalID). A bad
// value of a name part or the email is dropped, leaving the attribute as it
// was, and the rest of the patch still applies, so a disable is never lost
// to a malformed name sent beside it. u.Sent gains every attribute the
// patch set or cleared (a remove marks its attribute sent empty); a dropped
// or held value marks nothing.
func ApplyUserPatch(u *User, ops []Op) error {
	next := *u
	for _, op := range ops {
		if e := applyOp(op, SchemaUser, func(op, path string, value json.RawMessage) *Error {
			return setUserAttr(&next, op, path, value)
		}); e != nil {
			return e
		}
	}
	dropBlankName(*u, &next)
	holdBadExternalID(*u, &next)
	if e := checkUser(&next); e != nil {
		return e
	}
	*u = next
	return nil
}

// ApplyGroupPatch applies ops to g in order. The paths it reads are
// displayName, externalId, members (add: the union; remove with a value: the
// difference; remove without one: nobody; replace: the list) and
// members[value eq "<id>"] with remove; a path-less add or replace whose
// value is an object applies each of its keys. Any other path is skipped.
// A bad displayName or externalId, removing displayName, or more than
// MaxMembers members refuses the whole patch; on a refusal g is unchanged.
// g.Sent gains every attribute the patch set or cleared.
func ApplyGroupPatch(g *Group, ops []Op) error {
	next := groupPatch{g: *g, members: newMemberSet(g.Members)}
	for _, op := range ops {
		if e := applyOp(op, SchemaGroup, func(op, path string, value json.RawMessage) *Error {
			return next.set(op, path, value)
		}); e != nil {
			return e
		}
	}
	if next.membersChanged {
		next.g.Members = next.members.list()
		next.g.Sent |= AttrMembers
	}
	if e := checkGroup(&next.g); e != nil {
		return e
	}
	*g = next.g
	return nil
}

// applyOp runs one operation through set: once for its path, or, path-less,
// once for each key of its object value.
func applyOp(op Op, schema string, set func(op, path string, value json.RawMessage) *Error) *Error {
	if op.Path != "" {
		return set(op.Op, op.Path, op.Value)
	}
	if op.Op == "remove" {
		return refuse("noTarget", "a remove names a path")
	}
	entries, ok := objectEntries(op.Value)
	if !ok {
		return invalidValue("an operation without a path carries an object")
	}
	for _, en := range entries {
		if e := set(op.Op, stripSchema(en.key, schema), en.value); e != nil {
			return e
		}
	}
	return nil
}

func setUserAttr(u *User, op, path string, value json.RawMessage) *Error {
	p, ok := parsePath(path, SchemaUser)
	if !ok {
		return nil
	}
	if p.filtered {
		if equalFold(p.attr, "emails") && equalFold(p.fAttr, "type") && equalFold(p.fValue, "work") && equalFold(p.sub, "value") {
			if setOptional(&u.Email, MaxEmail, op, value) {
				u.EmailType = "work"
				if u.Email == "" {
					u.EmailType = ""
				}
				u.Sent |= AttrEmail
			}
		}
		return nil
	}
	switch {
	case equalFold(p.attr, "active") && p.sub == "":
		if op == "remove" {
			return refuse("mutability", "active cannot be removed")
		}
		active, e := parseActive(value)
		if e != nil {
			return e
		}
		u.Active = &active
		u.Sent |= AttrActive
	case equalFold(p.attr, "userName") && p.sub == "":
		if op == "remove" {
			return refuse("mutability", "userName cannot be removed")
		}
		return setChecked(&u.UserName, &u.Sent, AttrUserName, "userName", op, value)
	case equalFold(p.attr, "displayName") && p.sub == "":
		return setChecked(&u.DisplayName, &u.Sent, AttrDisplayName, "displayName", op, value)
	case equalFold(p.attr, "externalId") && p.sub == "":
		if e := setChecked(&u.ExternalID, &u.Sent, AttrExternalID, "externalId", op, value); e != nil {
			u.BadExternalID = e
		}
	case equalFold(p.attr, "name"):
		setName(u, op, p.sub, value)
	case equalFold(p.attr, "emails") && p.sub == "":
		setEmails(u, op, value)
	}
	return nil
}

// setName applies an operation on name (sub "") or one of its parts. Only
// givenName, familyName and formatted are read, one level deep: any other key
// of a name object is skipped unread, however deeply it nests.
func setName(u *User, op, sub string, value json.RawMessage) {
	if sub != "" {
		setNamePart(u, op, sub, value)
		return
	}
	if op == "remove" {
		u.GivenName, u.FamilyName, u.Formatted = "", "", ""
		u.Sent |= AttrGivenName | AttrFamilyName | AttrFormatted
		return
	}
	entries, ok := objectEntries(value)
	if !ok {
		return
	}
	for _, en := range entries {
		setNamePart(u, op, en.key, en.value)
	}
}

func setNamePart(u *User, op, part string, value json.RawMessage) {
	for _, f := range []struct {
		name string
		dst  *string
		a    Attrs
	}{{"givenName", &u.GivenName, AttrGivenName}, {"familyName", &u.FamilyName, AttrFamilyName}, {"formatted", &u.Formatted, AttrFormatted}} {
		if equalFold(part, f.name) {
			if setOptional(f.dst, MaxString, op, value) {
				u.Sent |= f.a
			}
			return
		}
	}
}

// setEmails applies an operation on emails as a whole. The address kept,
// and its type, are chosen from the value as a create chooses them; a
// replace by a list with no address clears the email, unless an entry was
// dropped as unusable, which leaves it as it was, as does an add with no
// usable address. The email is marked sent when the operation set or
// cleared it.
func setEmails(u *User, op string, value json.RawMessage) {
	if op == "remove" || isNull(value) {
		u.Email, u.EmailType = "", ""
		u.Sent |= AttrEmail
		return
	}
	email, emailType, dropped := pickEmail(value)
	switch {
	case email != "":
		u.Email, u.EmailType = email, emailType
		u.Sent |= AttrEmail
	case op == "replace" && !dropped:
		u.Email, u.EmailType = "", ""
		u.Sent |= AttrEmail
	}
}

// groupPatch is a group while a patch applies to it, its members held as a
// memberSet so each operation costs its own size, never the group's.
type groupPatch struct {
	g              Group
	members        *memberSet
	membersChanged bool
}

func (gp *groupPatch) set(op, path string, value json.RawMessage) *Error {
	p, ok := parsePath(path, SchemaGroup)
	if !ok {
		return nil
	}
	if p.filtered {
		if op == "remove" && equalFold(p.attr, "members") && equalFold(p.fAttr, "value") && p.sub == "" {
			gp.members.remove(p.fValue)
			gp.membersChanged = true
		}
		return nil
	}
	if p.sub != "" {
		return nil
	}
	switch {
	case equalFold(p.attr, "displayName"):
		if op == "remove" {
			return refuse("mutability", "displayName cannot be removed")
		}
		return setChecked(&gp.g.DisplayName, &gp.g.Sent, AttrDisplayName, "displayName", op, value)
	case equalFold(p.attr, "externalId"):
		return setChecked(&gp.g.ExternalID, &gp.g.Sent, AttrExternalID, "externalId", op, value)
	case equalFold(p.attr, "members"):
		gp.membersChanged = true
		return gp.setMembers(op, value)
	}
	return nil
}

// setMembers applies an operation on members as a whole.
func (gp *groupPatch) setMembers(op string, value json.RawMessage) *Error {
	if op == "remove" && (len(bytes.TrimSpace(value)) == 0 || isNull(value)) {
		gp.members = newMemberSet(nil)
		return nil
	}
	ids, e := readMembers(value)
	if e != nil {
		return e
	}
	switch op {
	case "add":
		for _, id := range ids {
			gp.members.add(id)
		}
	case "remove":
		for _, id := range ids {
			gp.members.remove(id)
		}
	case "replace":
		gp.members = newMemberSet(ids)
	}
	if gp.members.len() > MaxMembers {
		return invalidValue("members lists more than %d members", MaxMembers)
	}
	return nil
}

// memberSet is a member list under edit: the ids in the order they joined,
// a removed one left as "" in order, and where each present id sits.
type memberSet struct {
	order []string
	at    map[string]int
}

func newMemberSet(ids []string) *memberSet {
	m := &memberSet{order: make([]string, 0, len(ids)), at: make(map[string]int, len(ids))}
	for _, id := range ids {
		m.add(id)
	}
	return m
}

func (m *memberSet) add(id string) {
	if _, ok := m.at[id]; !ok {
		m.at[id] = len(m.order)
		m.order = append(m.order, id)
	}
}

func (m *memberSet) remove(id string) {
	if i, ok := m.at[id]; ok {
		m.order[i] = ""
		delete(m.at, id)
	}
}

func (m *memberSet) len() int { return len(m.at) }

func (m *memberSet) list() []string {
	out := make([]string, 0, len(m.at))
	for _, id := range m.order {
		if id != "" {
			out = append(out, id)
		}
	}
	return out
}

// setChecked applies an operation on a string attribute a request is
// refused for, and marks a in sent when it applies: remove, or a null value,
// clears it; add and replace set it to the value, which must be a string that
// passes checkString within MaxString bytes, or the operation is
// invalidValue. A value that shows nothing (invisible) is left to the check
// of the whole resource: refused there (checkUser, checkGroup), or, as a
// person's displayName, dropped (dropBlankName).
func setChecked(dst *string, sent *Attrs, a Attrs, field, op string, value json.RawMessage) *Error {
	if op == "remove" || isNull(value) {
		*dst = ""
		*sent |= a
		return nil
	}
	var s string
	if decodeTolerant(value, &s) != nil {
		return invalidValue("%s is not a string", field)
	}
	if !invisible(s) {
		if e := checkString(field, s, MaxString); e != nil {
			return e
		}
	}
	*dst = s
	*sent |= a
	return nil
}

// setOptional applies an operation on a string attribute whose bad value is
// dropped, and reports whether it applied: remove, or a null value, clears
// it; add and replace set it to the value when it is a string that passes
// checkString within max bytes, and otherwise leave it as it was.
func setOptional(dst *string, max int, op string, value json.RawMessage) bool {
	if op == "remove" || isNull(value) {
		*dst = ""
		return true
	}
	var s string
	if decodeTolerant(value, &s) != nil || checkString("", s, max) != nil {
		return false
	}
	*dst = s
	return true
}

func isNull(value json.RawMessage) bool {
	return string(bytes.TrimSpace(value)) == "null"
}
