package scim

import (
	"bytes"
	"encoding/json"
	"slices"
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
// included. Any other path is skipped. Removing active, userName or
// displayName is mutability. On a refusal u is unchanged.
func ApplyUserPatch(u *User, ops []Op) error {
	next := *u
	for _, op := range ops {
		if e := applyOp(op, SchemaUser, func(op, path string, value json.RawMessage) *Error {
			return setUserAttr(&next, op, path, value)
		}); e != nil {
			return e
		}
	}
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
// Removing displayName is mutability. On a refusal g is unchanged.
func ApplyGroupPatch(g *Group, ops []Op) error {
	next := *g
	next.Members = slices.Clone(g.Members)
	for _, op := range ops {
		if e := applyOp(op, SchemaGroup, func(op, path string, value json.RawMessage) *Error {
			return setGroupAttr(&next, op, path, value)
		}); e != nil {
			return e
		}
	}
	if e := checkGroup(&next); e != nil {
		return e
	}
	*g = next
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
			return setString(&u.Email, "emails", MaxEmail, op, value)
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
	case equalFold(p.attr, "userName") && p.sub == "":
		if op == "remove" {
			return refuse("mutability", "userName cannot be removed")
		}
		return setString(&u.UserName, "userName", MaxString, op, value)
	case equalFold(p.attr, "displayName") && p.sub == "":
		if op == "remove" {
			return refuse("mutability", "displayName cannot be removed")
		}
		return setString(&u.DisplayName, "displayName", MaxString, op, value)
	case equalFold(p.attr, "externalId") && p.sub == "":
		return setString(&u.ExternalID, "externalId", MaxString, op, value)
	case equalFold(p.attr, "name"):
		return setName(u, op, p.sub, value)
	case equalFold(p.attr, "emails") && p.sub == "":
		return setEmails(u, op, value)
	}
	return nil
}

// setName applies an operation on name (sub "") or one of its
// sub-attributes.
func setName(u *User, op, sub string, value json.RawMessage) *Error {
	switch {
	case sub == "":
		if op == "remove" {
			u.GivenName, u.FamilyName, u.Formatted = "", "", ""
			return nil
		}
		if isNull(value) {
			return nil
		}
		entries, ok := objectEntries(value)
		if !ok {
			return invalidValue("name is not an object")
		}
		for _, en := range entries {
			if strings.ContainsAny(en.key, ".[") {
				continue
			}
			if e := setName(u, op, en.key, en.value); e != nil {
				return e
			}
		}
	case equalFold(sub, "givenName"):
		return setString(&u.GivenName, "name.givenName", MaxString, op, value)
	case equalFold(sub, "familyName"):
		return setString(&u.FamilyName, "name.familyName", MaxString, op, value)
	case equalFold(sub, "formatted"):
		return setString(&u.Formatted, "name.formatted", MaxString, op, value)
	}
	return nil
}

// setEmails applies an operation on emails as a whole: the address kept is
// chosen from the list as a create chooses it, and an add of a list with no
// address keeps the one held.
func setEmails(u *User, op string, value json.RawMessage) *Error {
	if op == "remove" || isNull(value) {
		u.Email = ""
		return nil
	}
	var list []emailBody
	s := bytes.TrimSpace(value)
	if len(s) > 0 && s[0] == '{' {
		var one emailBody
		if decodeTolerant(s, &one) != nil {
			return invalidValue("emails is not a list of addresses")
		}
		list = []emailBody{one}
	} else if decodeTolerant(s, &list) != nil {
		return invalidValue("emails is not a list of addresses")
	}
	email := pickEmail(list)
	if email == "" && op == "add" {
		return nil
	}
	if e := checkString("emails", email, MaxEmail); e != nil {
		return e
	}
	u.Email = email
	return nil
}

func setGroupAttr(g *Group, op, path string, value json.RawMessage) *Error {
	p, ok := parsePath(path, SchemaGroup)
	if !ok {
		return nil
	}
	if p.filtered {
		if op == "remove" && equalFold(p.attr, "members") && equalFold(p.fAttr, "value") && p.sub == "" {
			g.Members = slices.DeleteFunc(g.Members, func(m string) bool { return m == p.fValue })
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
		return setString(&g.DisplayName, "displayName", MaxString, op, value)
	case equalFold(p.attr, "externalId"):
		return setString(&g.ExternalID, "externalId", MaxString, op, value)
	case equalFold(p.attr, "members"):
		return setMembers(g, op, value)
	}
	return nil
}

// setMembers applies an operation on members as a whole.
func setMembers(g *Group, op string, value json.RawMessage) *Error {
	if op == "remove" && (len(bytes.TrimSpace(value)) == 0 || isNull(value)) {
		g.Members = nil
		return nil
	}
	ids, e := readMembers(value)
	if e != nil {
		return e
	}
	switch op {
	case "add":
		held := make(map[string]bool, len(g.Members))
		for _, m := range g.Members {
			held[m] = true
		}
		for _, id := range ids {
			if !held[id] {
				held[id] = true
				g.Members = append(g.Members, id)
			}
		}
	case "remove":
		gone := make(map[string]bool, len(ids))
		for _, id := range ids {
			gone[id] = true
		}
		g.Members = slices.DeleteFunc(g.Members, func(m string) bool { return gone[m] })
	case "replace":
		g.Members = ids
	}
	if len(g.Members) > MaxMembers {
		return invalidValue("members lists more than %d members", MaxMembers)
	}
	return nil
}

// setString applies an operation on one string attribute: remove, or a null
// value, clears it; add and replace set it to the value, which must be a
// string within max bytes and free of control characters.
func setString(dst *string, field string, max int, op string, value json.RawMessage) *Error {
	if op == "remove" || isNull(value) {
		*dst = ""
		return nil
	}
	var s string
	if decodeTolerant(value, &s) != nil {
		return invalidValue("%s is not a string", field)
	}
	if e := checkString(field, s, max); e != nil {
		return e
	}
	*dst = s
	return nil
}

func isNull(value json.RawMessage) bool {
	return string(bytes.TrimSpace(value)) == "null"
}
