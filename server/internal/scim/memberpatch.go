package scim

import (
	"bytes"
	"encoding/json"
	"slices"
)

// MemberPatch is a group PATCH every operation of which adds members or
// removes members it names (by a list of values or members[value eq
// "<id>"]), or is refused before it changes anything: GroupMemberPatch
// reads it from the operations, and Apply runs it against a group's stored
// members asking only about the ids it names, so its work follows the
// patch's size, never the group's.
type MemberPatch struct {
	steps []memberStep
}

// memberStep is one operation of a MemberPatch, in order: ids added (add)
// or removed, the group's size checked against MaxMembers after it when
// checked; or err, the refusal the operation answers, which ends the patch.
type memberStep struct {
	add     bool
	ids     []string
	checked bool
	err     *Error
}

// errOtherOp stops GroupMemberPatch at an operation a MemberPatch does not
// hold; it is never answered.
var errOtherOp = &Error{}

// GroupMemberPatch reads ops as a MemberPatch, reading every operation as
// ApplyGroupPatch reads it. ok is false when ops hold no operation, or one
// that does anything else: a replace of members, a remove of every member,
// any other attribute or path, including one ApplyGroupPatch skips. Those
// patches are ApplyGroupPatch's alone. An operation ApplyGroupPatch refuses
// ends the patch with its refusal, as it ends ApplyGroupPatch.
func GroupMemberPatch(ops []Op) (p MemberPatch, ok bool) {
	for _, op := range ops {
		e := applyOp(op, SchemaGroup, func(op, path string, value json.RawMessage) *Error {
			s, e := memberStepOf(op, path, value)
			if e == nil {
				p.steps = append(p.steps, s)
			}
			return e
		})
		if e == errOtherOp {
			return MemberPatch{}, false
		}
		if e != nil {
			p.steps = append(p.steps, memberStep{err: e})
			break
		}
	}
	return p, len(p.steps) > 0
}

// memberStepOf is the step of one operation on path, errOtherOp when it is
// none, or the refusal ApplyGroupPatch answers for it.
func memberStepOf(op, path string, value json.RawMessage) (memberStep, *Error) {
	p, ok := parsePath(path, SchemaGroup)
	if !ok || !equalFold(p.attr, "members") || p.sub != "" {
		return memberStep{}, errOtherOp
	}
	if p.filtered {
		if op != "remove" || !equalFold(p.fAttr, "value") {
			return memberStep{}, errOtherOp
		}
		return memberStep{ids: []string{p.fValue}}, nil
	}
	if op == "replace" || op == "remove" && (len(bytes.TrimSpace(value)) == 0 || isNull(value)) {
		return memberStep{}, errOtherOp
	}
	ids, e := readMembers(value)
	if e != nil {
		return memberStep{}, e
	}
	return memberStep{add: op == "add", ids: ids, checked: true}, nil
}

// IDs is every id the patch names, once each, in the order it names them.
func (p MemberPatch) IDs() []string {
	var out []string
	seen := map[string]bool{}
	for _, s := range p.steps {
		for _, id := range s.ids {
			if !seen[id] {
				seen[id] = true
				out = append(out, id)
			}
		}
	}
	return out
}

// Apply runs the patch as ApplyGroupPatch runs it on g, a group of count
// members, of which has reports whether each id the patch names (IDs) is
// one; g's own members are not read. It answers the ids the patch adds that
// were no member and the members it removes, each once and sorted, or
// ApplyGroupPatch's refusal for the same group: the same operation refused
// with the same error, or g's displayName or externalId refused as
// checkGroup refuses them.
func (p MemberPatch) Apply(g Group, count int, has func(id string) bool) (add, remove []string, err error) {
	now := map[string]bool{}
	member := func(id string) bool {
		if in, ok := now[id]; ok {
			return in
		}
		return has(id)
	}
	for _, s := range p.steps {
		if s.err != nil {
			return nil, nil, s.err
		}
		for _, id := range s.ids {
			if member(id) == s.add {
				continue
			}
			now[id] = s.add
			if s.add {
				count++
			} else {
				count--
			}
		}
		if s.checked && count > MaxMembers {
			return nil, nil, invalidValue("members lists more than %d members", MaxMembers)
		}
	}
	g.Members = nil
	if e := checkGroup(&g); e != nil {
		return nil, nil, e
	}
	if count > MaxMembers {
		return nil, nil, invalidValue("members lists more than %d members", MaxMembers)
	}
	for id, in := range now {
		switch {
		case in == has(id):
		case in:
			add = append(add, id)
		default:
			remove = append(remove, id)
		}
	}
	slices.Sort(add)
	slices.Sort(remove)
	return add, remove, nil
}
