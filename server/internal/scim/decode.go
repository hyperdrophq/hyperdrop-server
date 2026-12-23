package scim

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
)

// decodeTolerant reads raw into dst the way every read of this package does:
// names match in any case, and attributes dst does not hold are skipped.
func decodeTolerant(raw []byte, dst any) error {
	return json.Unmarshal(raw, dst)
}

// entry is one member of a JSON object, its key as sent.
type entry struct {
	key   string
	value json.RawMessage
}

// objectEntries is raw's members in the order sent; ok is false when raw is
// not one JSON object. A path-less PATCH value is read through it, so two
// keys naming one attribute in different cases apply in a fixed order.
func objectEntries(raw []byte) (entries []entry, ok bool) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return nil, false
	}
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return nil, false
		}
		key, isKey := tok.(string)
		if !isKey {
			return nil, false
		}
		var v json.RawMessage
		if err := dec.Decode(&v); err != nil {
			return nil, false
		}
		entries = append(entries, entry{key, v})
	}
	if tok, err := dec.Token(); err != nil || tok != json.Delim('}') {
		return nil, false
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, false
	}
	return entries, true
}

// decodeObject reads body, which must be one JSON object, into dst. A
// malformed body is invalidSyntax; a known attribute of the wrong type is
// invalidValue.
func decodeObject(body []byte, dst any) *Error {
	trimmed := bytes.TrimLeft(body, " \t\r\n")
	if len(trimmed) == 0 || trimmed[0] != '{' || !json.Valid(body) {
		return invalidSyntax("the body is not one JSON object")
	}
	if err := decodeTolerant(body, dst); err != nil {
		var te *json.UnmarshalTypeError
		if errors.As(err, &te) {
			return invalidValue("%s has the wrong type", te.Field)
		}
		return invalidSyntax("the body is not one JSON object")
	}
	return nil
}

type emailBody struct {
	Value   json.RawMessage `json:"value"`
	Type    json.RawMessage `json:"type"`
	Primary json.RawMessage `json:"primary"`
}

type userBody struct {
	ExternalID  json.RawMessage `json:"externalId"`
	UserName    json.RawMessage `json:"userName"`
	DisplayName json.RawMessage `json:"displayName"`
	Name        json.RawMessage `json:"name"`
	Emails      json.RawMessage `json:"emails"`
	Active      json.RawMessage `json:"active"`
}

// readSent reads raw, a top-level string attribute of a body, into dst and
// marks it in sent: absent leaves both alone, null is "", and anything but a
// string is invalidValue.
func readSent(dst *string, sent *Attrs, a Attrs, field string, raw json.RawMessage) *Error {
	if len(raw) == 0 {
		return nil
	}
	*sent |= a
	if isNull(raw) {
		*dst = ""
		return nil
	}
	if decodeTolerant(raw, dst) != nil {
		return invalidValue("%s has the wrong type", field)
	}
	return nil
}

// DecodeUser reads a user from a POST or PUT body, already bounded by the
// caller to MaxBody. A bad userName, displayName or active is refused with
// an *Error; a bad externalId is held back as BadExternalID, read as "" and
// not marked sent (holdBadExternalID); a bad name part or email is dropped,
// read as "" and not marked sent. Sent holds every other attribute the body
// carried.
func DecodeUser(body []byte) (User, error) {
	var b userBody
	if e := decodeObject(body, &b); e != nil {
		return User{}, e
	}
	var u User
	for _, f := range []struct {
		dst   *string
		a     Attrs
		field string
		raw   json.RawMessage
	}{
		{&u.UserName, AttrUserName, "userName", b.UserName},
		{&u.DisplayName, AttrDisplayName, "displayName", b.DisplayName},
	} {
		if e := readSent(f.dst, &u.Sent, f.a, f.field, f.raw); e != nil {
			return User{}, e
		}
	}
	u.BadExternalID = readSent(&u.ExternalID, &u.Sent, AttrExternalID, "externalId", b.ExternalID)
	setName(&u, "replace", "", b.Name)
	if len(b.Emails) > 0 {
		setEmails(&u, "replace", b.Emails)
	}
	if len(b.Active) > 0 && !isNull(b.Active) {
		active, err := ParseActive(b.Active)
		if err != nil {
			return User{}, err
		}
		u.Active = &active
		u.Sent |= AttrActive
	}
	dropBlankName(User{}, &u)
	holdBadExternalID(User{}, &u)
	if e := checkUser(&u); e != nil {
		return User{}, e
	}
	return u, nil
}

// pickEmail is the address kept of an emails value, a list of entries or one
// entry, and the type it was sent with: of the usable addresses, the last
// one marked primary, else the first. An address is usable when it is a
// non-empty string within MaxEmail bytes that passes checkString; its type
// is kept when it is a string within MaxEmailType bytes that passes
// checkString, and is "" otherwise. dropped reports an entry or a list that
// was not readable or held an address that was not usable, as against a
// list that is empty or holds only empty values.
func pickEmail(raw json.RawMessage) (email, emailType string, dropped bool) {
	s := bytes.TrimSpace(raw)
	if len(s) == 0 || isNull(s) {
		return "", "", false
	}
	var list []json.RawMessage
	if s[0] == '{' {
		list = []json.RawMessage{s}
	} else if decodeTolerant(s, &list) != nil {
		return "", "", true
	}
	first, primary := -1, -1
	values, types := make([]string, len(list)), make([]string, len(list))
	for i, item := range list {
		var e emailBody
		if decodeTolerant(item, &e) != nil {
			dropped = true
			continue
		}
		var v string
		if len(e.Value) > 0 && !isNull(e.Value) && decodeTolerant(e.Value, &v) != nil {
			dropped = true
			continue
		}
		if v == "" {
			continue
		}
		if checkString("emails", v, MaxEmail) != nil {
			dropped = true
			continue
		}
		values[i] = v
		var typ string
		if len(e.Type) > 0 && decodeTolerant(e.Type, &typ) == nil && checkString("emails", typ, MaxEmailType) == nil {
			types[i] = typ
		}
		if first < 0 {
			first = i
		}
		if b, e := parseActive(e.Primary); e == nil && b {
			primary = i
		}
	}
	switch {
	case primary >= 0:
		return values[primary], types[primary], dropped
	case first >= 0:
		return values[first], types[first], dropped
	}
	return "", "", dropped
}

// ParseActive reads a boolean attribute in either shape a provider sends: the
// JSON boolean, or the string "true" or "false" in any case (Entra without
// its aadOptscim062020 flag). Anything else is invalidValue.
func ParseActive(raw json.RawMessage) (bool, error) {
	b, e := parseActive(raw)
	if e != nil {
		return false, e
	}
	return b, nil
}

func parseActive(raw json.RawMessage) (bool, *Error) {
	s := bytes.TrimSpace(raw)
	switch string(s) {
	case "true":
		return true, nil
	case "false":
		return false, nil
	}
	if len(s) > 0 && s[0] == '"' {
		var str string
		if decodeTolerant(s, &str) == nil {
			switch {
			case equalFold(str, "true"):
				return true, nil
			case equalFold(str, "false"):
				return false, nil
			}
		}
	}
	return false, invalidValue("a boolean is neither true nor false")
}

type groupBody struct {
	ExternalID  json.RawMessage `json:"externalId"`
	DisplayName json.RawMessage `json:"displayName"`
	Members     json.RawMessage `json:"members"`
}

// DecodeGroup reads a group from a POST or PUT body, already bounded by the
// caller to MaxBody. The refusal is an *Error. Sent holds every attribute
// the body carried, members null or empty included.
func DecodeGroup(body []byte) (Group, error) {
	var b groupBody
	if e := decodeObject(body, &b); e != nil {
		return Group{}, e
	}
	var g Group
	if e := readSent(&g.DisplayName, &g.Sent, AttrDisplayName, "displayName", b.DisplayName); e != nil {
		return Group{}, e
	}
	if e := readSent(&g.ExternalID, &g.Sent, AttrExternalID, "externalId", b.ExternalID); e != nil {
		return Group{}, e
	}
	members, e := readMembers(b.Members)
	if e != nil {
		return Group{}, e
	}
	g.Members = members
	if len(bytes.TrimSpace(b.Members)) > 0 {
		g.Sent |= AttrMembers
	}
	if e := checkGroup(&g); e != nil {
		return Group{}, e
	}
	return g, nil
}

type memberBody struct {
	Value json.RawMessage `json:"value"`
}

// readMembers is the ids a members value lists: an array of objects, or one
// object, each carrying its id in value. Each id is kept once, in the order
// sent; a value that is not a string holding a ValidID is dropped. Absent or
// null lists nobody; more than MaxMembers entries is invalidValue.
func readMembers(raw json.RawMessage) ([]string, *Error) {
	s := bytes.TrimSpace(raw)
	if len(s) == 0 || string(s) == "null" {
		return nil, nil
	}
	var list []memberBody
	if s[0] == '{' {
		var one memberBody
		if decodeTolerant(s, &one) != nil {
			return nil, invalidValue("members is not a list of members")
		}
		list = []memberBody{one}
	} else if decodeTolerant(s, &list) != nil {
		return nil, invalidValue("members is not a list of members")
	}
	if len(list) > MaxMembers {
		return nil, invalidValue("members lists more than %d members", MaxMembers)
	}
	ids := make([]string, 0, len(list))
	seen := make(map[string]bool, len(list))
	for _, m := range list {
		var id string
		if decodeTolerant(m.Value, &id) != nil || !ValidID(id) || seen[id] {
			continue
		}
		seen[id] = true
		ids = append(ids, id)
	}
	return ids, nil
}

// equalFold reports whether a and b are equal with ASCII letters in any case.
// Unlike strings.EqualFold it folds ASCII only, so the Kelvin sign is not a k.
func equalFold(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := 0; i < len(a); i++ {
		if lowerASCII(a[i]) != lowerASCII(b[i]) {
			return false
		}
	}
	return true
}

func lowerASCII(c byte) byte {
	if 'A' <= c && c <= 'Z' {
		return c + 'a' - 'A'
	}
	return c
}
