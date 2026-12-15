package scim

import (
	"net/url"
	"strconv"
	"strings"
)

// Filter is the one filter a list request may carry: Attr equal to Value.
// Attr is canonical: "userName", "externalId", "id" or "displayName". The
// zero Filter is no filter.
type Filter struct {
	Attr, Value string
}

// filterable is each resource's filterable attributes, canonically spelled.
var filterable = map[Resource][]string{
	Users:  {"userName", "externalId", "id"},
	Groups: {"displayName", "externalId", "id"},
}

// schemaOf is r's core schema URN, the prefix a fully qualified attribute
// name carries.
func schemaOf(r Resource) string {
	if r == Groups {
		return SchemaGroup
	}
	return SchemaUser
}

// stripSchema is name without a leading "<schema>:", the schema matched in
// any case (RFC 7644 § 3.10: a fully qualified name of a core attribute
// names the same attribute).
func stripSchema(name, schema string) string {
	if len(name) > len(schema) && name[len(schema)] == ':' && equalFold(name[:len(schema)], schema) {
		return name[len(schema)+1:]
	}
	return name
}

// ParseFilter reads a list request's filter: `<attr> eq "<JSON string>"`,
// the attribute one of r's filterable attributes and both it and the operator
// in any case, with any spaces around the tokens, at most MaxFilter bytes.
// An empty or all-space filter is no filter. Any other shape or attribute is
// 400 invalidFilter, naming the byte where the filter went wrong.
func ParseFilter(s string, r Resource) (Filter, error) {
	if len(s) > MaxFilter {
		return Filter{}, invalidFilter("the filter is longer than %d bytes", MaxFilter)
	}
	if skipSpaces(s, 0) == len(s) {
		return Filter{}, nil
	}
	attr, value, end, e := scanEq(s, 0)
	if e != nil {
		return Filter{}, e
	}
	if end = skipSpaces(s, end); end != len(s) {
		return Filter{}, invalidFilter("only one comparison is supported: unexpected text at byte %d", end)
	}
	attr = stripSchema(attr, schemaOf(r))
	for _, a := range filterable[r] {
		if equalFold(attr, a) {
			return Filter{Attr: a, Value: value}, nil
		}
	}
	return Filter{}, invalidFilter("the attribute at byte %d cannot be filtered on", skipSpaces(s, 0))
}

func isSpace(c byte) bool { return c == ' ' || c == '\t' }

func skipSpaces(s string, i int) int {
	for i < len(s) && isSpace(s[i]) {
		i++
	}
	return i
}

// isNameByte reports whether c may appear in an attribute name: RFC 7643
// § 2.1's name characters, a sub-attribute's dot, a schema URN's colon and
// the "$" of "$ref".
func isNameByte(c byte) bool {
	return 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' ||
		c == '-' || c == '_' || c == '.' || c == ':' || c == '$'
}

// scanEq reads `<attr> eq "<JSON string>"` from s at byte i, spaces allowed
// before each token, and answers the attribute as spelled, the decoded
// string and the byte after its closing quote.
func scanEq(s string, i int) (attr, value string, end int, e *Error) {
	i = skipSpaces(s, i)
	start := i
	for i < len(s) && isNameByte(s[i]) {
		i++
	}
	if i == start {
		return "", "", 0, invalidFilter("expected an attribute name at byte %d", start)
	}
	attr = s[start:i]
	if i >= len(s) || !isSpace(s[i]) {
		return "", "", 0, invalidFilter("expected a space at byte %d", i)
	}
	i = skipSpaces(s, i)
	opStart := i
	for i < len(s) && ('a' <= lowerASCII(s[i]) && lowerASCII(s[i]) <= 'z') {
		i++
	}
	if !equalFold(s[opStart:i], "eq") {
		return "", "", 0, invalidFilter("only eq is supported: expected eq at byte %d", opStart)
	}
	if i >= len(s) || !isSpace(s[i]) {
		return "", "", 0, invalidFilter("expected a space at byte %d", i)
	}
	i = skipSpaces(s, i)
	if i >= len(s) || s[i] != '"' {
		return "", "", 0, invalidFilter("expected a quoted string at byte %d", i)
	}
	open := i
	for i++; i < len(s) && s[i] != '"'; i++ {
		if s[i] == '\\' {
			i++
		}
	}
	if i >= len(s) {
		return "", "", 0, invalidFilter("the string at byte %d is not closed", open)
	}
	i++
	if decodeTolerant([]byte(s[open:i]), &value) != nil {
		return "", "", 0, invalidFilter("the string at byte %d is not a JSON string", open)
	}
	return attr, value, i, nil
}

// patchPath is a PATCH path: attr, an optional `[<fAttr> eq "<fValue>"]`
// value filter, and an optional sub-attribute after a dot.
type patchPath struct {
	attr, sub     string
	filtered      bool
	fAttr, fValue string
}

// parsePath reads a PATCH path, a leading core schema URN dropped. ok is
// false for a path of any other shape, which the patch skips.
func parsePath(p, schema string) (path patchPath, ok bool) {
	p = stripSchema(strings.TrimSpace(p), schema)
	bracket := strings.IndexByte(p, '[')
	if bracket < 0 {
		path.attr, path.sub, _ = strings.Cut(p, ".")
		return path, path.attr != "" && !strings.ContainsAny(path.attr, ":]") && !strings.ContainsAny(path.sub, ".[]:")
	}
	path.attr = p[:bracket]
	fAttr, fValue, end, e := scanEq(p, bracket+1)
	if e != nil {
		return patchPath{}, false
	}
	end = skipSpaces(p, end)
	if end >= len(p) || p[end] != ']' {
		return patchPath{}, false
	}
	rest := p[end+1:]
	switch {
	case rest == "":
	case rest[0] == '.':
		path.sub = rest[1:]
	default:
		return patchPath{}, false
	}
	path.filtered, path.fAttr, path.fValue = true, fAttr, fValue
	return path, path.attr != "" && !strings.ContainsAny(path.attr, ".:") && !strings.ContainsAny(path.sub, ".[]:")
}

// Page is the slice of a list a request asks for: StartIndex is 1-based,
// between 1 and MaxStartIndex, Count between 0 and MaxCount.
type Page struct {
	StartIndex, Count int
}

// MaxStartIndex is the highest startIndex a page carries: one past the most
// people a login keeps (250,000), so a larger one, which can only be past the
// end and answer an empty page, is read as it, and arithmetic on it cannot
// overflow.
const MaxStartIndex = 250_001

// ParsePage reads startIndex and count (RFC 7644 § 3.4.2.4), their names in
// any case. count absent is DefaultCount, negative is 0, above MaxCount
// (however large) is MaxCount; startIndex absent or below 1 is 1, above
// MaxStartIndex is MaxStartIndex. A value that is not an integer is 400
// invalidValue.
func ParsePage(q url.Values) (Page, error) {
	p := Page{StartIndex: 1, Count: DefaultCount}
	if s := queryValue(q, "startIndex"); s != "" {
		n, ok := parseClamped(s, 1, MaxStartIndex)
		if !ok {
			return Page{}, invalidValue("startIndex is not an integer")
		}
		p.StartIndex = n
	}
	if s := queryValue(q, "count"); s != "" {
		n, ok := parseClamped(s, 0, MaxCount)
		if !ok {
			return Page{}, invalidValue("count is not an integer")
		}
		p.Count = n
	}
	return p, nil
}

// parseClamped reads s, a decimal integer of any size, as a value between lo
// and hi. ok is false when s is not an integer.
func parseClamped(s string, lo, hi int) (n int, ok bool) {
	n, err := strconv.Atoi(s)
	if err != nil {
		if ne, isNum := err.(*strconv.NumError); !isNum || ne.Err != strconv.ErrRange {
			return 0, false
		}
		if strings.HasPrefix(s, "-") {
			return lo, true
		}
		return hi, true
	}
	return min(max(n, lo), hi), true
}

// queryValue is q's first value of name, matched exactly, else in any case.
func queryValue(q url.Values, name string) string {
	if v, ok := q[name]; ok && len(v) > 0 {
		return v[0]
	}
	for k, v := range q {
		if equalFold(k, name) && len(v) > 0 {
			return v[0]
		}
	}
	return ""
}

// Excludes reports whether the request's excludedAttributes lists attr: in
// any case, alone or fully qualified, among values separated by commas.
func Excludes(q url.Values, attr string) bool {
	for k, values := range q {
		if !equalFold(k, "excludedAttributes") {
			continue
		}
		for _, v := range values {
			for _, a := range strings.Split(v, ",") {
				a = strings.TrimSpace(a)
				if i := strings.LastIndexByte(a, ':'); i >= 0 {
					a = a[i+1:]
				}
				if equalFold(a, attr) {
					return true
				}
			}
		}
	}
	return false
}
