// Package scim reads what a SCIM 2.0 client (an identity provider pushing
// its directory) sends, and writes what that client expects back (RFC 7643,
// RFC 7644). It holds no storage and no handler, and imports nothing of the
// server's: storage and the endpoint build on it.
//
// It reads bytes an outsider chose, so every string and list it accepts is
// bounded, and every refusal is an *Error in the protocol's own shape.
//
// It is the server's one tolerant decoder. Attribute names match in any case
// (RFC 7643 § 2.1), and unknown attributes, schemas and extension objects are
// skipped, because providers send more than this server keeps and spell
// structural names in the case they choose. Every read goes through
// decode.go's two helpers, which TestTheOneTolerantDecoder pins.
package scim

import (
	"fmt"
	"slices"
	"unicode"
	"unicode/utf8"
)

// The bounds on what a request may carry.
const (
	MaxBody      = 1 << 20 // bytes of a request body; the caller reads no more
	MaxCount     = 200     // resources in one page of a list
	DefaultCount = 100     // resources in a page when count is absent
	MaxFilter    = 1024    // bytes of a filter
	MaxString    = 256     // bytes of a string attribute other than the email
	MaxEmail     = 320     // bytes of an email address
	MaxEmailType = 64      // bytes of an email's type; a longer one is not kept
	MaxOps       = 1000    // operations in one PATCH
	MaxMembers   = 100_000 // entries in one members list
)

// The schema and message URNs (RFC 7643 § 8.7, RFC 7644 § 3.1, § 4).
const (
	SchemaUser                  = "urn:ietf:params:scim:schemas:core:2.0:User"
	SchemaGroup                 = "urn:ietf:params:scim:schemas:core:2.0:Group"
	SchemaPatchOp               = "urn:ietf:params:scim:api:messages:2.0:PatchOp"
	SchemaList                  = "urn:ietf:params:scim:api:messages:2.0:ListResponse"
	SchemaError                 = "urn:ietf:params:scim:api:messages:2.0:Error"
	SchemaServiceProviderConfig = "urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"
	SchemaResourceType          = "urn:ietf:params:scim:schemas:core:2.0:ResourceType"
	SchemaSchema                = "urn:ietf:params:scim:schemas:core:2.0:Schema"
)

// User is what this server keeps of a SCIM user. ID is the id this server
// assigned; a body's own id is never read into it. EmailType is the type
// Email was sent with ("" when it came with none), set and sent with it
// (AttrEmail). Sent is the attributes the request carried: a body's as
// sent, a patch's as it touched them. BadExternalID is the refusal an
// externalId the request sent earns when it is not a string, is longer than
// MaxString or holds a control or format character (holdBadExternalID);
// ExternalID and Sent then hold the value as it was, as if the request never
// named it. Whether it refuses the request is the caller's to decide: the
// externalId must be good only where it is what a person is matched by.
type User struct {
	ID, ExternalID, UserName, DisplayName, GivenName, FamilyName, Formatted, Email string
	EmailType                                                                      string
	Active                                                                         *bool // nil: not sent
	Sent                                                                           Attrs
	BadExternalID                                                                  *Error
}

// Group is what this server keeps of a SCIM group. Members are the SCIM ids
// of its users, each a ValidID, each once, in the order sent. Sent is the
// attributes the request carried.
type Group struct {
	ID, ExternalID, DisplayName string
	Members                     []string
	Sent                        Attrs
}

// Attrs is a set of the attributes of a user or group a request carried. An
// attribute sent empty (null, an empty string, a remove) is in the set with
// its value ""; one the request left out is not, and keeps the value it had
// (Merge).
type Attrs uint16

// The attributes Attrs holds.
const (
	AttrUserName Attrs = 1 << iota
	AttrExternalID
	AttrDisplayName
	AttrGivenName
	AttrFamilyName
	AttrFormatted
	AttrEmail
	AttrActive
	AttrMembers
)

// Has reports whether s holds every attribute of a.
func (s Attrs) Has(a Attrs) bool { return s&a == a }

// Merge sets on u each attribute next carried (next.Sent) to next's value
// and leaves every other as it is; u.Sent gains next.Sent, and u takes
// next's BadExternalID when it has one. ID is never copied.
func (u *User) Merge(next User) {
	for _, f := range []struct {
		a        Attrs
		dst, src *string
	}{
		{AttrUserName, &u.UserName, &next.UserName}, {AttrExternalID, &u.ExternalID, &next.ExternalID},
		{AttrDisplayName, &u.DisplayName, &next.DisplayName}, {AttrGivenName, &u.GivenName, &next.GivenName},
		{AttrFamilyName, &u.FamilyName, &next.FamilyName}, {AttrFormatted, &u.Formatted, &next.Formatted},
		{AttrEmail, &u.Email, &next.Email}, {AttrEmail, &u.EmailType, &next.EmailType},
	} {
		if next.Sent.Has(f.a) {
			*f.dst = *f.src
		}
	}
	if next.Sent.Has(AttrActive) && next.Active != nil {
		active := *next.Active
		u.Active = &active
	}
	u.Sent |= next.Sent
	if next.BadExternalID != nil {
		u.BadExternalID = next.BadExternalID
	}
}

// Merge sets on g each attribute next carried (next.Sent) to next's value
// and leaves every other as it is; g.Sent gains next.Sent. ID is never
// copied.
func (g *Group) Merge(next Group) {
	if next.Sent.Has(AttrDisplayName) {
		g.DisplayName = next.DisplayName
	}
	if next.Sent.Has(AttrExternalID) {
		g.ExternalID = next.ExternalID
	}
	if next.Sent.Has(AttrMembers) {
		g.Members = slices.Clone(next.Members)
	}
	g.Sent |= next.Sent
}

// Resource names the kind of resource a request is about.
type Resource int

const (
	Users Resource = iota + 1
	Groups
)

// ValidID reports whether id is a lowercase UUIDv4 (RFC 9562 § 5.4), the only
// shape of id this server assigns. An id in a path or a member value names a
// row only after it passes.
func ValidID(id string) bool {
	if len(id) != 36 {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		switch i {
		case 8, 13, 18, 23:
			if c != '-' {
				return false
			}
		case 14:
			if c != '4' {
				return false
			}
		case 19:
			if c != '8' && c != '9' && c != 'a' && c != 'b' {
				return false
			}
		default:
			if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
				return false
			}
		}
	}
	return true
}

// Error is a refusal in RFC 7644 § 3.12's shape. Type is the scimType
// ("invalidFilter", "uniqueness", "mutability", "invalidSyntax",
// "invalidValue", "invalidPath", "noTarget"), "" for none. Detail never
// repeats a value the client sent.
type Error struct {
	Status       int
	Type, Detail string
}

func (e *Error) Error() string {
	if e.Type == "" {
		return fmt.Sprintf("scim %d: %s", e.Status, e.Detail)
	}
	return fmt.Sprintf("scim %d %s: %s", e.Status, e.Type, e.Detail)
}

func refuse(scimType, format string, args ...any) *Error {
	return &Error{Status: 400, Type: scimType, Detail: fmt.Sprintf(format, args...)}
}

func invalidValue(format string, args ...any) *Error { return refuse("invalidValue", format, args...) }
func invalidSyntax(format string, args ...any) *Error {
	return refuse("invalidSyntax", format, args...)
}
func invalidFilter(format string, args ...any) *Error {
	return refuse("invalidFilter", format, args...)
}

// checkString refuses s, the value of field, when it is longer than max
// bytes or holds a control character (category Cc) or a format character
// (category Cf, such as U+202E RIGHT-TO-LEFT OVERRIDE, which would let a name
// shown to an administrator read as another). The two joiners, U+200C ZERO
// WIDTH NON-JOINER and U+200D ZERO WIDTH JOINER, are allowed: Persian and
// Indic names need the first, emoji sequences the second.
func checkString(field, s string, max int) *Error {
	if len(s) > max {
		return invalidValue("%s is longer than %d bytes", field, max)
	}
	for i := 0; i < len(s); {
		r, n := utf8.DecodeRuneInString(s[i:])
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) && r != '\u200c' && r != '\u200d' {
			return invalidValue("%s holds a control or format character", field)
		}
		i += n
	}
	return nil
}

// checkUser refuses a user missing its userName, whose userName has no
// visible character (invisible), or whose userName or displayName is out of
// bounds. With active, these are the only attributes a request is refused
// for here: tolerant means ignored, not refused, so a bad value of any other
// kept attribute is dropped where it is read, a displayName that shows
// nothing is dropped before this check (dropBlankName), and a bad externalId
// is held back for the caller (holdBadExternalID).
func checkUser(u *User) *Error {
	if isBlank(u.UserName) {
		return invalidValue("userName is required")
	}
	if invisible(u.UserName) {
		return invalidValue("userName has no visible character")
	}
	for _, f := range []struct {
		name, value string
		max         int
	}{
		{"userName", u.UserName, MaxString},
		{"displayName", u.DisplayName, MaxString},
	} {
		if e := checkString(f.name, f.value, f.max); e != nil {
			return e
		}
	}
	return nil
}

// dropBlankName drops next's displayName when it shows nothing (invisible):
// next keeps was's displayName and whether it was sent, as if the request
// never named it. A provider that composes a blank name for a person keeps
// every other attribute it sends, so a leaver's active:false still lands.
func dropBlankName(was User, next *User) {
	if next.DisplayName == "" || !invisible(next.DisplayName) {
		return
	}
	next.DisplayName = was.DisplayName
	next.Sent = next.Sent&^AttrDisplayName | was.Sent&AttrDisplayName
}

// holdBadExternalID holds back next's externalId when a request sent a bad
// one: when next already carries BadExternalID, or its externalId fails
// checkString within MaxString (that refusal then becomes BadExternalID),
// next keeps was's externalId and whether it was sent, as if the request
// never named it.
func holdBadExternalID(was User, next *User) {
	if next.BadExternalID == nil {
		next.BadExternalID = checkString("externalId", next.ExternalID, MaxString)
	}
	if next.BadExternalID == nil {
		return
	}
	next.ExternalID = was.ExternalID
	next.Sent = next.Sent&^AttrExternalID | was.Sent&AttrExternalID
}

// checkGroup refuses a group missing its displayName, whose displayName has
// no visible character (invisible), holding a string out of bounds, or
// listing more than MaxMembers members.
func checkGroup(g *Group) *Error {
	if isBlank(g.DisplayName) {
		return invalidValue("displayName is required")
	}
	if invisible(g.DisplayName) {
		return invalidValue("displayName has no visible character")
	}
	if e := checkString("displayName", g.DisplayName, MaxString); e != nil {
		return e
	}
	if e := checkString("externalId", g.ExternalID, MaxString); e != nil {
		return e
	}
	if len(g.Members) > MaxMembers {
		return invalidValue("members lists more than %d members", MaxMembers)
	}
	return nil
}

// invisible reports whether s shows nothing: every character in it is
// white space, a control or format character, or one of the fillers that
// render empty (U+115F and U+1160, U+3164 and U+FFA0 HANGUL FILLER, U+2800
// BRAILLE PATTERN BLANK). A name like that renders blank wherever an
// administrator reads it.
func invisible(s string) bool {
	for _, r := range s {
		switch {
		case unicode.IsSpace(r), unicode.IsControl(r), unicode.Is(unicode.Cf, r):
		case r == '\u115f', r == '\u1160', r == '\u3164', r == '\uffa0', r == '\u2800':
		default:
			return false
		}
	}
	return true
}

func isBlank(s string) bool {
	for _, r := range s {
		if !unicode.IsSpace(r) {
			return false
		}
	}
	return true
}
