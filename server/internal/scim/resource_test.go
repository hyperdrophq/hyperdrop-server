package scim

import (
	"crypto/rand"
	"errors"
	"fmt"
	"strings"
	"testing"
)

// newUUIDv4 is a fresh random UUIDv4 in lower case, as RFC 9562 § 5.4 lays it out.
func newUUIDv4() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err)
	}
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// wantError fails t unless err is an *Error of status and scimType.
func wantError(t *testing.T, err error, status int, scimType string) {
	t.Helper()
	var e *Error
	if !errors.As(err, &e) {
		t.Fatalf("got %v, want *Error %d %s", err, status, scimType)
	}
	if e.Status != status || e.Type != scimType {
		t.Fatalf("got %d %q (%s), want %d %q", e.Status, e.Type, e.Detail, status, scimType)
	}
}

func TestValidID(t *testing.T) {
	t.Parallel()
	for range 100 {
		if id := newUUIDv4(); !ValidID(id) {
			t.Fatalf("ValidID(%q) = false for a fresh UUIDv4", id)
		}
	}
	id := newUUIDv4()
	for _, bad := range []string{
		strings.ToUpper(id),
		"6ba7b810-9dad-11d1-80b4-00c04fd430c8", // version 1
		"6ba7b810-9dad-41d1-c0b4-00c04fd430c8", // version 4, variant not RFC 9562's
		"../x",
		"",
		id + "0",
		id[:35],
		strings.ReplaceAll(id, "-", "_"),
		"6ba7b810x9dad-41d1-80b4-00c04fd430c8",
		"6ba7b810-9dad-41d1-80b4-00c04fd430cg",
	} {
		if ValidID(bad) {
			t.Errorf("ValidID(%q) = true", bad)
		}
	}
}

func TestErrorReadsAsItsShape(t *testing.T) {
	t.Parallel()
	e := &Error{Status: 400, Type: "invalidFilter", Detail: "expected eq at byte 9"}
	if got := e.Error(); !strings.Contains(got, "400") || !strings.Contains(got, "invalidFilter") || !strings.Contains(got, "byte 9") {
		t.Fatalf("Error() = %q", got)
	}
}
