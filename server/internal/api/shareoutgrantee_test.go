package api

import (
	"reflect"
	"slices"
	"testing"
	"time"
)

// Every field of a share's row is either one someone the share is shared
// with reads or one that is the owner's alone, by name: a field added to
// shareOut fails here until it is put on one side, and granteeFields passes
// on exactly the first.
func TestEveryShareFieldIsTheOwnersOrAGrantees(t *testing.T) {
	grantees := []string{"ID", "Name", "Folder", "Entry", "CreatedAt", "ModifiedAt", "ExpiresAt", "HasPoster",
		"Media", "Listing", "LinksOff", "Copying", "Text", "Files", "Folders", "FileCount", "FilesTruncated", "TotalSize", "People"}
	owners := []string{"HasPassword", "Password", "Inbox", "Note", "Closed", "MaxBytes", "MaxFiles", "Source",
		"SourceMissing", "Sources", "Linked", "Notify", "SeenAt", "PinnedAt", "Incoming", "Pending", "Visitors"}
	// Set on a grantee's row by granteeRowNamed itself, from the share and
	// the caller's grant, never copied from the owner's row.
	written := []string{"Owner", "OwnerName", "Rights"}

	var full shareOut
	v := reflect.ValueOf(&full).Elem()
	for i := 0; i < v.NumField(); i++ {
		name := v.Type().Field(i).Name
		sides := 0
		for _, list := range [][]string{grantees, owners, written} {
			if slices.Contains(list, name) {
				sides++
			}
		}
		if sides != 1 {
			t.Errorf("shareOut.%s is on %d of the three lists, want one: is it the owner's alone or does a grantee read it?", name, sides)
		}
		setNonZero(t, v.Field(i))
	}
	got := reflect.ValueOf(granteeFields(full))
	for i := 0; i < got.NumField(); i++ {
		name := got.Type().Field(i).Name
		if kept := !got.Field(i).IsZero(); kept != slices.Contains(grantees, name) {
			t.Errorf("granteeFields keeps shareOut.%s = %v, and the lists say %v", name, kept, !kept)
		}
	}
}

// setNonZero gives f a value that is not its zero value.
func setNonZero(t *testing.T, f reflect.Value) {
	t.Helper()
	switch f.Kind() {
	case reflect.String:
		f.SetString("x")
	case reflect.Bool:
		f.SetBool(true)
	case reflect.Int, reflect.Int64:
		f.SetInt(1)
	case reflect.Pointer:
		f.Set(reflect.New(f.Type().Elem()))
	case reflect.Slice:
		f.Set(reflect.MakeSlice(f.Type(), 1, 1))
	case reflect.Map:
		f.Set(reflect.MakeMap(f.Type()))
	case reflect.Struct:
		// time.Time is the one struct held by value: any instant but the
		// zero one.
		f.Set(reflect.ValueOf(time.Unix(1, 0)))
	default:
		t.Fatalf("no non-zero value for a %s", f.Kind())
	}
}
