package store

import (
	"reflect"
	"testing"
	"time"
)

// UpdateOptions.Any decides whether UpdateShare runs at all. Add a field to
// the struct, forget the line in Any, and a PATCH setting only that field
// answers 200 with the change silently dropped. This walks the struct so the
// two cannot drift.
func TestUpdateOptionsAnySeesEveryField(t *testing.T) {
	if (UpdateOptions{}).Any() {
		t.Fatal("an empty patch changes nothing and must report so")
	}
	typ := reflect.TypeOf(UpdateOptions{})
	seen := 0
	for i := range typ.NumField() {
		f := typ.Field(i)
		// The fields that TRIGGER a write are the Set* flags plus SeenAt,
		// which carries its own presence. The value fields beside them
		// (PasswordHash, Name, Entry, ...) mean nothing without their flag.
		switch {
		case f.Type.Kind() == reflect.Bool && len(f.Name) > 3 && f.Name[:3] == "Set":
		case f.Name == "SeenAt":
		default:
			continue
		}
		seen++
		var o UpdateOptions
		v := reflect.ValueOf(&o).Elem().Field(i)
		if f.Type.Kind() == reflect.Bool {
			v.SetBool(true)
		} else {
			now := time.Now()
			v.Set(reflect.ValueOf(&now))
		}
		if !o.Any() {
			t.Errorf("UpdateOptions.%s is set but Any() reports nothing to do: "+
				"the write is skipped and the change is dropped", f.Name)
		}
	}
	if seen == 0 {
		t.Fatal("found no Set* fields: the field-name rule has drifted")
	}
}
