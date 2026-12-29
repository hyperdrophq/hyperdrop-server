package metadb

import "testing"

func TestLoginUnlockCodeRoundTrip(t *testing.T) {
	db, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if code, err := db.LoginUnlockCode(); err != nil || code != "" {
		t.Fatalf("a new volume holds %q, %v; want no code", code, err)
	}
	if err := db.SetLoginUnlockCode("hdcl1.a.b"); err != nil {
		t.Fatal(err)
	}
	if code, err := db.LoginUnlockCode(); err != nil || code != "hdcl1.a.b" {
		t.Fatalf("stored code = %q, %v", code, err)
	}
	if err := db.SetLoginUnlockCode("hdcl1.c.d"); err != nil {
		t.Fatal(err)
	}
	if code, _ := db.LoginUnlockCode(); code != "hdcl1.c.d" {
		t.Fatalf("a second code did not replace the first: %q", code)
	}
	for i := range 2 {
		if err := db.ClearLoginUnlockCode(); err != nil {
			t.Fatalf("clear %d: %v", i+1, err)
		}
	}
	if code, err := db.LoginUnlockCode(); err != nil || code != "" {
		t.Fatalf("after clearing: %q, %v", code, err)
	}
}
