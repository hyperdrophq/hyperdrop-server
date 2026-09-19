package dropid

import "testing"

func TestValidIDAcceptsOnlyTenBase58Characters(t *testing.T) {
	for _, ok := range []string{"abcdefghjk", "1234567891", NewID()} {
		if !ValidID(ok) {
			t.Errorf("ValidID(%q) = false, want true", ok)
		}
	}
	for _, bad := range []string{"", "short", "abcdefghjkl", "abcdefghj0", "abcdefghjO", "abcdefghjI", "abcd/fghjk", "abcd.fghjk"} {
		if ValidID(bad) {
			t.Errorf("ValidID(%q) = true, want false", bad)
		}
	}
}

func TestNewIDIsFreshEachCall(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 1000; i++ {
		id := NewID()
		if len(id) != 10 || seen[id] {
			t.Fatalf("NewID produced %q (len %d, seen %v)", id, len(id), seen[id])
		}
		seen[id] = true
	}
}

func TestValidRelPathRejectsEscapesAndUncleanForms(t *testing.T) {
	for _, ok := range []string{"a.txt", "dir/a.txt", "dir/sub/a", "café.txt"} {
		if !ValidRelPath(ok) {
			t.Errorf("ValidRelPath(%q) = false, want true", ok)
		}
	}
	for _, bad := range []string{"", ".", "..", "../a", "/a", "a/../b", "a//b", "a/", "./a", "a\\b", "a\x00b"} {
		if ValidRelPath(bad) {
			t.Errorf("ValidRelPath(%q) = true, want false", bad)
		}
	}
}
