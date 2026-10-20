package api

import "testing"

func TestClaimRenamesCollisionsAndReleases(t *testing.T) {
	c := newInboxClaims()
	taken := func(p string) bool { return p == "a.jpg" }
	first, releaseFirst, _ := c.claim("share1", "a.jpg", taken, 10, "sender-one")
	if first != "a 2.jpg" {
		t.Fatalf("first claim = %q, want a 2.jpg", first)
	}
	second, _, _ := c.claim("share1", "a.jpg", taken, 20, "sender-two")
	if second != "a 3.jpg" {
		t.Fatalf("second claim = %q, want a 3.jpg", second)
	}
	in := c.incoming("share1")
	if len(in) != 2 || in[0].Name != "a 2.jpg" || in[0].Total != 10 || in[0].By != "sender-one" {
		t.Fatalf("incoming = %+v", in)
	}
	if in[1].Name != "a 3.jpg" || in[1].Total != 20 || in[1].By != "sender-two" {
		t.Fatalf("incoming = %+v", in)
	}
	releaseFirst()
	again, _, _ := c.claim("share1", "a.jpg", taken, 30, "")
	if again != "a 2.jpg" {
		t.Fatalf("claim after release = %q, want a 2.jpg", again)
	}
	// A share nobody is uploading into has no entry at all.
	if in := c.incoming("share2"); len(in) != 0 {
		t.Fatalf("incoming for an idle share = %+v", in)
	}
}

// The rename is the one collision scheme (core/uniquename), the number
// before the extension so a renamed file keeps the type its opener needs.
func TestClaimNumbersBeforeTheExtension(t *testing.T) {
	c := newInboxClaims()
	for _, tc := range []struct{ name, want string }{
		{"photo.jpg", "photo 2.jpg"},
		{"notes", "notes 2"},
		{"archive.tar.gz", "archive.tar 2.gz"},
		{".hidden", ".hidden 2"},
	} {
		got, release, _ := c.claim("share1", tc.name, func(p string) bool { return p == tc.name }, 1, "")
		release()
		if got != tc.want {
			t.Errorf("claim(%q) over itself = %q, want %q", tc.name, got, tc.want)
		}
	}
}

// A name taken past the walk's bound is refused rather than walked further:
// a link flooded with one name costs each later upload a bounded number of
// lookups.
func TestClaimGivesUpPastTheNameWalk(t *testing.T) {
	c := newInboxClaims()
	lookups := 0
	all := func(string) bool { lookups++; return true }
	if _, _, ok := c.claim("share1", "a.jpg", all, 1, ""); ok {
		t.Fatal("a claim with every candidate taken succeeded")
	}
	if lookups != inboxNameWalk {
		t.Fatalf("%d lookups, want %d", lookups, inboxNameWalk)
	}
	if in := c.incoming("share1"); len(in) != 0 {
		t.Fatalf("a refused claim left %+v", in)
	}
}
