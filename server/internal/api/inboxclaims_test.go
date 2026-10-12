package api

import "testing"

func TestClaimRenamesCollisionsAndReleases(t *testing.T) {
	c := newInboxClaims()
	taken := map[string]bool{"a.jpg": true}
	first, releaseFirst := c.claim("share1", "a.jpg", taken, 10, "sender-one")
	if first != "a 2.jpg" {
		t.Fatalf("first claim = %q, want a 2.jpg", first)
	}
	second, _ := c.claim("share1", "a.jpg", taken, 20, "sender-two")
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
	again, _ := c.claim("share1", "a.jpg", taken, 30, "")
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
		got, release := c.claim("share1", tc.name, map[string]bool{tc.name: true}, 1, "")
		release()
		if got != tc.want {
			t.Errorf("claim(%q) over itself = %q, want %q", tc.name, got, tc.want)
		}
	}
}
