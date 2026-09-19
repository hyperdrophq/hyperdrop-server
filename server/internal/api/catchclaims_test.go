package api

import "testing"

func TestClaimRenamesCollisionsAndReleases(t *testing.T) {
	c := newCatchClaims()
	taken := map[string]bool{"a.jpg": true}
	first, releaseFirst := c.claim("drop1", "a.jpg", taken, 10, "sender-one")
	if first != "a-2.jpg" {
		t.Fatalf("first claim = %q, want a-2.jpg", first)
	}
	second, _ := c.claim("drop1", "a.jpg", taken, 20, "sender-two")
	if second != "a-3.jpg" {
		t.Fatalf("second claim = %q, want a-3.jpg", second)
	}
	in := c.incoming("drop1")
	if len(in) != 2 || in[0].Name != "a-2.jpg" || in[0].Total != 10 || in[0].By != "sender-one" {
		t.Fatalf("incoming = %+v", in)
	}
	if in[1].Name != "a-3.jpg" || in[1].Total != 20 || in[1].By != "sender-two" {
		t.Fatalf("incoming = %+v", in)
	}
	releaseFirst()
	again, _ := c.claim("drop1", "a.jpg", taken, 30, "")
	if again != "a-2.jpg" {
		t.Fatalf("claim after release = %q, want a-2.jpg", again)
	}
	// A drop nobody is uploading into has no entry at all.
	if in := c.incoming("drop2"); len(in) != 0 {
		t.Fatalf("incoming for an idle drop = %+v", in)
	}
}

func TestNumberedKeepsTheExtension(t *testing.T) {
	for _, tc := range []struct{ name, want string }{
		{"photo.jpg", "photo-2.jpg"},
		{"notes", "notes-2"},
		{"archive.tar.gz", "archive.tar-2.gz"},
		{".hidden", "-2.hidden"},
	} {
		if got := numbered(tc.name, 2); got != tc.want {
			t.Errorf("numbered(%q) = %q, want %q", tc.name, got, tc.want)
		}
	}
}
