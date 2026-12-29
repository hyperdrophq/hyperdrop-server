package metadb

import (
	"strings"
	"testing"
)

func TestUsernameFrom(t *testing.T) {
	for _, c := range []struct{ display, email, want string }{
		{"Anna Smith", "", "anna-smith"},
		{"Ольга", "olga.k@x.com", "olga.k"},
		{"🎉", "", "user"},
		{strings.Repeat("a", 40), "", strings.Repeat("a", 32)},
		{"Al", "al@x", "user"},
	} {
		if got := UsernameFrom(c.display, c.email); got != c.want {
			t.Errorf("UsernameFrom(%q, %q) = %q, want %q", c.display, c.email, got, c.want)
		}
	}
}
