package accountrule

import (
	"strings"
	"testing"
)

func TestCleanDisplayName(t *testing.T) {
	for _, c := range []struct {
		in, want string
		bad      bool
	}{
		{"  Anna Petrova ", "Anna Petrova", false},
		{"", "", false},
		{"​‮", "", false},
		{"Anna\nPetrova", "AnnaPetrova", false},
		{strings.Repeat("a", 120), strings.Repeat("a", 120), false},
		{strings.Repeat("a", 121), "", true},
	} {
		got, err := CleanDisplayName(c.in)
		if (err != nil) != c.bad || got != c.want {
			t.Errorf("CleanDisplayName(%q) = %q, %v", c.in, got, err)
		}
	}
}
