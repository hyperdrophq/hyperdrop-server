package accountrule

import (
	"errors"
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
		{"\u200b\u202e", "", false},
		{"Anna\nPetrova", "Anna Petrova", false},
		{"Anna\tPetrova", "Anna Petrova", false},
		{"Anna  Petrova", "Anna Petrova", false},
		{"Anna\r\n Petrova", "Anna Petrova", false},
		{"Anna\u00a0Petrova", "Anna Petrova", false},
		{"Anna\u2007\u202fPetrova\u3000", "Anna Petrova", false},
		{"Anna\u2028Petrova", "Anna Petrova", false},
		{"Anna \u200b Petrova", "Anna Petrova", false},
		{"\t \u00a0", "", false},
		{strings.Repeat("a", 120), strings.Repeat("a", 120), false},
		{strings.Repeat("a", 121), "", true},
		{"Anna \"Ann\" Petrova", "Anna \"Ann\" Petrova", false},
		{"\u00abAnna\u00bb \u201cAnn\u201d", "\u00abAnna\u00bb \u201cAnn\u201d", false},
	} {
		got, err := CleanDisplayName(c.in)
		if (err != nil) != c.bad || got != c.want {
			t.Errorf("CleanDisplayName(%q) = %q, %v", c.in, got, err)
		}
	}
}

func TestATooLongNameIsTheSentinel(t *testing.T) {
	_, err := CleanDisplayName(strings.Repeat("a", 121))
	if !errors.Is(err, ErrDisplayNameTooLong) || err.Error() != "a name is at most 120 characters" {
		t.Fatalf("err = %v", err)
	}
}
