package sharenotice

import "testing"

// The four sentences, byte for byte: curly quotes around the share's name,
// the actor's name only when one is given.
func TestTheFourSentences(t *testing.T) {
	for _, c := range []struct{ kind, actor, want string }{
		{Added, "Anna", "Anna shared “Q3 report” with you"},
		{Owner, "Anna", "Anna made you the owner of “Q3 report”"},
		{Added, "", "“Q3 report” was shared with you"},
		{Owner, "", "You are now the owner of “Q3 report”"},
		{"someFutureKind", "Anna", "Anna shared “Q3 report” with you"},
	} {
		if got := Body(c.kind, c.actor, "Q3 report"); got != c.want {
			t.Errorf("Body(%q, %q) = %q, want %q", c.kind, c.actor, got, c.want)
		}
	}
}
