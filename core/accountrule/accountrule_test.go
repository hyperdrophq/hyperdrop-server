package accountrule

import (
	"strings"
	"testing"
)

func TestValidUsernameIsTheServersNameRule(t *testing.T) {
	for name, want := range map[string]bool{
		"abc": true, "a.b-c_9": true, strings.Repeat("a", 32): true,
		"ab": false, strings.Repeat("a", 33): false, "Admin": false, "a b": false, "": false, "abc\n": false,
	} {
		if got := ValidUsername(name); got != want {
			t.Errorf("ValidUsername(%q) = %v, want %v", name, got, want)
		}
	}
}

func TestChosenPasswordRefusalIsTheServersBounds(t *testing.T) {
	for _, tc := range []struct {
		pw, code string
	}{
		{"1234567", "password-too-short"},
		{"12345678", ""},
		{strings.Repeat("x", 72), ""},
		{strings.Repeat("x", 73), "password-too-long"},
		{"ééé", "password-too-short"}, // 6 bytes: bytes are measured, as bcrypt does
		{"éééé", ""},                  // 8 bytes
	} {
		code, sentence := ChosenPasswordRefusal(tc.pw)
		if code != tc.code || (code == "") != (sentence == "") {
			t.Errorf("%q: got %q %q, want code %q", tc.pw, code, sentence, tc.code)
		}
	}
}

// OneLine keeps no control or format character a server sends, turns double
// quotation marks into apostrophes and cuts a long word on a character.
func TestOneLineIsOneCleanLine(t *testing.T) {
	for in, want := range map[string]string{
		"  Acme  ":              "Acme",
		"a\nb\tc":               "abc",
		"a‮b​c":                 "abc",
		`say "hi"`:              "say 'hi'",
		"":                      "",
		strings.Repeat("x", 60): strings.Repeat("x", 60),
		strings.Repeat("x", 61): strings.Repeat("x", 59) + "…",
	} {
		if got := OneLine(in); got != want {
			t.Errorf("OneLine(%q) = %q, want %q", in, got, want)
		}
	}
}

// A company login is named Slack only for kind slack; any other kind by its
// label, and by "a company login" without one.
func TestPasswordlessSentenceNamesTheLogin(t *testing.T) {
	for _, c := range []struct{ kind, label, want string }{
		{"slack", "Acme", "Slack"},
		{"future", "Example ID", "Example ID"},
		{"future", "  ", "a company login"},
		{"", "", "a company login"},
	} {
		if got := CompanyLoginName(c.kind, c.label); got != c.want {
			t.Errorf("CompanyLoginName(%q, %q) = %q, want %q", c.kind, c.label, got, c.want)
		}
	}
	if got := PasswordlessSentence("Slack", false); got != "This account signs in with Slack and has no HyperDrop password." {
		t.Errorf("passwd: %q", got)
	}
	if got := PasswordlessSentence("a company login", true); got != "This account signs in with a company login and has no HyperDrop password. "+
		"A company login looks after its two-factor." {
		t.Errorf("2fa: %q", got)
	}
}
