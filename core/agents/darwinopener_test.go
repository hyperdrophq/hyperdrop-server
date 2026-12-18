package agents

import (
	"io"
	"slices"
	"strings"
	"testing"
)

func TestTheMacOpenerKeepsTheAddressOffItsCommandLine(t *testing.T) {
	const u = `http://127.0.0.1:4821/s3cr3t?a="b"\c#t=x`
	cmd := openerCommand("darwin", u)
	for _, arg := range cmd.Args {
		if strings.Contains(arg, "s3cr3t") {
			t.Fatalf("the address is on the command line: %q", cmd.Args)
		}
	}
	script, err := io.ReadAll(cmd.Stdin)
	if err != nil {
		t.Fatal(err)
	}
	want := `open location "http://127.0.0.1:4821/s3cr3t?a=\"b\"\\c#t=x"` + "\n"
	if string(script) != want {
		t.Fatalf("script %q, want %q", script, want)
	}
}

func TestAnAddressWithAControlCharacterNeverEntersAScript(t *testing.T) {
	cmd := openerCommand("darwin", "https://x.example/\"\ndo shell script \"id")
	if cmd.Stdin != nil || !slices.Contains(cmd.Args, "open") {
		t.Fatalf("a line break reached a script: %q", cmd.Args)
	}
}

func TestTheOtherSystemsOpeners(t *testing.T) {
	if got := openerCommand("linux", "u").Args; !slices.Equal(got, []string{"xdg-open", "u"}) {
		t.Fatal(got)
	}
	if got := openerCommand("windows", "u").Args; !slices.Equal(got, []string{"rundll32", "url.dll,FileProtocolHandler", "u"}) {
		t.Fatal(got)
	}
}
