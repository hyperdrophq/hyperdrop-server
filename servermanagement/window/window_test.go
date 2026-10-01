package window

import (
	"net/url"
	"os"
	"strings"
	"testing"
)

func TestChoose(t *testing.T) {
	if Choose(false, true) != Webview || Choose(true, true) != Browser || Choose(false, false) != Browser {
		t.Fatal("mode rule")
	}
}

// A navigation stays in the window only for the loopback origin the page
// was opened on; anything else goes to the default browser.
func TestExternalRule(t *testing.T) {
	base, _ := url.Parse("http://127.0.0.1:4242/#t=abc")
	if !sameOrigin(base, "http://127.0.0.1:4242/static/app.js") {
		t.Fatal("own origin refused")
	}
	for _, u := range []string{"https://gethyperdrop.com/approve/abc", "http://127.0.0.1:9999/", "http://localhost:4242/"} {
		if sameOrigin(base, u) {
			t.Fatalf("%s accepted as own origin", u)
		}
	}
}

func TestBrowserCommand(t *testing.T) {
	name, args := browserCommand("darwin", "http://127.0.0.1:1/#t=x")
	if name != "open" || args[0] != "http://127.0.0.1:1/#t=x" {
		t.Fatalf("%s %v", name, args)
	}
	if name, _ := browserCommand("linux", "u"); name != "xdg-open" {
		t.Fatal(name)
	}
	if name, args := browserCommand("windows", "u"); name != "rundll32" || args[0] != "url.dll,FileProtocolHandler" {
		t.Fatalf("%s %v", name, args)
	}
}

func TestCanOpenSchemeIsFalseForAnUnknownScheme(t *testing.T) {
	if CanOpenScheme("no-such-scheme-hd-test") {
		t.Fatal("nothing handles that scheme")
	}
}

// The Mac window's menu quits with Command-Q by closing the window, the
// Command-W path, so the wizard's exit (its wait and sign-out) runs;
// terminate: would end the process past it.
func TestTheMacMenuQuitsByClosingTheWindow(t *testing.T) {
	src, err := os.ReadFile("editmenu_darwin.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`@selector(performClose:), @"w", NSEventModifierFlagCommand`,
		`@"Quit HyperDrop Server Management", @selector(performClose:), @"q", NSEventModifierFlagCommand`,
	} {
		if !strings.Contains(string(src), want) {
			t.Fatalf("editmenu_darwin.go lacks %s", want)
		}
	}
	if strings.Contains(string(src), "terminate:") {
		t.Fatal("the menu terminates the application past the wizard's exit")
	}
}
