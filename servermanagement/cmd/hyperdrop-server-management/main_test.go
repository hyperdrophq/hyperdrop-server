package main

import (
	"errors"
	"flag"
	"reflect"
	"strings"
	"testing"

	servermanagement "hyperdrop/servermanagement"
	"hyperdrop/servermanagement/cli"
	"hyperdrop/servermanagement/flow"
	"hyperdrop/servermanagement/window"
)

func TestAKnownCommandIsRoutedToTheCLI(t *testing.T) {
	for _, c := range cli.Commands {
		if !route([]string{c, "--json"}) {
			t.Fatalf("%q was not routed to the CLI", c)
		}
	}
	if route(nil) {
		t.Fatal("no arguments should open the window")
	}
	if route([]string{"--browser"}) {
		t.Fatal("--browser should open the window")
	}
	if route([]string{"hyperdrop-server-management://setup"}) {
		t.Fatal("a door URL should open the window")
	}
}

func TestTheFlowFlagsAreGone(t *testing.T) {
	if _, _, _, err := parseArgs([]string{"--flow", "setup"}); err == nil {
		t.Fatal("--flow should be an unknown flag")
	}
	if _, _, _, err := parseArgs([]string{"--host", "h"}); err == nil {
		t.Fatal("--host should be an unknown flag")
	}
	if _, _, _, err := parseArgs([]string{"--account", "a"}); err == nil {
		t.Fatal("--account should be an unknown flag")
	}
}

func TestTheURLDoorStillParses(t *testing.T) {
	_, _, door, err := parseArgs([]string{"hyperdrop-server-management://remove?host=h1&account=a"})
	want := servermanagement.Door{Flow: "remove", Launch: map[string]string{"host": "h1", "account": "a"}}
	if err != nil || door == nil || !reflect.DeepEqual(*door, want) {
		t.Fatalf("%+v %v", door, err)
	}
	if _, _, door, err := parseArgs(nil); err != nil || door != nil {
		t.Fatalf("no arguments opened %+v %v", door, err)
	}
	if _, err := doorFromArgs([]string{"a", "b"}); err == nil {
		t.Fatal("two positional arguments should be refused")
	}
}

func TestTheJobFlagOpensAJobDoor(t *testing.T) {
	_, _, door, err := parseArgs([]string{"--job", "0123456789abcdef"})
	want := servermanagement.Door{Flow: "job", Launch: map[string]string{"id": "0123456789abcdef"}}
	if err != nil || door == nil || !reflect.DeepEqual(*door, want) {
		t.Fatalf("%+v %v", door, err)
	}
	if _, _, _, err := parseArgs([]string{"--job", "0123456789abcdef", "hyperdrop-server-management://setup"}); err == nil {
		t.Fatal("--job with a positional URL should be refused")
	}
}

func TestTheJobDoorURLParsesLikeTheFlag(t *testing.T) {
	_, _, door, err := parseArgs([]string{"hyperdrop-server-management://job/0123456789abcdef"})
	want := servermanagement.Door{Flow: "job", Launch: map[string]string{"id": "0123456789abcdef"}}
	if err != nil || door == nil || !reflect.DeepEqual(*door, want) {
		t.Fatalf("%+v %v", door, err)
	}
}

func TestHelpIsAUsageError(t *testing.T) {
	if _, _, _, err := parseArgs([]string{"--help"}); err != flag.ErrHelp {
		t.Fatalf("--help answered %v, want flag.ErrHelp", err)
	}
}

func TestUsageTextListsTheFlagsAndEveryCommand(t *testing.T) {
	for _, want := range []string{"--browser", "--version"} {
		if !strings.Contains(usageText, want) {
			t.Fatalf("usage text is missing %q", want)
		}
	}
	for _, c := range cli.Commands {
		if !strings.Contains(usageText, c) {
			t.Fatalf("usage text is missing command %q", c)
		}
	}
}

func TestThePrintedURLHidesTheTokenOutsideBrowserMode(t *testing.T) {
	u := "http://127.0.0.1:4242/#t=secret"
	if got := printedURL(u, window.Webview); got != "http://127.0.0.1:4242/" {
		t.Fatalf("window mode printed %q", got)
	}
	if got := printedURL(u, window.Browser); got != u {
		t.Fatalf("browser mode printed %q", got)
	}
	// A build without a webview picks Browser mode without --browser, and
	// still prints the whole URL.
	if got := printedURL(u, window.Choose(false, false)); got != u {
		t.Fatalf("a webview-less build printed %q", got)
	}
}

func TestRouteURLOpensOnlyDoors(t *testing.T) {
	var opened []string
	route := urlRouter(func(k flow.Kind, launch map[string]string) bool {
		opened = append(opened, string(k)+" "+launch["host"])
		return true
	})
	route("hyperdrop-server-management://remove?host=h1")
	route("hyperdrop://join?code=x")
	route("garbage")
	if len(opened) != 1 || opened[0] != "remove h1" {
		t.Fatalf("opened %v", opened)
	}
}

// A job door delivered to an already-running wizard is ignored: a job's
// window is its own process, never a flow this window could open.
func TestRouteURLIgnoresAJobDoor(t *testing.T) {
	var opened []string
	route := urlRouter(func(k flow.Kind, launch map[string]string) bool {
		opened = append(opened, string(k))
		return true
	})
	route("hyperdrop-server-management://job/0123456789abcdef")
	if len(opened) != 0 {
		t.Fatalf("a job door opened a wizard flow: %v", opened)
	}
}

// The setup door opens the fresh-install flow and the others their own.
func TestRouteURLMapsEveryDoor(t *testing.T) {
	var kinds []flow.Kind
	route := urlRouter(func(k flow.Kind, launch map[string]string) bool { kinds = append(kinds, k); return false })
	for _, name := range []string{"setup", "synology", "recover", "remove"} {
		route("hyperdrop-server-management://" + name)
	}
	want := []flow.Kind{flow.Fresh, flow.Synology, flow.Recover, flow.Remove}
	if !reflect.DeepEqual(kinds, want) {
		t.Fatalf("%v", kinds)
	}
}

func TestEveryRunNamesItsProgramAsTheSchemeHandler(t *testing.T) {
	var asked []string
	register := func(exe string) (bool, error) { asked = append(asked, exe); return true, nil }
	var stderr strings.Builder
	registerScheme(`C:\Tools\hyperdrop-server-management.exe`, register, &stderr)
	registerScheme("", register, &stderr)
	registerScheme(`C:\Tools\hyperdrop-server-management.exe.old`, register, &stderr)
	if !reflect.DeepEqual(asked, []string{`C:\Tools\hyperdrop-server-management.exe`}) || stderr.Len() != 0 {
		t.Fatalf("asked %q, stderr %q", asked, stderr.String())
	}
	registerScheme(`C:\Tools\hyperdrop-server-management.exe`, func(string) (bool, error) { return false, errors.New("access denied") }, &stderr)
	if !strings.Contains(stderr.String(), "could not register the hyperdrop-server-management: scheme: access denied") {
		t.Fatalf("stderr %q", stderr.String())
	}
}
