package servermanagement

import (
	"os"
	"os/exec"
	"sort"
	"strings"
	"testing"
)

// publicCore is every hyperdrop/core package Server Management links, its
// tests included. The public repository carries exactly these, so a package
// missing here is a line of the program nobody outside could read. One entry
// per line: the export reads this list as written.
var publicCore = map[string]bool{
	"hyperdrop/core/accountrule":     true,
	"hyperdrop/core/agents":          true,
	"hyperdrop/core/apibase":         true,
	"hyperdrop/core/compatverdict":   true,
	"hyperdrop/core/compatwindow":    true,
	"hyperdrop/core/dnssetup":        true,
	"hyperdrop/core/domainconn":      true,
	"hyperdrop/core/ipaddr":          true,
	"hyperdrop/core/joincode":        true,
	"hyperdrop/core/loginnotice":     true,
	"hyperdrop/core/loopbackpeer":    true,
	"hyperdrop/core/pqsig":           true,
	"hyperdrop/core/provision":       true,
	"hyperdrop/core/randpass":        true,
	"hyperdrop/core/releasemanifest": true,
	"hyperdrop/core/retry":           true,
	"hyperdrop/core/serverbin":       true,
	"hyperdrop/core/serverrelease":   true,
	"hyperdrop/core/serversig":       true,
	"hyperdrop/core/signinannounce":  true,
	"hyperdrop/core/webbundle":       true,
	"hyperdrop/core/wirenames":       true,
}

// TestServerManagementLinksOnlyPublicCore holds the module and the listed
// packages' own tests, on each system Server Management is released for, to
// publicCore, and publicCore to what is linked.
func TestServerManagementLinksOnlyPublicCore(t *testing.T) {
	linked := map[string]bool{}
	list := func(dir, goos, cgo string, patterns ...string) {
		cmd := exec.Command("go", append([]string{"list", "-deps", "-test"}, patterns...)...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "GOOS="+goos, "CGO_ENABLED="+cgo, "GOFLAGS=")
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("go list in %s for %s (cgo %s): %v", dir, goos, cgo, err)
		}
		for _, line := range strings.Split(string(out), "\n") {
			pkg, _, _ := strings.Cut(line, " ")
			if strings.HasPrefix(pkg, "hyperdrop/core/") && !strings.HasSuffix(pkg, ".test") {
				linked[strings.TrimSuffix(pkg, "_test")] = true
			}
		}
	}
	// The public repository runs the listed packages' own tests, so what
	// those tests link counts as linked.
	var listed []string
	for pkg := range publicCore {
		listed = append(listed, "./"+strings.TrimPrefix(pkg, "hyperdrop/core/"))
	}
	for _, goos := range []string{"darwin", "linux", "windows"} {
		list(".", goos, "0", "./...")
		list("../core", goos, "0", listed...)
	}
	// The Mac app is the one build with cgo, which adds the files that
	// import "C" to what it links.
	list(".", "darwin", "1", "./...")
	list("../core", "darwin", "1", listed...)
	var private, unused []string
	for pkg := range linked {
		if !publicCore[pkg] {
			private = append(private, pkg)
		}
	}
	for pkg := range publicCore {
		if !linked[pkg] {
			unused = append(unused, pkg)
		}
	}
	sort.Strings(private)
	sort.Strings(unused)
	for _, pkg := range private {
		t.Errorf("Server Management links %s, which publicCore does not list: the public repository would lack it", pkg)
	}
	for _, pkg := range unused {
		t.Errorf("publicCore lists %s, which Server Management does not link", pkg)
	}
}
