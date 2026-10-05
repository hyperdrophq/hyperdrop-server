package servermanagement_test

import (
	"encoding/json"
	"encoding/xml"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"hyperdrop/servermanagement"
)

const packageAppID = "com.gethyperdrop.server-management"

// The .deb and .rpm carry the manifest's notes twice: as the package
// changelog nfpm writes into the rpm header and changelog.Debian.gz, and as
// AppStream release history under /usr/share/metainfo, which is the only
// place GNOME Software and KDE Discover read an installed app's release
// notes from. The component names its package, or GNOME Software finds no
// package manager for it and shows no details at all.
func TestThePackagesCarryEveryReleaseNote(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 is not installed")
	}
	manifest := "../website/downloads/server-management/releases.json"
	var site struct {
		Releases []struct {
			Version string   `json:"version"`
			Build   int      `json:"build"`
			Date    string   `json:"date"`
			Notes   []string `json:"notes"`
		} `json:"releases"`
	}
	raw, err := os.ReadFile(manifest)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &site); err != nil {
		t.Fatal(err)
	}
	out := t.TempDir()
	if b, err := exec.Command("python3", "linux/package-notes.py", manifest, servermanagement.Version, out).CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, b)
	}

	var component struct {
		ID         string `xml:"id"`
		PkgName    string `xml:"pkgname"`
		Launchable string `xml:"launchable"`
		Releases   []struct {
			Version    string   `xml:"version,attr"`
			Date       string   `xml:"date,attr"`
			Paragraphs []string `xml:"description>p"`
			Items      []string `xml:"description>ul>li"`
		} `xml:"releases>release"`
	}
	raw, err = os.ReadFile(filepath.Join(out, packageAppID+".metainfo.xml"))
	if err != nil {
		t.Fatal(err)
	}
	if err := xml.Unmarshal(raw, &component); err != nil {
		t.Fatalf("the metainfo is not XML: %v", err)
	}
	if component.ID != packageAppID || component.PkgName != "hyperdrop-server-management" {
		t.Errorf("metainfo id %q pkgname %q", component.ID, component.PkgName)
	}
	if _, err := os.Stat(filepath.Join("linux", component.Launchable)); err != nil {
		t.Errorf("the metainfo launches %q, which linux/ does not ship: %v", component.Launchable, err)
	}

	var changelog []struct {
		Semver  string `json:"semver"`
		Changes []struct {
			Note string `json:"note"`
		} `json:"changes"`
	}
	raw, err = os.ReadFile(filepath.Join(out, "changelog.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &changelog); err != nil {
		t.Fatal(err)
	}

	if len(component.Releases) != len(site.Releases) || len(changelog) != len(site.Releases) {
		t.Fatalf("%d manifest releases, %d in the metainfo, %d in the changelog", len(site.Releases), len(component.Releases), len(changelog))
	}
	for i, r := range site.Releases {
		got := component.Releases[i]
		if got.Version != r.Version || got.Date != r.Date {
			t.Errorf("metainfo release %d is %s %s, the manifest says %s %s", i, got.Version, got.Date, r.Version, r.Date)
		}
		if want := fmt.Sprintf("%s-%d", r.Version, r.Build); changelog[i].Semver != want {
			t.Errorf("changelog entry %d is %s, want %s", i, changelog[i].Semver, want)
		}
		described := append(got.Paragraphs, got.Items...)
		for j, n := range r.Notes {
			if !slices.Contains(described, n) {
				t.Errorf("the metainfo for %s lacks the note %q", r.Version, n)
			}
			if j >= len(changelog[i].Changes) || changelog[i].Changes[j].Note != n {
				t.Errorf("the changelog for %s lacks the note %q", r.Version, n)
			}
		}
	}

	nfpm, err := os.ReadFile("linux/nfpm.yaml")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"changelog: ./changelog.yml",
		"src: ./" + packageAppID + ".metainfo.xml",
		"dst: /usr/share/metainfo/" + packageAppID + ".metainfo.xml",
	} {
		if !strings.Contains(string(nfpm), want) {
			t.Errorf("linux/nfpm.yaml lacks %q", want)
		}
	}
	rel, err := os.ReadFile("release.sh")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(rel), `linux/package-notes.py" "$STAGE/releases.json" "$version"`) {
		t.Error("release.sh does not write the package notes from the staged manifest")
	}
}

// A manifest whose newest entry is not the version being packaged would
// stamp another release's notes onto the package, so it is refused.
func TestThePackageNotesRefuseAnotherVersion(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 is not installed")
	}
	cmd := exec.Command("python3", "linux/package-notes.py", "../website/downloads/server-management/releases.json", "0.0.1", t.TempDir())
	if out, err := cmd.CombinedOutput(); err == nil || !strings.Contains(string(out), "is not 0.0.1") {
		t.Fatalf("packaged notes for a version the manifest does not lead with: %v %s", err, out)
	}
}
