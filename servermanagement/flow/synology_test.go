package flow

import (
	"net/url"
	"reflect"
	"strings"
	"testing"
)

// The router rules are the step people get wrong, so the exact strings are
// pinned: WAN 443 to the HTTPS port is required (certificates issue over
// TLS-ALPN-01) and WAN 80 is required for account approval.
func TestSynologyForwardRules(t *testing.T) {
	got := SynologyForwardRules(5080, 5443)
	want := []string{
		"WAN port 443 (TCP) to your NAS, port 5443",
		"WAN port 80 (TCP) to your NAS, port 5080, required for account approval",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("%q", got)
	}
}

func TestSynologyDownloadURLIsTheSynologySectionOfTheSite(t *testing.T) {
	if SynologyDownloadURL != "https://gethyperdrop.com/downloads/synology/" {
		t.Fatal(SynologyDownloadURL)
	}
	u, err := url.Parse(SynologyDownloadURL)
	if err != nil || u.Scheme != "https" || u.Host != "gethyperdrop.com" {
		t.Fatalf("%v %v", u, err)
	}
	if SynologyPackageSource != "https://gethyperdrop.com/synology/" {
		t.Fatal(SynologyPackageSource)
	}
}

// The values the guide shows must be exactly what the NAS's install wizard
// asks for, or the person types a domain into the wrong box.
func TestSynologyWizardSummaryNamesAllFourFields(t *testing.T) {
	s := SynologyWizardSummary("share.example.com", "")
	want := "Admin password: choose one, you sign in with it next. Domain: share.example.com. HTTP port: 5080. HTTPS port: 5443."
	if s != want {
		t.Fatalf("%q", s)
	}
}

// With a free name chosen, the summary names the wizard's own field rather
// than sending the person to type it into the domain box.
func TestSynologyWizardSummaryWithAFreeName(t *testing.T) {
	s := SynologyWizardSummary("share.example.com", "alice")
	want := "Admin password: choose one, you sign in with it next. Free HyperDrop address: alice. HTTP port: 5080. HTTPS port: 5443."
	if s != want {
		t.Fatalf("%q", s)
	}
	if strings.Contains(s, "Domain:") {
		t.Fatal("a free name names no domain")
	}
}

// The guide's defaults are the package wizard's defaults
// (platforms/synology/WIZARD_UIFILES/install_uifile).
func TestSynologyPortDefaultsMatchThePackage(t *testing.T) {
	if SynologyHTTPPort != 5080 || SynologyHTTPSPort != 5443 {
		t.Fatalf("%d %d", SynologyHTTPPort, SynologyHTTPSPort)
	}
}

// The second record is the files. origin, the only spelling the server
// certifies for uploaded bytes; a wrong label leaves every file link
// uncertified.
func TestSynologyRecordsUseTheFilesOrigin(t *testing.T) {
	got := SynologyRecords("share.example.com", "203.0.113.7")
	want := []Record{
		{Type: "A", Host: "share.example.com", Value: "203.0.113.7", TTL: 300},
		{Type: "A", Host: "files.share.example.com", Value: "203.0.113.7", TTL: 300},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("%+v", got)
	}
}

func TestTheSynologyGuideTellsTheAdminHowToGrantAFolder(t *testing.T) {
	want := "To share folders already on the NAS, grant the HyperDrop package read access: Control Panel, Shared Folder, Edit, Permissions, System internal user, HyperDrop. On DSM 6, grant it to a group instead: Permissions, Local groups, hyperdrop-folders."
	if SynologyLinkedFolderHint != want {
		t.Fatalf("%q", SynologyLinkedFolderHint)
	}
}

func TestTheSynologyDSMNote(t *testing.T) {
	want := "Package Center, Manual Install, pick the .spk for your DSM version (7 or 6) and processor. On DSM 6 and older DSM 7, allow it under Settings, Trust Level: Any publisher. DSM 7.2.2 and newer refuse unsigned packages in Package Center; install from a terminal instead (enable SSH once, then: sudo synopkg install <the .spk>)."
	if SynologyDSMNote != want {
		t.Fatalf("%q", SynologyDSMNote)
	}
}
