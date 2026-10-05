package flow

import (
	"context"
	"net/url"
	"reflect"
	"strings"
	"testing"
)

// The router rules are the step people get wrong, so the exact strings are
// pinned: router port 443 to the HTTPS port always (certificates issue over
// TLS-ALPN-01); port 80 to the HTTP port is needed for a free address, whose
// approval check arrives on 80, and only adds the redirect for a domain.
func TestSynologyForwardRules(t *testing.T) {
	got := SynologyForwardRules(5080, 5443, true)
	want := []string{
		"Router port 443 (TCP) to your NAS, HTTPS port 5443",
		"Router port 80 (TCP) to your NAS, HTTP port 5080: needed for a free address, whose approval check arrives on port 80",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("%q", got)
	}
	got = SynologyForwardRules(5080, 5443, false)
	want[1] = "Router port 80 (TCP) to your NAS, HTTP port 5080: optional for your own domain, it only adds the http to https redirect"
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("%q", got)
	}
}

// Ports already taken are the reverse-proxy page's subject; the forward
// help names it.
func TestSynologyForwardHelpLinksTheReverseProxyPage(t *testing.T) {
	if SynologyReverseProxyURL != "https://gethyperdrop.com/downloads/server/reverse-proxy/" ||
		!strings.HasSuffix(SynologyForwardHelp, SynologyReverseProxyURL) {
		t.Fatalf("%q", SynologyForwardHelp)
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
// asks for, under its own field names, or the person types a domain into
// the wrong box.
func TestSynologyWizardSummaryNamesTheWizardsFields(t *testing.T) {
	s := SynologyWizardSummary("alice", "share.example.com", "")
	want := "Admin username: alice. Admin password: choose one, you sign in with it next. Or your own domain: share.example.com. HTTP port: 5080. HTTPS port: 5443. " +
		"Proxy address (optional): leave it empty unless a proxy forwards ports 443 and 80 to the NAS."
	if s != want {
		t.Fatalf("%q", s)
	}
}

// With a free name chosen, the summary names the wizard's own field rather
// than sending the person to type it into the domain box; no username keeps
// the wizard's default.
func TestSynologyWizardSummaryWithAFreeName(t *testing.T) {
	s := SynologyWizardSummary("", "share.example.com", "alice")
	want := "Admin username: admin. Admin password: choose one, you sign in with it next. Free address: alice. HTTP port: 5080. HTTPS port: 5443. " +
		"Proxy address (optional): leave it empty unless a proxy forwards ports 443 and 80 to the NAS."
	if s != want {
		t.Fatalf("%q", s)
	}
	if strings.Contains(s, "domain:") {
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
	want := "To share folders already on the NAS, grant the HyperDrop package read access: Control Panel, Shared Folder, Edit, Permissions, System internal user, HyperDrop."
	if SynologyLinkedFolderHint != want {
		t.Fatalf("%q", SynologyLinkedFolderHint)
	}
}

// Observed on real DSM 6.2.3, 7.2.2 and 7.3.2: Trust Level exists on DSM 6
// only and comes before either route; DSM 7 shows a third-party warning.
func TestTheSynologyDSMNote(t *testing.T) {
	want := "On DSM 6 only, first open Package Center, Settings, General and set Trust Level to Any publisher; DSM 7 has no Trust Level. " +
		"Then either add https://gethyperdrop.com/synology/ in Package Center, Settings, Package Sources and install HyperDrop from Community, so DSM picks the exact build for your NAS and offers updates, " +
		"or download the .spk for your DSM version and processor from the package page and use Package Center, Manual Install. " +
		"DSM 7 warns that the package comes from a third-party developer: click Agree, and the install wizard opens."
	if SynologyDSMNote != want {
		t.Fatalf("%q", SynologyDSMNote)
	}
}

// The terminal fallback is the command verified on DSM 6.2.3 and 7.2.2: the
// wizard's answers ride as wizard_* variables, and the package is started
// by hand because synopkg install does not start it.
func TestSynologyTerminalInstall(t *testing.T) {
	got := SynologyTerminalInstall("admin", "share.example.com", "")
	want := []string{
		"sudo wizard_admin_password='your password' wizard_domain=share.example.com /usr/syno/bin/synopkg install hyperdrop.spk",
		"sudo /usr/syno/bin/synopkg start hyperdrop",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("%q", got)
	}
	got = SynologyTerminalInstall("carol", "", "alice")
	if got[0] != "sudo wizard_admin_user=carol wizard_admin_password='your password' wizard_ddns_name=alice /usr/syno/bin/synopkg install hyperdrop.spk" {
		t.Fatalf("%q", got[0])
	}
}

// The NAS screens name the account the way the DSM install wizard does
// ("Admin username"), and the terminal fallback says where to run it, that
// the password is typed only into the NAS's own terminal, and what a quote
// in it needs.
func TestSynologyScreensSpeakTheWizardsWords(t *testing.T) {
	for _, want := range []string{"cd into the folder holding the .spk",
		"Type the password only in the NAS terminal", "never paste it into a chat",
		`'\''`} {
		if !strings.Contains(SynologyTerminalHelp, want) {
			t.Errorf("SynologyTerminalHelp is missing %q: %s", want, SynologyTerminalHelp)
		}
	}
	fk := okFake()
	fk.publicIP = "198.51.100.7"
	rec := &recorder{}
	f := New(Synology, fk, rec.emit, nil)
	f.Start(context.Background())
	if l := field(rec.last(), "adminUser").Label; l != "Admin username" {
		t.Errorf("nas-domain adminUser label %q", l)
	}
	f.Act(context.Background(), Input{Action: "continue", Values: map[string]string{"kind": "free", "name": "mynas", "publicIP": "198.51.100.7", "adminUser": "admin"}})
	if h := field(rec.last(), "terminal").Help; h != SynologyTerminalHelp {
		t.Errorf("terminal help %q", h)
	}
	f.Act(context.Background(), Input{Action: "continue"})
	s := rec.last()
	if s.Screen != "nas-signin" || field(s, "user").Label != "Admin username" {
		t.Errorf("%q user label %q", s.Screen, field(s, "user").Label)
	}
}
