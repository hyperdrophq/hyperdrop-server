package flow

import "fmt"

// SynologyDownloadURL is the site's Synology section, where the .spk files
// for every DSM generation and CPU are published.
const SynologyDownloadURL = "https://gethyperdrop.com/downloads/synology/"

// SynologyPackageSource is the Package Source a NAS adds in Package Center
// to have DSM pick the exact build and offer updates.
const SynologyPackageSource = "https://gethyperdrop.com/synology/"

// SynologyHTTPPort and SynologyHTTPSPort are the package wizard's default
// listen ports (platforms/synology/WIZARD_UIFILES/install_uifile); the
// guide shows the same two numbers.
const SynologyHTTPPort, SynologyHTTPSPort = 5080, 5443

// SynologyInstallStepsURL and SynologyTerminalStepsURL are the site's
// Synology guide: the window shows the short version and links its install
// steps and its terminal fallback. Spelled out whole so website/test_links.py
// can check each anchor exists.
const (
	SynologyInstallStepsURL  = "https://gethyperdrop.com/docs/synology/#install"
	SynologyTerminalStepsURL = "https://gethyperdrop.com/docs/synology/#terminal"
)

// SynologyReverseProxyURL is the site's page for a NAS whose router ports
// 443 and 80 already go to DSM or another device.
const SynologyReverseProxyURL = "https://gethyperdrop.com/docs/reverse-proxy/"

// SynologyLinkedFolderHint names the DSM path that grants the package read
// access to an existing shared folder, which the install wizard cannot do.
const SynologyLinkedFolderHint = "To share folders already on the NAS, grant the HyperDrop package read access: Control Panel, Shared Folder, Edit, Permissions, System internal user, HyperDrop, Read."

// SynologyDSMNote is how Package Center installs the package, in the order
// the person meets each step. Observed on real DSM 6.2.3, 7.2.2 and 7.3.2:
// only DSM 6 has a Trust Level (it refuses third-party packages until it is
// Any publisher), and DSM 7 shows a third-party warning on both routes that
// the person accepts with Agree.
const SynologyDSMNote = "DSM 6 only: Package Center, Settings, General, Trust Level: Any publisher. " +
	"Then add " + SynologyPackageSource + " under Package Center, Settings, Package Sources and install HyperDrop from Community, " +
	"or download the .spk for your DSM version and processor and use Manual Install. " +
	"DSM 7 warns that the package is from a third-party developer: click Agree. The install wizard opens."

// SynologyTerminalHelp follows SynologyTerminalInstall, the fallback for a
// Package Center that refuses the file; turning on SSH and reading a
// refusal are on SynologyTerminalStepsURL.
const SynologyTerminalHelp = "Over SSH on the NAS, cd into the folder holding the .spk and run both lines with your own password and file name. " +
	"Type the password only in the NAS terminal, never paste it into a chat. " +
	`Write a ' in the password as '\''.`

// SynologyTerminalInstall is the fallback when Package Center refuses the
// .spk: synopkg passes the caller's environment to the package's scripts,
// so the wizard's answers ride along as wizard_* variables (verified on DSM
// 6.2.3 and DSM 7.2.2). A terminal install does not start the package, so
// the second line does.
func SynologyTerminalInstall(adminUser, domain, freeName string) []string {
	address := "wizard_domain=" + domain
	if freeName != "" {
		address = "wizard_ddns_name=" + freeName
	}
	user := ""
	if adminUser != "" && adminUser != "admin" {
		user = "wizard_admin_user=" + adminUser + " "
	}
	return []string{
		"sudo " + user + "wizard_admin_password='your password' " + address + " /usr/syno/bin/synopkg install hyperdrop.spk",
		"sudo /usr/syno/bin/synopkg start hyperdrop",
	}
}

// SynologyForwardRules are the router forwards the NAS needs: port 443 to
// the HTTPS port always (certificates issue over TLS-ALPN-01), and port 80
// to the HTTP port, which a free address needs (its approval check arrives
// on 80) and a domain of the person's own uses only for the http to https
// redirect.
func SynologyForwardRules(httpPort, httpsPort int, freeName bool) []string {
	port80 := fmt.Sprintf("Router port 80 (TCP) to your NAS, HTTP port %d: optional for your own domain, it only adds the http to https redirect", httpPort)
	if freeName {
		port80 = fmt.Sprintf("Router port 80 (TCP) to your NAS, HTTP port %d: needed for a free address, whose approval check arrives on port 80", httpPort)
	}
	return []string{
		fmt.Sprintf("Router port 443 (TCP) to your NAS, HTTPS port %d", httpsPort),
		port80,
	}
}

// SynologyForwardHelp is what follows the forwards: when the certificate
// arrives, and where to go when the ports are already taken.
const SynologyForwardHelp = "The HTTPS certificate is issued once the address and the 443 forward are in place; the first start can take a few minutes. Ports 443 or 80 already used by DSM or another device: " + SynologyReverseProxyURL

// SynologyWizardSummary is what to type into the package's install wizard,
// under the wizard's own field names. A free name goes in the Free address
// field, never the domain box. An empty adminUser keeps the wizard's
// default.
func SynologyWizardSummary(adminUser, domain, freeName string) string {
	if adminUser == "" {
		adminUser = "admin"
	}
	address := "Or your own domain: " + domain
	if freeName != "" {
		address = "Free address: " + freeName
	}
	return fmt.Sprintf("Admin username: %s. Admin password: choose one, you sign in with it next. %s. HTTP port: %d. HTTPS port: %d. "+
		"Proxy address (optional): leave it empty unless a proxy sits in front of HyperDrop; then its address, 127.0.0.1 if it runs on the NAS.",
		adminUser, address, SynologyHTTPPort, SynologyHTTPSPort)
}

// SynologyRecords are the two A records a custom domain needs: the domain
// itself and its files. origin, the only name the server serves uploaded
// bytes from.
func SynologyRecords(domain, publicIP string) []Record {
	return []Record{
		{Type: "A", Host: domain, Value: publicIP, TTL: 300},
		{Type: "A", Host: "files." + domain, Value: publicIP, TTL: 300},
	}
}
