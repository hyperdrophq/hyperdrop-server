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

// SynologyLinkedFolderHint names the DSM path that grants the package read
// access to an existing shared folder, which the install wizard cannot do.
const SynologyLinkedFolderHint = "To share folders already on the NAS, grant the HyperDrop package read access: Control Panel, Shared Folder, Edit, Permissions, System internal user, HyperDrop. On DSM 6, grant it to a group instead: Permissions, Local groups, hyperdrop-folders."

// SynologyDSMNote is how a downloaded .spk is installed on each DSM
// generation.
const SynologyDSMNote = "Package Center, Manual Install, pick the .spk for your DSM version (7 or 6) and processor. On DSM 6 and older DSM 7, allow it under Settings, Trust Level: Any publisher. DSM 7.2.2 and newer refuse unsigned packages in Package Center; install from a terminal instead (enable SSH once, then: sudo synopkg install <the .spk>)."

// SynologyForwardRules are the two router forwards the NAS needs: WAN 443
// to the HTTPS port (certificates issue over TLS-ALPN-01) and WAN 80 to the
// HTTP port (account approval).
func SynologyForwardRules(httpPort, httpsPort int) []string {
	return []string{
		fmt.Sprintf("WAN port 443 (TCP) to your NAS, port %d", httpsPort),
		fmt.Sprintf("WAN port 80 (TCP) to your NAS, port %d, required for account approval", httpPort),
	}
}

// SynologyWizardSummary is what to type into the package's install wizard.
// A free name goes in the wizard's own free-address field, never the domain
// box.
func SynologyWizardSummary(domain, freeName string) string {
	address := "Domain: " + domain
	if freeName != "" {
		address = "Free HyperDrop address: " + freeName
	}
	return fmt.Sprintf("Admin password: choose one, you sign in with it next. %s. HTTP port: %d. HTTPS port: %d.",
		address, SynologyHTTPPort, SynologyHTTPSPort)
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
