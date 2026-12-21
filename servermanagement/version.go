// Package servermanagement holds the identity every part of the Server Management
// binary agrees on: its id, bundle id, URL scheme, marketing version and
// build number.
package servermanagement

const (
	ID       = "server-management"
	BundleID = "com.gethyperdrop.server-management"
	// Scheme is the URL scheme the app and the website open doors with.
	Scheme  = "hyperdrop-server-management"
	Version = "1.10.0"
	// Build moves up by one per release, never back.
	Build = 32
	// ManifestURL is the release manifest the update notice reads.
	ManifestURL  = "https://gethyperdrop.com/downloads/server-management/releases.json"
	DownloadPage = "https://gethyperdrop.com/downloads/server-management/"
)
