package apibase

import (
	"context"
	"fmt"

	"hyperdrop/core/compatverdict"
	"hyperdrop/core/compatwindow"
)

// VersionMismatchHelp is the page every refusal outside the window links:
// how to update each side, and how to install and hold an older client.
const VersionMismatchHelp = "https://gethyperdrop.com/docs/updates/#version-mismatch"

// Window answers the range of server MAJOR.MINOR this client works with, as
// major and the lowest and highest minor: every server
// compatwindow.Compatible accepts for this client's contract. This client
// also accepts every newer server of its major when its contract opens
// (WindowOpen): highest is then what the servers this tree knows serve.
func Window() (major, lowest, highest int) {
	return windowOf(compatwindow.Contract, compatwindow.OldestServer)
}

// windowOf is compatverdict.WindowOf as three numbers; an unreadable contract has
// the zero window.
func windowOf(expected, oldest string) (major, lowest, highest int) {
	w, _ := compatverdict.WindowOf(expected, oldest)
	return w.Major, w.Lowest, w.Highest
}

// WindowOpen says whether this client accepts every newer server of its
// major (compatwindow.Opens).
func WindowOpen() bool { return compatwindow.Opens(compatwindow.Contract) }

// WindowText is the window as a reader sees it: "v1.2 to v1.3", or for an
// open window "v1.8 or newer v1".
func WindowText() string {
	major, lowest, highest := Window()
	if WindowOpen() {
		return fmt.Sprintf("v%d.%d or newer v%d", major, lowest, major)
	}
	return fmt.Sprintf("v%d.%d to v%d.%d", major, lowest, major, highest)
}

// Compat is the client/server version verdict. Patch differences never
// matter: only major.minor is compared, against the window.
type Compat struct {
	// Code is compatverdict.CompatVerdict's "ok", "server-outdated" or
	// "client-outdated"; never its "unknown", since CheckCompat answers an
	// unreadable server version as an error first.
	Code     string
	Message  string // human-readable, actionable; empty when ok
	ServerID string // the live server's stable identity (from /api/health)
}

// CheckCompat places the live server's MAJOR.MINOR against this client's
// window: inside it the verdict is ok, below it server-outdated, above it
// client-outdated. Transport failures and unparseable versions are returned
// as errors: offline or not-a-hyperdrop-server is not a verdict.
func (c *Client) CheckCompat(ctx context.Context) (Compat, error) {
	h, err := c.CachedHealth(ctx)
	if err != nil {
		return Compat{}, err
	}
	v := h.Version
	if _, _, ok := compatverdict.MajorMinor(v); !ok {
		return Compat{}, notHyperDrop{fmt.Errorf("unexpected server version %q", v)}
	}
	compat := Compat{Code: compatverdict.CompatVerdict(v, compatwindow.Contract, compatwindow.OldestServer), ServerID: h.ServerID}
	// A number too large for the window to read is as unreadable as text.
	if compat.Code == string(compatwindow.Unknown) {
		return Compat{}, notHyperDrop{fmt.Errorf("unexpected server version %q", v)}
	}
	switch compat.Code {
	case "server-outdated":
		compat.Message = fmt.Sprintf("server v%s is older than this app supports (%s): %s. Help: %s", v, WindowText(), serverUpdateAdvice(h), VersionMismatchHelp)
	case "client-outdated":
		compat.Message = fmt.Sprintf("server v%s is newer than this app supports (%s) — update HyperDrop (app/CLI): %s", v, WindowText(), VersionMismatchHelp)
	}
	return compat, nil
}

// serverUpdateAdvice names the update path that works for this install,
// split the way `hyperdrop server update` refuses: Package Center owns a
// Synology server's binary, and a server without the root-owned installer
// unit (one the provisioner did not install) takes no update over the API.
func serverUpdateAdvice(h HealthInfo) string {
	switch {
	case h.Channel == "synology":
		return "an admin updates the HyperDrop package in Synology Package Center on the NAS"
	case !h.UpdateOverAPI:
		return "it runs without HyperDrop's updater (started by hand or in a container), so an admin updates it the way it was started, or installs it with HyperDrop Server Management to update it over the network"
	default:
		return "an admin updates it with Update Server in HyperDrop, or with 'hyperdrop server update'"
	}
}
