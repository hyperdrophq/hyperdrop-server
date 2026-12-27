package servermanagement

import (
	"path"
	"strings"
)

// ConfigDir is Server Management's own directory: the SSH host keys it has met
// (known_hosts), apart from the desktop app's. xdg is $XDG_CONFIG_HOME and
// appData %APPDATA%; either may be empty. Paths are joined with goos's
// separator, whatever this build runs on.
func ConfigDir(goos, home, xdg, appData string) string {
	switch goos {
	case "darwin":
		return path.Join(home, "Library", "Application Support", "HyperDrop Server Management")
	case "windows":
		if appData == "" {
			appData = windowsJoin(home, "AppData", "Roaming")
		}
		return windowsJoin(appData, "HyperDrop Server Management")
	}
	if xdg == "" {
		xdg = path.Join(home, ".config")
	}
	return path.Join(xdg, "hyperdrop-server-management")
}

// windowsJoin joins elements with a backslash, trimming the separators
// already at each seam.
func windowsJoin(elem ...string) string {
	out := strings.TrimRight(elem[0], `\/`)
	for _, e := range elem[1:] {
		out += `\` + strings.Trim(e, `\/`)
	}
	return out
}
