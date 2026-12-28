//go:build !darwin || nowebview

package window

import (
	"context"
	"os/exec"
	"strings"
	"time"

	"hyperdrop/servermanagement"
)

// installURLHandler does nothing: only the macOS webview build receives
// URLs from LaunchServices; elsewhere a door arrives as an argument.
func installURLHandler() {}

// activate does nothing without a window this process owns.
func activate() {}

// The Flatpak asks the host's OpenURI portal about registered handlers.
// Older portals do not implement SchemeSupported; the wizard still offers Copy.
func canOpenScheme(scheme string) bool {
	if servermanagement.Package != "flatpak" {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "gdbus", "call", "--session",
		"--dest", "org.freedesktop.portal.Desktop",
		"--object-path", "/org/freedesktop/portal/desktop",
		"--method", "org.freedesktop.portal.OpenURI.SchemeSupported", scheme, "{}").Output()
	return err == nil && strings.TrimSpace(string(out)) == "(true,)"
}
