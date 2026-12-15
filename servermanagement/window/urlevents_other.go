//go:build !darwin || nowebview

package window

// installURLHandler does nothing: only the macOS webview build receives
// URLs from LaunchServices; elsewhere a door arrives as an argument.
func installURLHandler() {}

// activate does nothing without a window this process owns.
func activate() {}

// canOpenScheme answers false: no system here tells which app handles a
// scheme.
func canOpenScheme(string) bool { return false }
