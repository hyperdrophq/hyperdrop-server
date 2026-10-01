//go:build !darwin && !nowebview

package window

// installEditMenu does nothing outside macOS, where the webview's toolkit
// routes the editing shortcuts to the page itself.
func installEditMenu() {}
