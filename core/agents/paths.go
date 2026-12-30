package agents

import (
	"os"
	"path/filepath"
	"strings"
)

// sysPath is a fixed system path (written with forward slashes) under the
// Env's system root.
func sysPath(e Env, p string) string {
	return filepath.Join(e.sysRoot, filepath.FromSlash(p))
}

func isFile(p string) bool {
	fi, err := os.Stat(p)
	return err == nil && !fi.IsDir()
}

func isDir(p string) bool {
	fi, err := os.Stat(p)
	return err == nil && fi.IsDir()
}

// findCLI looks name up on PATH, then at the fixed candidates GUI apps need
// (their PATH is minimal). homeCands are relative to the home directory;
// sysCands are absolute Unix paths, skipped on Windows, where a home
// candidate is looked for with ".exe".
func findCLI(e Env, name string, homeCands, sysCands []string) string {
	if e.LookPath != nil {
		if p, err := e.LookPath(name); err == nil {
			if abs, err := filepath.Abs(p); err == nil {
				return abs
			}
			return p
		}
	}
	for _, c := range homeCands {
		p := filepath.Join(e.Home, filepath.FromSlash(c))
		if e.GOOS == "windows" {
			p += ".exe"
		}
		if isFile(p) {
			return p
		}
	}
	if e.GOOS == "windows" {
		return ""
	}
	for _, c := range sysCands {
		if p := sysPath(e, c); isFile(p) {
			return p
		}
	}
	return ""
}

// binCands are the directories npm, Homebrew and user installs put a CLI in.
func binCands(name string) (home, sys []string) {
	return []string{".local/bin/" + name}, []string{"/opt/homebrew/bin/" + name, "/usr/local/bin/" + name}
}

func appData(e Env) string {
	if e.AppData != "" {
		return e.AppData
	}
	return filepath.Join(e.Home, "AppData", "Roaming")
}

func localAppData(e Env) string {
	if e.LocalAppData != "" {
		return e.LocalAppData
	}
	return filepath.Join(e.Home, "AppData", "Local")
}

// claudeDesktopDir is Claude Desktop's config directory. On Windows the
// Microsoft Store (MSIX) install keeps it in its package's virtualized
// Roaming folder, used whenever one exists.
func claudeDesktopDir(e Env) string {
	switch e.GOOS {
	case "darwin":
		return filepath.Join(e.Home, "Library", "Application Support", "Claude")
	case "windows":
		matches, _ := filepath.Glob(filepath.Join(localAppData(e), "Packages", "Claude_*", "LocalCache", "Roaming", "Claude"))
		for _, m := range matches {
			if isDir(m) {
				return m
			}
		}
		return filepath.Join(appData(e), "Claude")
	default:
		return filepath.Join(e.Home, ".config", "Claude")
	}
}

// vscodeUserDir is VS Code's user settings directory.
func vscodeUserDir(e Env) string {
	switch e.GOOS {
	case "darwin":
		return filepath.Join(e.Home, "Library", "Application Support", "Code", "User")
	case "windows":
		return filepath.Join(appData(e), "Code", "User")
	default:
		return filepath.Join(e.Home, ".config", "Code", "User")
	}
}

func codexHome(e Env) string {
	if e.CodexHome != "" {
		return e.CodexHome
	}
	return filepath.Join(e.Home, ".codex")
}

// isTranslocated reports a binary running from macOS's App Translocation
// mount, a path that disappears once the app quits.
func isTranslocated(bin string) bool { return strings.Contains(bin, "/AppTranslocation/") }
