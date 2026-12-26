//go:build !windows

package scheme

// RegisterThisUser does nothing: the Mac bundle's Info.plist and a Linux
// package's .desktop file register the scheme at install.
func RegisterThisUser(string) (bool, error) { return false, nil }
