// Package scheme makes this Server Management the handler of its
// hyperdrop-server-management: URL scheme for the Windows user who runs it.
// The Mac registers the scheme in its Info.plist and a Linux package in its
// .desktop file, both at install; a Windows archive has no install step, so
// the program writes HKCU\Software\Classes\hyperdrop-server-management itself
// on a run whose path the registry does not already name. A door then
// reaches the program as its one argument, as it does on Linux.
package scheme

import (
	"errors"
	"strings"

	servermanagement "hyperdrop/servermanagement"
)

// Store is the registry under HKCU\Software\Classes: Get reads a string value
// of a key (name "" is the key's default value), answering ok false when the
// key or the value is missing; Set creates the key as needed and writes the
// value. Tests hand Register a map, never the real registry.
type Store interface {
	Get(key, name string) (value string, ok bool, err error)
	Set(key, name, value string) error
}

// The keys and values Register writes, under the classes root.
const (
	Key        = servermanagement.Scheme
	CommandKey = Key + `\shell\open\command`
	IconKey    = Key + `\DefaultIcon`
	// Description is the scheme key's default value, the name Windows gives
	// the protocol.
	Description = "URL:HyperDrop Server Management"
)

// Command is the open command that runs exe with the URL as its one
// argument.
func Command(exe string) string { return `"` + exe + `" "%1"` }

// Registrable reports whether exe may be named as the handler: a path is
// known, and it is not the copy a self-update set aside (<exe>.old), which
// the next start removes.
func Registrable(exe string) bool {
	return exe != "" && !strings.HasSuffix(strings.ToLower(exe), ".old") && !strings.ContainsAny(exe, "\"\x00")
}

// Register names exe as the scheme's handler in s unless s already names it
// with the scheme marked as a URL protocol, and answers whether it wrote. A
// value that cannot be read counts as different, so the write is tried.
func Register(s Store, exe string) (bool, error) {
	if !Registrable(exe) {
		return false, errors.New("no program path to register")
	}
	command, ok, err := s.Get(CommandKey, "")
	_, marked, markErr := s.Get(Key, "URL Protocol")
	if err == nil && markErr == nil && ok && marked && strings.EqualFold(command, Command(exe)) {
		return false, nil
	}
	for _, v := range []struct{ key, name, value string }{
		{Key, "", Description},
		{Key, "URL Protocol", ""},
		{IconKey, "", `"` + exe + `",0`},
		// The command last: until it is written the scheme opens the program it
		// named before, or nothing.
		{CommandKey, "", Command(exe)},
	} {
		if err := s.Set(v.key, v.name, v.value); err != nil {
			return false, err
		}
	}
	return true, nil
}
