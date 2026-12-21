package window

import (
	"errors"
	"net"
	"net/url"

	"hyperdrop/core/agents"
)

// ErrNotOpened refuses an address this app does not hand to the system.
var ErrNotOpened = errors.New("this address is not one Server Management opens")

// opens reports whether u is an address the system opener may be handed: a
// web page over https, this app's own page on the loopback, or the HyperDrop
// app's link. A link shown in a window can carry a server's answer (a free
// name's approval page), and the opener runs whatever program a scheme or a
// file path names, so nothing else is passed to it.
func opens(u string) bool {
	parsed, err := url.Parse(u)
	if err != nil {
		return false
	}
	switch parsed.Scheme {
	case "https":
		return parsed.Hostname() != ""
	case "http":
		ip := net.ParseIP(parsed.Hostname())
		return ip != nil && ip.IsLoopback()
	case "hyperdrop":
		return true
	}
	return false
}

// OpenWebPage hands an https page to the default browser and refuses any
// other address: what a link shown in a window may open.
func OpenWebPage(u string) error {
	if parsed, err := url.Parse(u); err != nil || parsed.Scheme != "https" {
		return ErrNotOpened
	}
	return OpenInBrowser(u)
}

// OpenInBrowser hands the URL to the default browser and returns at once.
// The opener is waited for in the background, so it leaves no zombie in a
// long-lived process.
func OpenInBrowser(u string) error {
	if !opens(u) {
		return ErrNotOpened
	}
	cmd := agents.OpenerCommand(u)
	if err := cmd.Start(); err != nil {
		return err
	}
	go cmd.Wait()
	return nil
}
