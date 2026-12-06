// Package window shows the wizard page: in a system webview the process
// owns, or in the default browser when no webview can start. The webview
// stays on the loopback origin; a link elsewhere opens in the browser.
package window

import (
	"errors"
	"net/url"
	"sync"
)

type Mode string

const (
	Webview Mode = "webview"
	Browser Mode = "browser"
)

var ErrNoWebview = errors.New("no system webview is available")

// Choose picks the browser when asked for or when the webview cannot start.
func Choose(preferBrowser bool, webviewAvailable bool) Mode {
	if preferBrowser || !webviewAvailable {
		return Browser
	}
	return Webview
}

// sameOrigin reports whether target is on base's scheme and host:port.
func sameOrigin(base *url.URL, target string) bool {
	u, err := url.Parse(target)
	if err != nil {
		return false
	}
	return u.Scheme == base.Scheme && u.Host == base.Host
}

var (
	urlMu sync.Mutex
	//lint:ignore U1000 only the Mac's URL events read it
	urlHandler func(string)
)

// OnURL installs the handler that receives every URL LaunchServices
// delivers to this process, each on its own goroutine; darwin webview
// builds only, a no-op elsewhere. It is called before the window opens, so
// the URL that launched the app reaches the handler too.
func OnURL(handler func(string)) {
	urlMu.Lock()
	urlHandler = handler
	urlMu.Unlock()
	installURLHandler()
}

// deliverURL hands one delivered URL to the installed handler.
//
//lint:ignore U1000 only the Mac's URL events call it
func deliverURL(u string) {
	urlMu.Lock()
	h := urlHandler
	urlMu.Unlock()
	if h != nil {
		go h(u)
	}
}

// Activate brings the window to the front.
func Activate() { activate() }

// CanOpenScheme reports whether some app handles scheme:// URLs
// (LaunchServices); false off macOS.
func CanOpenScheme(scheme string) bool { return canOpenScheme(scheme) }
