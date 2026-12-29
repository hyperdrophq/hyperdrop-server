//go:build !nowebview && (darwin || linux || windows)

package window

import (
	"context"
	"net/url"
	"sync"
)

// Window size, in points on macOS and Linux and in pixels at 100% scale on
// Windows: the size it opens at and the smallest it can be made.
const (
	windowWidth  = 880
	windowHeight = 640
)

// engine is what show needs of a platform's webview: webview_go's on
// macOS, go-webview2's on Windows, gtkView on Linux. Run blocks until the
// window closes or Terminate is called; Dispatch runs f on the thread Run
// is on, from any goroutine.
type engine interface {
	Bind(name string, f interface{}) error
	Init(js string)
	Navigate(u string)
	Run()
	Dispatch(f func())
	Terminate()
}

// externalLinks routes window.open and target=_blank links to the bound
// hdpOpenExternal, so the webview itself never leaves its origin.
const externalLinks = `window.open = function (u) { hdpOpenExternal(String(u)); return null; };
document.addEventListener("click", function (e) {
  var a = e.target && e.target.closest ? e.target.closest("a[target=_blank]") : null;
  if (a) { e.preventDefault(); hdpOpenExternal(a.href); }
}, true);`

// closeBinding is the function the page calls to close its own window, as
// window.hdpCloseWindow(""). None of the system webviews closes its window
// on window.close(): WKWebView and WebView2 hand that request to the program,
// which webview_go and go-webview2 drop, and WebKitGTK raises a close signal
// gtkView does not connect. A job's final screen closes its window through
// this binding instead; by then the job's page server has closed, so the
// request cannot go through the loopback server either.
const closeBinding = "hdpCloseWindow"

// show loads u in w and runs it until the window is closed, the page calls
// closeBinding, or ctx ends. A link off base's origin is handed to external.
// The goroutine watching ctx has exited by the time show returns, and the
// close binding dispatches nothing afterward, so the caller may destroy w
// then without anything dispatching against a freed handle.
func show(ctx context.Context, w engine, base *url.URL, u string, external func(string)) {
	done := make(chan struct{})
	watcherExited := make(chan struct{})
	var closeMu sync.Mutex
	closing := false
	defer func() {
		closeMu.Lock()
		closing = true
		closeMu.Unlock()
		close(done)
		<-watcherExited
	}()

	w.Bind("hdpOpenExternal", func(target string) {
		if !sameOrigin(base, target) {
			external(target)
		}
	})
	// The binding takes one string because gtkView binds nothing else.
	w.Bind(closeBinding, func(string) {
		closeMu.Lock()
		defer closeMu.Unlock()
		if closing {
			return
		}
		closing = true
		w.Dispatch(w.Terminate)
	})
	w.Init(externalLinks)
	go func() {
		defer close(watcherExited)
		select {
		case <-ctx.Done():
			w.Dispatch(w.Terminate)
		case <-done:
		}
	}()
	w.Navigate(u)
	w.Run()
}
