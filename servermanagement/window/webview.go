//go:build !nowebview

package window

import (
	"context"
	"net/url"

	webview "github.com/webview/webview_go"
)

func WebviewAvailable() bool { return true }

// Open shows url in a window sized for the wizard and blocks until it is
// closed or ctx ends. Navigation off the loopback origin is refused in the
// page (target=_blank links) and routed to external. The goroutine watching
// ctx always exits before the webview is destroyed, so it never dispatches
// against a freed handle.
func Open(ctx context.Context, u, title string, external func(string)) error {
	base, err := url.Parse(u)
	if err != nil {
		return err
	}
	w := webview.New(false)
	defer w.Destroy()

	// done tells the watcher goroutine to stop; watcherExited confirms it
	// has. Closing done and waiting for watcherExited runs before Destroy
	// (defers run last declared first), so the goroutine never touches w
	// after it is freed.
	done := make(chan struct{})
	watcherExited := make(chan struct{})
	defer func() {
		close(done)
		<-watcherExited
	}()

	w.SetTitle(title)
	w.SetSize(880, 640, webview.HintNone)
	w.SetSize(880, 640, webview.HintMin)
	installEditMenu()
	// The page opens external links through window.open; bind it to the
	// browser so the webview never leaves its origin.
	w.Bind("hdpOpenExternal", func(target string) {
		if !sameOrigin(base, target) {
			external(target)
		}
	})
	w.Init(`window.open = function (u) { hdpOpenExternal(String(u)); return null; };
document.addEventListener("click", function (e) {
  var a = e.target && e.target.closest ? e.target.closest("a[target=_blank]") : null;
  if (a) { e.preventDefault(); hdpOpenExternal(a.href); }
}, true);`)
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
	return nil
}
