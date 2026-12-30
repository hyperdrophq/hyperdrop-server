//go:build darwin && !nowebview

package window

import (
	"context"
	"net/url"

	webview "github.com/webview/webview_go"
)

func WebviewAvailable() bool { return true }

// Open shows url in a WKWebView window sized for the wizard and blocks
// until it is closed or ctx ends. The bundle carries the icon, so icon is
// unused here.
func Open(ctx context.Context, u, title string, icon []byte, external func(string)) error {
	base, err := url.Parse(u)
	if err != nil {
		return err
	}
	w := webview.New(false)
	defer w.Destroy()
	w.SetTitle(title)
	w.SetSize(windowWidth, windowHeight, webview.HintNone)
	w.SetSize(windowWidth, windowHeight, webview.HintMin)
	installEditMenu()
	show(ctx, w, base, u, external)
	return nil
}
