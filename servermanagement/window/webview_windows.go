//go:build windows && !nowebview

package window

import (
	"context"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"unsafe"

	webview2 "github.com/jchv/go-webview2"
	"github.com/jchv/go-webview2/webviewloader"
	"golang.org/x/sys/windows"
)

var (
	user32                            = windows.NewLazySystemDLL("user32.dll")
	kernel32                          = windows.NewLazySystemDLL("kernel32.dll")
	procSetProcessDpiAwarenessContext = user32.NewProc("SetProcessDpiAwarenessContext")
	procGetDpiForSystem               = user32.NewProc("GetDpiForSystem")
	procGetSystemMetrics              = user32.NewProc("GetSystemMetrics")
	procCreateIconFromResourceEx      = user32.NewProc("CreateIconFromResourceEx")
	procSendMessageW                  = user32.NewProc("SendMessageW")
	procGetConsoleProcessList         = kernel32.NewProc("GetConsoleProcessList")
	procFreeConsole                   = kernel32.NewProc("FreeConsole")
)

// WebviewAvailable reports whether the WebView2 runtime is installed. It
// ships with Windows 11 and reaches Windows 10 through Windows Update; a
// machine without it gets the browser.
func WebviewAvailable() bool {
	v, err := webviewloader.GetInstalledVersion()
	return err == nil && v != ""
}

// Open shows url in a WebView2 window sized for the wizard and blocks until
// it is closed or ctx ends, answering ErrNoWebview when the window cannot
// be made. icon is a PNG set as the window's icon. The process is
// per-monitor DPI aware, so the page renders sharp at any display scale,
// and the window is sized in pixels at the primary display's scale.
func Open(ctx context.Context, u, title string, icon []byte, external func(string)) error {
	base, err := url.Parse(u)
	if err != nil {
		return err
	}
	// WebView2 posts its dispatch queue to the thread that made the window
	// and Run pumps that thread's messages, so both stay on this one.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	beDPIAware()
	width, height := scaled(windowWidth), scaled(windowHeight)
	w := webview2.NewWithOptions(webview2.WebViewOptions{
		AutoFocus: true,
		DataPath:  dataPath(),
		WindowOptions: webview2.WindowOptions{
			Title:  title,
			Width:  uint(width),
			Height: uint(height),
			Center: true,
		},
	})
	if w == nil {
		return ErrNoWebview
	}
	defer w.Destroy()
	w.SetSize(width, height, webview2.HintMin)
	setIcon(uintptr(w.Window()), icon)
	releaseOwnConsole()
	show(ctx, w, base, u, external)
	return nil
}

// dataPath is where WebView2 keeps its profile: under %LOCALAPPDATA%, the
// place Windows expects a browser cache, rather than the library's default
// of a folder named after the executable in %APPDATA%. Empty, the
// library's default, when the folder is unknown.
func dataPath() string {
	dir, err := os.UserCacheDir()
	if err != nil {
		return ""
	}
	return filepath.Join(dir, "HyperDrop Server Management", "WebView2")
}

// beDPIAware makes the process per-monitor DPI aware (v2). Without it
// Windows draws the window at 96 DPI and stretches it, blurring the page on
// any scaled display. Windows before 10 1703 lacks the call and keeps the
// stretched window.
func beDPIAware() {
	const perMonitorAwareV2 = ^uintptr(3) // DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2, (HANDLE)-4
	if procSetProcessDpiAwarenessContext.Find() == nil {
		procSetProcessDpiAwarenessContext.Call(perMonitorAwareV2)
	}
}

// scaled converts a size at 100% scale to pixels at the primary display's
// scale.
func scaled(n int) int {
	if procGetDpiForSystem.Find() != nil {
		return n
	}
	dpi, _, _ := procGetDpiForSystem.Call()
	if dpi == 0 {
		return n
	}
	return n * int(dpi) / 96
}

// setIcon gives hwnd png as its title-bar and taskbar icon. Windows Vista
// and later read a PNG directly as icon resource bits.
func setIcon(hwnd uintptr, png []byte) {
	if len(png) == 0 {
		return
	}
	const (
		wmSetIcon   = 0x0080
		iconSmall   = 0
		iconBig     = 1
		smCxIcon    = 11
		smCxSmIcon  = 49
		iconVersion = 0x00030000
	)
	for _, which := range []struct{ kind, metric uintptr }{{iconBig, smCxIcon}, {iconSmall, smCxSmIcon}} {
		size, _, _ := procGetSystemMetrics.Call(which.metric)
		h, _, _ := procCreateIconFromResourceEx.Call(uintptr(unsafe.Pointer(&png[0])), uintptr(len(png)), 1, iconVersion, size, size, 0)
		if h != 0 {
			procSendMessageW.Call(hwnd, wmSetIcon, which.kind, h)
		}
	}
	runtime.KeepAlive(png)
}

// releaseOwnConsole closes the console window Windows opened for this
// program when it was started from Explorer: the program is a console
// program so that its command line can print, and a double-click would
// otherwise leave an empty console behind the window. A console this
// process shares with a shell (cmd, PowerShell, a terminal) is left alone.
func releaseOwnConsole() {
	var pids [2]uint32
	n, _, _ := procGetConsoleProcessList.Call(uintptr(unsafe.Pointer(&pids[0])), uintptr(len(pids)))
	if n == 1 {
		procFreeConsole.Call()
	}
}
