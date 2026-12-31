//go:build linux && !nowebview

package window

import (
	"context"
	"errors"
	"net/url"
	"os"
	"runtime"
	"sync"
	"unsafe"

	"github.com/ebitengine/purego"
	"golang.org/x/sys/unix"
)

// webkitLibraries are the WebKitGTK builds for GTK 3 the window can use,
// newest API first. Each pulls in GTK, GLib and JavaScriptCore, whose
// symbols are then found through its handle.
var webkitLibraries = []string{"libwebkit2gtk-4.1.so.0", "libwebkit2gtk-4.0.so.37"}

// gtk is the slice of GLib, GTK 3 and WebKitGTK the window calls, resolved
// at run time rather than linked, so the binary starts on a machine with
// none of them (a server, a container) and runs in browser mode there.
var gtk struct {
	once sync.Once
	err  error

	setPrgname        func(name string)
	initCheck         func(argc, argv uintptr) int32
	windowNew         func(kind int32) uintptr
	windowSetTitle    func(w uintptr, title string)
	windowSetDefault  func(w uintptr, width, height int32)
	windowSetPosition func(w uintptr, pos int32)
	windowSetIcon     func(w, pixbuf uintptr)
	widgetSetSizeReq  func(w uintptr, width, height int32)
	widgetShowAll     func(w uintptr)
	widgetDestroy     func(w uintptr)
	containerAdd      func(c, w uintptr)
	main              func()
	mainQuit          func()
	idleAdd           func(fn, data uintptr) uint32
	signalConnect     func(instance uintptr, signal string, handler, data, notify uintptr, flags int32) uint64
	objectUnref       func(o uintptr)
	free              func(p unsafe.Pointer)
	loaderNew         func() uintptr
	loaderWrite       func(l uintptr, buf unsafe.Pointer, n uintptr, err uintptr) int32
	loaderClose       func(l uintptr, err uintptr) int32
	loaderPixbuf      func(l uintptr) uintptr
	webViewNew        func() uintptr
	webViewLoadURI    func(v uintptr, uri string)
	webViewContent    func(v uintptr) uintptr
	scriptNew         func(src string, frames, at int32, allow, block uintptr) uintptr
	scriptUnref       func(s uintptr)
	contentAddScript  func(m, s uintptr)
	contentRegister   func(m uintptr, name string) int32
	resultValue       func(r uintptr) uintptr
	valueToString     func(v uintptr) *byte
	destroyCallback   uintptr
	idleCallback      uintptr
	messageCallback   uintptr
}

// loadGTK opens the first WebKitGTK it finds and resolves every function
// the window calls; any one missing means no window.
func loadGTK() error {
	gtk.once.Do(func() {
		var lib uintptr
		for _, name := range webkitLibraries {
			if h, err := purego.Dlopen(name, purego.RTLD_NOW|purego.RTLD_GLOBAL); err == nil {
				lib = h
				break
			}
		}
		if lib == 0 {
			gtk.err = ErrNoWebview
			return
		}
		defer func() {
			if r := recover(); r != nil {
				gtk.err = ErrNoWebview
			}
		}()
		for sym, fn := range map[string]any{
			"g_set_prgname":                            &gtk.setPrgname,
			"gtk_init_check":                           &gtk.initCheck,
			"gtk_window_new":                           &gtk.windowNew,
			"gtk_window_set_title":                     &gtk.windowSetTitle,
			"gtk_window_set_default_size":              &gtk.windowSetDefault,
			"gtk_window_set_position":                  &gtk.windowSetPosition,
			"gtk_window_set_icon":                      &gtk.windowSetIcon,
			"gtk_widget_set_size_request":              &gtk.widgetSetSizeReq,
			"gtk_widget_show_all":                      &gtk.widgetShowAll,
			"gtk_widget_destroy":                       &gtk.widgetDestroy,
			"gtk_container_add":                        &gtk.containerAdd,
			"gtk_main":                                 &gtk.main,
			"gtk_main_quit":                            &gtk.mainQuit,
			"g_idle_add":                               &gtk.idleAdd,
			"g_signal_connect_data":                    &gtk.signalConnect,
			"g_object_unref":                           &gtk.objectUnref,
			"g_free":                                   &gtk.free,
			"gdk_pixbuf_loader_new":                    &gtk.loaderNew,
			"gdk_pixbuf_loader_write":                  &gtk.loaderWrite,
			"gdk_pixbuf_loader_close":                  &gtk.loaderClose,
			"gdk_pixbuf_loader_get_pixbuf":             &gtk.loaderPixbuf,
			"webkit_web_view_new":                      &gtk.webViewNew,
			"webkit_web_view_load_uri":                 &gtk.webViewLoadURI,
			"webkit_web_view_get_user_content_manager": &gtk.webViewContent,
			"webkit_user_script_new":                   &gtk.scriptNew,
			"webkit_user_script_unref":                 &gtk.scriptUnref,
			"webkit_user_content_manager_add_script":   &gtk.contentAddScript,
			"webkit_user_content_manager_register_script_message_handler": &gtk.contentRegister,
			"webkit_javascript_result_get_js_value":                       &gtk.resultValue,
			"jsc_value_to_string":                                         &gtk.valueToString,
		} {
			purego.RegisterLibFunc(fn, lib, sym)
		}
		gtk.destroyCallback = purego.NewCallback(onDestroy)
		gtk.idleCallback = purego.NewCallback(onIdle)
		gtk.messageCallback = purego.NewCallback(onMessage)
	})
	return gtk.err
}

// WebviewAvailable reports whether a display is set and a WebKitGTK for
// GTK 3 can be loaded.
func WebviewAvailable() bool {
	if os.Getenv("DISPLAY") == "" && os.Getenv("WAYLAND_DISPLAY") == "" {
		return false
	}
	return loadGTK() == nil
}

// Open shows url in a WebKitGTK window sized for the wizard and blocks
// until it is closed or ctx ends, answering ErrNoWebview when GTK cannot
// reach a display or no WebKitGTK is installed. icon is a PNG set as the
// window's icon.
func Open(ctx context.Context, u, title string, icon []byte, external func(string)) error {
	base, err := url.Parse(u)
	if err != nil {
		return err
	}
	if err := loadGTK(); err != nil {
		return err
	}
	// Every GTK call, and gtk_main's callbacks, happen on the thread that
	// initialised GTK.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	gtk.setPrgname("hyperdrop-server-management")
	if gtk.initCheck(0, 0) == 0 {
		return ErrNoWebview
	}
	v, err := newGTKView(title, icon)
	if err != nil {
		return err
	}
	defer v.destroy()
	show(ctx, v, base, u, external)
	return nil
}

// gtkView is one window holding one web view, the engine show runs on
// Linux. Only one exists at a time: the GTK callbacks find it through
// current.
type gtkView struct {
	window, view, content uintptr
	closed                bool
	bindings              []func(string)
}

var (
	currentMu sync.Mutex
	current   *gtkView
	queue     []func()
)

func newGTKView(title string, icon []byte) (*gtkView, error) {
	const (
		toplevel       = 0 // GTK_WINDOW_TOPLEVEL
		positionCenter = 1 // GTK_WIN_POS_CENTER
	)
	win := gtk.windowNew(toplevel)
	view := gtk.webViewNew()
	if win == 0 || view == 0 {
		return nil, ErrNoWebview
	}
	v := &gtkView{window: win, view: view, content: gtk.webViewContent(view)}
	gtk.windowSetTitle(win, title)
	gtk.windowSetDefault(win, windowWidth, windowHeight)
	gtk.widgetSetSizeReq(win, windowWidth, windowHeight)
	gtk.windowSetPosition(win, positionCenter)
	setGTKIcon(win, icon)
	gtk.containerAdd(win, view)
	gtk.signalConnect(win, "destroy", gtk.destroyCallback, 0, 0, 0)
	currentMu.Lock()
	current = v
	currentMu.Unlock()
	return v, nil
}

// setGTKIcon decodes png with GdkPixbuf and sets it as win's icon.
func setGTKIcon(win uintptr, png []byte) {
	if len(png) == 0 {
		return
	}
	l := gtk.loaderNew()
	if l == 0 {
		return
	}
	defer gtk.objectUnref(l)
	ok := gtk.loaderWrite(l, unsafe.Pointer(&png[0]), uintptr(len(png)), 0) != 0
	runtime.KeepAlive(png)
	if gtk.loaderClose(l, 0) == 0 || !ok {
		return
	}
	if p := gtk.loaderPixbuf(l); p != 0 {
		gtk.windowSetIcon(win, p)
	}
}

// Bind exposes f, which must take one string, to the page as
// window.<name>(s), over a WebKit script message handler.
func (v *gtkView) Bind(name string, f interface{}) error {
	fn, ok := f.(func(string))
	if !ok {
		return errors.New("window: only func(string) can be bound")
	}
	if gtk.contentRegister(v.content, name) == 0 {
		return errors.New("window: cannot register " + name)
	}
	v.bindings = append(v.bindings, fn)
	gtk.signalConnect(v.content, "script-message-received::"+name, gtk.messageCallback, uintptr(len(v.bindings)-1), 0, 0)
	v.Init("window." + name + " = function (s) { window.webkit.messageHandlers." + name + ".postMessage(String(s)); };")
	return nil
}

// Init runs js at the start of every page load in the top frame.
func (v *gtkView) Init(js string) {
	const (
		topFrame      = 1 // WEBKIT_USER_CONTENT_INJECT_TOP_FRAME
		documentStart = 0 // WEBKIT_USER_SCRIPT_INJECT_AT_DOCUMENT_START
	)
	s := gtk.scriptNew(js, topFrame, documentStart, 0, 0)
	gtk.contentAddScript(v.content, s)
	gtk.scriptUnref(s)
}

func (v *gtkView) Navigate(u string) { gtk.webViewLoadURI(v.view, u) }

func (v *gtkView) Run() {
	gtk.widgetShowAll(v.window)
	gtk.main()
}

// Dispatch queues f for the GTK thread; g_idle_add is safe from any thread.
func (v *gtkView) Dispatch(f func()) {
	currentMu.Lock()
	queue = append(queue, f)
	currentMu.Unlock()
	gtk.idleAdd(gtk.idleCallback, 0)
}

func (v *gtkView) Terminate() { gtk.mainQuit() }

// destroy closes the window if the person did not, and forgets it.
func (v *gtkView) destroy() {
	currentMu.Lock()
	closed := v.closed
	current = nil
	queue = nil
	currentMu.Unlock()
	if !closed {
		gtk.widgetDestroy(v.window)
	}
}

// onDestroy is the window's destroy signal. While the window is current,
// the person closed it and gtk_main is still running, so it ends the loop;
// a destroy from gtkView.destroy comes after the loop has already returned.
func onDestroy(widget, data uintptr) uintptr {
	currentMu.Lock()
	v := current
	if v != nil {
		v.closed = true
	}
	currentMu.Unlock()
	if v != nil {
		gtk.mainQuit()
	}
	return 0
}

// onIdle runs every queued Dispatch on the GTK thread, then removes itself
// (G_SOURCE_REMOVE).
func onIdle(data uintptr) uintptr {
	currentMu.Lock()
	q := queue
	queue = nil
	currentMu.Unlock()
	for _, f := range q {
		f()
	}
	return 0
}

// onMessage is a script-message-received signal: it hands the message's
// string to the binding whose index Bind connected the handler with.
func onMessage(manager, result, index uintptr) uintptr {
	value := gtk.resultValue(result)
	if value == 0 {
		return 0
	}
	p := gtk.valueToString(value)
	if p == nil {
		return 0
	}
	str := unix.BytePtrToString(p)
	gtk.free(unsafe.Pointer(p))
	currentMu.Lock()
	var fn func(string)
	if current != nil && index < uintptr(len(current.bindings)) {
		fn = current.bindings[index]
	}
	currentMu.Unlock()
	if fn != nil {
		go fn(str)
	}
	return 0
}
