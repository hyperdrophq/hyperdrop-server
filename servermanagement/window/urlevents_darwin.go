//go:build darwin && !nowebview

package window

/*
#cgo CFLAGS: -x objective-c
#cgo LDFLAGS: -framework Cocoa -framework CoreServices
#include <stdlib.h>

// Defined in urlevents_darwin.m.
void hdpInstallURLHandler(void);
void hdpActivate(void);
int hdpCanOpen(const char *scheme);
*/
import "C"

import "unsafe"

// hdpGoURL receives each URL the Apple Event handler reads, as a C string
// the handler allocated and this function frees.
//
//export hdpGoURL
func hdpGoURL(u *C.char) {
	s := C.GoString(u)
	C.free(unsafe.Pointer(u))
	deliverURL(s)
}

func installURLHandler() { C.hdpInstallURLHandler() }

func activate() { C.hdpActivate() }

func canOpenScheme(scheme string) bool {
	cs := C.CString(scheme)
	defer C.free(unsafe.Pointer(cs))
	return C.hdpCanOpen(cs) != 0
}
