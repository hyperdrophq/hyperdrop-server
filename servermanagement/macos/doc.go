// Package macos holds the app bundle template build.sh and release.sh wrap
// the binary in on macOS: Info.plist (with @VERSION@ and @BUILD@ filled in
// from version.go) and AppIcon.icns. Nothing here compiles into the binary.
//
// The bundle, HyperDrop Server Management.app:
//
//	Contents/MacOS/hyperdrop-server-management               the wizard (cgo, webview)
//	Contents/Resources/AppIcon.icns
//	Contents/Info.plist                                 com.gethyperdrop.server-management, the hyperdrop-server-management:// scheme
//
// The bundle is signed as com.gethyperdrop.server-management with the hardened
// runtime. The wizard drives the native package in process and downloads
// the HyperDrop Server it installs itself.
package macos
