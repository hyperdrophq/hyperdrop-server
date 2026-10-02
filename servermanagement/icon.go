package servermanagement

import _ "embed"

// Icon is the app's icon as a PNG, which a Windows or Linux window shows in
// its title bar and taskbar; the macOS bundle carries its own.
//
//go:embed icon.png
var Icon []byte
