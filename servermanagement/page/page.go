// Package page is the wizard's page: one HTML file, one script and one
// stylesheet, embedded in the binary and served from the loopback server.
// The script is a renderer for the screen contract in package flow and
// knows nothing about provisioning itself.
package page

import "embed"

//go:embed index.html static/app.js static/style.css
var Assets embed.FS
