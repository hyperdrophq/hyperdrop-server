package webapp

import (
	"net/http"
	"strings"
)

// frameDir is where a bundle keeps the documents its page shows in a frame
// (the 3D model viewer), and framePrefix where they are served.
const (
	frameDir    = "frames/"
	framePrefix = "/app/" + frameDir
)

// previewPrefix is where the file origin answers the viewer's preview
// tickets.
const previewPrefix = "/preview/"

// CSP is the Content-Security-Policy of every /app answer but a frame's
// (frameCSP). appOrigin and fileOrigin are the origins the page and uploaded
// bytes are served from (https://<domain>, https://files.<domain>); both ""
// when the server has one origin. The page shows images and media from the
// file origin, and reads and frames only what a preview ticket serves there
// and its own frames. A frame-src also binds where a framed document may
// take itself, so an uploaded page cannot leave the file origin's previews.
// The page runs only its own script and the WebAssembly it compiles, with no
// inline script or style.
func CSP(appOrigin, fileOrigin string) string {
	files, previews, frames := "", "", "'self'"
	if fileOrigin != "" {
		files = " " + fileOrigin
		previews = files + previewPrefix
		frames = appOrigin + framePrefix + previews
	}
	return strings.Join([]string{
		"default-src 'none'",
		"script-src 'self' 'wasm-unsafe-eval'",
		"style-src 'self'",
		"img-src 'self' blob: data:" + files,
		"media-src 'self' blob:" + files,
		"connect-src 'self'" + previews,
		"frame-src " + frames,
		"font-src 'self'",
		"manifest-src 'self'",
		"worker-src 'self' blob:",
		"frame-ancestors 'none'",
		"base-uri 'none'",
		"form-action 'self'",
	}, "; ")
}

// frameCSP is the policy of a document under framePrefix. It draws files
// strangers may have sent, so it runs in an opaque origin with no reach into
// the page, the session or the network; its own policy, a hash of its one
// script, narrows script-src further. Only the page may frame it.
const frameCSP = "sandbox allow-scripts; default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; " +
	"img-src data: blob:; connect-src data: blob:; base-uri 'none'; form-action 'none'; frame-ancestors 'self'"

// SecurityHeaders sets the browser hardening every /app answer carries: the
// given CSP, no framing, no referrer, its own browsing context group, no type
// sniffing and none of the device features the page does not use.
func SecurityHeaders(h http.Header, csp string) {
	h.Set("Content-Security-Policy", csp)
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Cross-Origin-Opener-Policy", "same-origin")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=()")
}
