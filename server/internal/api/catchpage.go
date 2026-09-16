package api

// catchData is what the /catch/{id} upload page renders: page copy only,
// never the catch's content. The uploader sees their own session's
// progress and nothing anyone else sent (blind drop).
type catchData struct {
	ID     string
	Name   string
	Note   string
	Closed bool
}

// catchTmpl is the public upload page: inline CSS and vanilla JS like
// every other public page (no assets on disk, no external resources).
// Uploads are sequential XHR PUTs, XHR because fetch exposes no upload
// progress. The PUT URL is built absolute from the catch id: the page
// URL /catch/{id} has no trailing slash, so a relative "files/x" would
// resolve outside the catch.
var catchTmpl = page("catch", "catch.html")
