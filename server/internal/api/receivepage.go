package api

// receiveData is what the /req/{id} upload page renders: page copy only,
// never the request's content. The uploader sees their own session's
// progress and nothing anyone else sent (blind drop).
type receiveData struct {
	ID     string
	Name   string
	Note   string
	Closed bool
}

// receiveTmpl is the public upload page: inline CSS and vanilla JS like
// every other public page (no assets on disk, no external resources).
// Uploads are sequential XHR PUTs, XHR because fetch exposes no upload
// progress. The PUT URL is built absolute from the request id: the page
// URL /req/{id} has no trailing slash, so a relative "files/x" would
// resolve outside the request.
var receiveTmpl = page("receive", "receive.html")
