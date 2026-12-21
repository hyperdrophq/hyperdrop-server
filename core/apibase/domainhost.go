package apibase

import "strings"

// FileOriginLabel is the subdomain the server serves uploaded bytes from — the
// separate origin that keeps an uploaded .html off the page origin. The
// server's own copy is server/internal/api.ShareHost; the two must agree.
const FileOriginLabel = fileOriginLabel

// ShareHost is the hostname uploaded bytes are served from, for a domain.
// Empty in, empty out. A host that already carries the label is returned
// unchanged, so composing twice is safe.
func ShareHost(domain string) string {
	if domain == "" || strings.HasPrefix(domain, FileOriginLabel) {
		return domain
	}
	return FileOriginLabel + domain
}
