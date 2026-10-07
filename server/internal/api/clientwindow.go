package api

import (
	"fmt"
	"net/http"
	"strconv"
	"strings"
)

// clientWindowMinors is how many minors a client may stand from this server
// within the same major: the width of the client's own window
// (core/api.WindowMinors), pinned by TestTheServersClientWindowMatchesTheClients.
// A client checks the window before it sends a credential; the server's check
// stops what that cannot: a long-running client (sync, an MCP session) that a
// server update left outside the window.
const clientWindowMinors = 1

// versionHelp is the page a refusal links, the one the clients' own refusals
// link.
const versionHelp = "https://gethyperdrop.com/docs/updates/#version-mismatch"

func majorMinor(v string) (major, minor int, ok bool) {
	parts := strings.SplitN(v, ".", 3)
	if len(parts) < 2 {
		return 0, 0, false
	}
	ma, err1 := strconv.Atoi(parts[0])
	mi, err2 := strconv.Atoi(parts[1])
	return ma, mi, err1 == nil && err2 == nil
}

// refuseClientOutsideWindow answers 409 and reports true when the client
// version a request names (X-HyperDrop-Client) is outside this server's
// window: client-outdated for a client too old for this server,
// server-outdated for one too new. A request that names no client, or one
// that does not parse, is let through: there is nothing to judge.
func (h *handler) refuseClientOutsideWindow(w http.ResponseWriter, client string) bool {
	cMaj, cMin, cok := majorMinor(client)
	sMaj, sMin, sok := majorMinor(h.version)
	if !cok || !sok {
		return false
	}
	switch {
	case cMaj == sMaj && cMin >= sMin-clientWindowMinors && cMin <= sMin+clientWindowMinors:
		return false
	case cMaj < sMaj || (cMaj == sMaj && cMin < sMin):
		writeErrorCode(w, http.StatusConflict, "client-outdated", fmt.Sprintf(
			"this server runs v%s, which HyperDrop v%s does not work with: update HyperDrop (app/CLI): %s", h.version, client, versionHelp))
	default:
		writeErrorCode(w, http.StatusConflict, "server-outdated", fmt.Sprintf(
			"this server runs v%s, older than HyperDrop v%s works with: an admin updates it. Help: %s", h.version, client, versionHelp))
	}
	return true
}
