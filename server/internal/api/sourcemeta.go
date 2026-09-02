package api

import (
	"net/http"
	"strings"

	"hyperdrop/server/internal/store"
)

// encodeProfileMaxLen bounds the opaque settings string. It is a client-minted
// label, so it is stored verbatim and never parsed; the cap only stops a
// pathological one from bloating every entry in the log.
const encodeProfileMaxLen = 64

// validSourceMeta checks the shape of the two fields a re-encoding client may
// assert. Both are optional; either present demands the other, since a source
// hash with no profile cannot be matched safely (the same source under
// different settings is a different file).
func validSourceMeta(cm store.CommitMeta) bool {
	if cm.SourceSHA256 == "" && cm.EncodeProfile == "" {
		return true
	}
	if cm.SourceSHA256 == "" || cm.EncodeProfile == "" {
		return false
	}
	if len(cm.SourceSHA256) != 64 || !isHex(cm.SourceSHA256) {
		return false
	}
	if len(cm.EncodeProfile) > encodeProfileMaxLen {
		return false
	}
	// Printable ASCII only: it becomes a map key and lands in the log.
	for _, r := range cm.EncodeProfile {
		if r < 0x21 || r > 0x7e {
			return false
		}
	}
	return true
}

func isHex(s string) bool {
	for _, r := range s {
		if !strings.ContainsRune("0123456789abcdef", r) {
			return false
		}
	}
	return true
}

// encodeLookup answers GET /api/encodes?source=<sha>&profile=<p>: does this
// account already hold an encode of that source under those settings?
//
// A separate route from the encoded-content commit, because the client asks BEFORE
// it has anything to link into: the whole point is to skip the encode, and it
// cannot create a share to hold a file it has decided not to make yet. Answers
// only from the caller's own index (store.EncodeFor).
func (h *handler) encodeLookup(w http.ResponseWriter, r *http.Request) {
	user := reqUser(r)
	cm := store.CommitMeta{
		SourceSHA256:  strings.ToLower(strings.TrimSpace(r.URL.Query().Get("source"))),
		EncodeProfile: strings.TrimSpace(r.URL.Query().Get("profile")),
	}
	if cm.SourceSHA256 == "" || cm.EncodeProfile == "" || !validSourceMeta(cm) {
		writeError(w, http.StatusBadRequest, "source and profile are required")
		return
	}
	sha, found := h.st.EncodeFor(user.Username, cm.SourceSHA256, cm.EncodeProfile)
	if !found {
		writeJSON(w, http.StatusOK, map[string]any{"found": false})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"found": true, "sha256": sha, "size": h.st.BlobSize(sha),
	})
}
