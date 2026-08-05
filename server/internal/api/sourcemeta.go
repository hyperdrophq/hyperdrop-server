package api

import (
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
