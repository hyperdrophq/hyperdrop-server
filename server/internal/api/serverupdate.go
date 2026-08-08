package api

import (
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"time"
)

const (
	// updateMaxBytes bounds the upload. The server binary is a few tens of MB
	// static; 256 MiB is far past any real build and still refuses a body meant
	// to fill the volume.
	updateMaxBytes = 256 << 20
	// stagedName is what the root-owned systemd path unit watches for.
	stagedName = "staged.bin"
	// stagedPartName is where the bytes land first. The installer must never
	// see a half-written binary, so the file only takes its watched name at the
	// atomic rename.
	stagedPartName = "staged.bin.part"
)

// elfMagic starts every Linux executable. Checked so an obvious mistake (an
// uploaded macOS build, a text file, a truncated download) is refused before it
// is ever staged. NOT a security boundary: an attacker who can reach this route
// can send a perfectly valid malicious ELF. The boundary is the step-up auth
// below.
var elfMagic = []byte{0x7f, 'E', 'L', 'F'}

// updateServer accepts a replacement server binary and stages it for the
// root-owned installer unit to swap in.
//
// The server cannot install it itself and deliberately gains no privilege to:
// its unit runs as a non-root user under ProtectSystem=strict with only the
// data dir writable, so it can neither write /usr/local/bin nor call systemctl.
// It writes the file; a systemd path unit notices and a root oneshot does the
// swap, after which Restart=always brings this process back on the new binary.
//
// Authentication is STEP-UP, not the bearer token: this route grants root on the
// box, so it asks for what SSH would have asked for. A device token stolen from
// a Mac's Keychain must not be enough.
func (h *handler) updateServer(w http.ResponseWriter, r *http.Request) {
	u := reqUser(r)
	if h.updateStagingDir == "" {
		writeErrorCode(w, http.StatusNotImplemented, "update-unsupported",
			"this server was installed before over-the-air updates existed; update it over SSH once to add them")
		return
	}
	// The credentials ride headers rather than the body, because the body IS
	// the binary and the server must not buffer tens of megabytes before it
	// knows whether the caller may do this at all.
	password := r.Header.Get("X-HyperDrop-Password")
	code := r.Header.Get("X-HyperDrop-TOTP")

	// 2FA is REQUIRED here, whatever the account's own preference. This route
	// hands over root, so the one capability that must not rest on a single
	// factor is this one.
	if !u.TwoFactorEnabled() {
		writeErrorCode(w, http.StatusForbidden, "totp-setup-required",
			"set up two-factor authentication before updating the server over the network")
		return
	}
	if !h.requireCurrentPassword(w, u.Username, password) {
		return
	}
	if err := h.verifySecondFactor(w, u.Username, code); err != nil {
		return
	}
	// The client sends what the server's own /api/health reported, so a
	// mismatch means the wrong artifact was picked rather than a hostile one.
	if want := r.Header.Get("X-HyperDrop-Arch"); want != "" && want != runtime.GOARCH {
		writeErrorCode(w, http.StatusBadRequest, "arch-mismatch",
			"that build is for "+want+"; this server is "+runtime.GOARCH)
		return
	}

	if err := os.MkdirAll(h.updateStagingDir, 0o700); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	part := filepath.Join(h.updateStagingDir, stagedPartName)
	f, err := os.OpenFile(part, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	n, copyErr := io.Copy(f, io.LimitReader(r.Body, updateMaxBytes+1))
	closeErr := f.Close()
	switch {
	case copyErr != nil:
		// A cut upload leaves only the .part, which the installer never sees.
		os.Remove(part)
		writeError(w, http.StatusBadRequest, "upload failed: "+copyErr.Error())
		return
	case closeErr != nil:
		os.Remove(part)
		writeError(w, http.StatusInternalServerError, closeErr.Error())
		return
	case n > updateMaxBytes:
		os.Remove(part)
		writeErrorCode(w, http.StatusRequestEntityTooLarge, "body-too-large",
			"that is larger than any real server build")
		return
	}
	if !looksLikeELF(part) {
		os.Remove(part)
		writeErrorCode(w, http.StatusBadRequest, "not-a-server-binary",
			"that file is not a Linux executable")
		return
	}
	// The rename is what arms the installer, and it is atomic, so the unit can
	// never observe a partial file.
	if err := os.Rename(part, filepath.Join(h.updateStagingDir, stagedName)); err != nil {
		os.Remove(part)
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	// 202: the swap, the restart and the health check all happen after this
	// response, and this process is about to be replaced. The client watches
	// /api/health for the version to change.
	writeJSON(w, http.StatusAccepted, map[string]any{
		"staged": true, "bytes": n, "startedAt": time.Now().UTC(),
	})
}

// looksLikeELF reports whether the staged file begins with the ELF magic.
func looksLikeELF(path string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	var head [4]byte
	if _, err := io.ReadFull(f, head[:]); err != nil {
		return false
	}
	for i, b := range elfMagic {
		if head[i] != b {
			return false
		}
	}
	return true
}
