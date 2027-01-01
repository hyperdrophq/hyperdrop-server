package api

import (
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"strconv"
	"sync/atomic"
	"time"

	"hyperdrop/core/pqsig"
	"hyperdrop/core/webbundle"
	"hyperdrop/server/internal/auditlog"
	"hyperdrop/server/internal/webapp"
)

// The web client on this server: the administrator's switch, stored as a
// server setting beside automatic updates, and the installed bundle
// (internal/webapp). /app serves the bundle while webState is on, and the
// /api/web routes refuse while it is not.

// webSwitchKey is the switch's setting: "off" is off, absent is on.
const webSwitchKey = "webapp.enabled"

// webBundleMax caps a bundle archive installed over the API, the fetcher's
// own cap.
const webBundleMax = 64 << 20

// webOn reports whether the administrator's switch is on. A setting that
// cannot be read is off: the web client is not served on a guess. The log
// says when reading it starts failing and when it works again, not on every
// read (the health poll reads it).
func (h *handler) webOn() bool {
	v, ok, err := h.readSwitch(webSwitchKey, &h.webSwitchUnread, "web client", "the switch", "the web client is off until it can be read")
	if err != nil {
		return false
	}
	return !ok || v != "off"
}

// readSwitch reads the setting key behind an administrator's switch and logs
// when reading it starts failing and when it works again (noteSwitchRead).
// What a value means, and how a setting that cannot be read fails, are the
// caller's.
func (h *handler) readSwitch(key string, unread *atomic.Bool, area, name, effect string) (v string, ok bool, err error) {
	v, ok, err = h.db.Setting(key)
	if noteSwitchRead(err, unread, area, name, effect) != nil {
		return "", false, err
	}
	return v, ok, nil
}

// noteSwitchRead logs when reading a switch starts failing (err) and when
// it works again, not on every read: unread remembers which it was. The log
// line opens with area, names the switch as name and says what failing
// means as effect. It answers err.
func noteSwitchRead(err error, unread *atomic.Bool, area, name, effect string) error {
	if err != nil {
		if !unread.Swap(true) {
			log.Printf("%s: reading %s: %v; %s", area, name, err, effect)
		}
		return err
	}
	if unread.Swap(false) {
		log.Printf("%s: %s can be read again", area, name)
	}
	return nil
}

// webState is whether /app serves the installed bundle: off when the
// switch is, missing with no bundle, updating when the installed bundle's
// contract is one this server no longer serves (webbundle.Serves), and on
// otherwise.
func (h *handler) webState() webapp.State {
	if !h.webOn() {
		return webapp.StateOff
	}
	inst, ok := h.dep.Web.Current()
	switch {
	case !ok:
		return webapp.StateMissing
	case !webbundle.Serves(inst.Contract, h.version):
		return webapp.StateUpdating
	}
	return webapp.StateOn
}

// refuseWebUnavailable answers a web client route while the web client is
// not served (403 web-off for the switch, 503 web-unavailable for no
// bundle the server serves) and reports whether it did.
func (h *handler) refuseWebUnavailable(w http.ResponseWriter) bool {
	switch h.webState() {
	case webapp.StateOn:
		return false
	case webapp.StateOff:
		writeErrorCode(w, http.StatusForbidden, "web-off", "the web client is turned off on this server")
	default:
		writeErrorCode(w, http.StatusServiceUnavailable, "web-unavailable", "the web client is not installed on this server")
	}
	return true
}

// webServed is next behind refuseWebUnavailable.
func (h *handler) webServed(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if h.refuseWebUnavailable(w) {
			return
		}
		next(w, r)
	}
}

// webCSP is the CSP of every /app answer, naming both origins when they
// are split.
func (h *handler) webCSP() string {
	if o := h.origins(); o.Split() {
		return webapp.CSP("https://"+o.App, "https://"+o.File)
	}
	return webapp.CSP("", "")
}

// setWebSwitch turns the web client on or off. Off is stored first and
// then every phone sign-in request and every app's hand-off code is dropped
// and every web session revoked, so no session outlives the switch; on
// forgets the setting and asks the fetcher for a bundle at once.
func (h *handler) setWebSwitch(on bool) error {
	if !on {
		if err := h.db.SetSetting(webSwitchKey, "off"); err != nil {
			return err
		}
		h.signIns.clear()
		h.handoffs.clear()
		n, err := h.db.RevokeWebSessions()
		if n > 0 {
			log.Printf("web client: turned off, %d web sessions signed out", n)
		}
		return err
	}
	if err := h.db.DeleteSetting(webSwitchKey); err != nil {
		return err
	}
	h.nudgeWebFetch()
	return nil
}

// webAppOut is GET /api/server/settings' webApp: the switch, the bundle
// installed and what the last fetch of the web manifest found.
type webAppOut struct {
	UpdatePolicy   string     `json:"updatePolicy,omitempty"`
	BundledVersion string     `json:"bundledVersion,omitempty"`
	Enabled        bool       `json:"enabled"`
	Installed      bool       `json:"installed"`
	Version        string     `json:"version,omitempty"`
	Build          int        `json:"build,omitempty"`
	Latest         string     `json:"latest,omitempty"`
	CheckedAt      *time.Time `json:"checkedAt,omitempty"`
	Failed         string     `json:"failed,omitempty"`
}

func (h *handler) webAppSettings() webAppOut {
	out := webAppOut{Enabled: h.webOn()}
	if inst, ok := h.dep.Web.Current(); ok {
		out.Installed, out.Version, out.Build = true, inst.Version, inst.Build
	}
	out.BundledVersion = h.dep.Web.BundledVersion()
	if out.BundledVersion != "" && h.dep.WebFetcher.Available() {
		out.UpdatePolicy = h.webPolicy()
	}
	if h.dep.WebFetcher != nil && h.dep.Web.Automatic() {
		st := h.dep.WebFetcher.Status()
		out.Latest, out.CheckedAt, out.Failed = st.Latest, wireTime(st.CheckedAt), st.Failed
	}
	if h.dep.WebFailed != "" {
		out.Failed = h.dep.WebFailed
	}
	return out
}

// installWebBundle is PUT /api/server/web?version=&build=&contract=: an
// admin installs a bundle archive (the body, at most webBundleMax) with its
// signature files' base64 in X-HyperDrop-Signature and, when the bundle has
// one, X-HyperDrop-Signature-MLDSA, for a box that cannot
// reach the web manifest. It is verified and installed exactly as a fetched
// bundle is. The caller's own step-up is required: X-HyperDrop-Password
// (and X-HyperDrop-TOTP when the account has a second factor) must verify,
// so the bearer alone does not install.
func (h *handler) installWebBundle(w http.ResponseWriter, r *http.Request) {
	if h.dep.Web == nil {
		writeErrorCode(w, http.StatusServiceUnavailable, "web-unavailable", "this server has no place to install the web client")
		return
	}
	archive, err := io.ReadAll(http.MaxBytesReader(w, r.Body, webBundleMax))
	var tooBig *http.MaxBytesError
	switch {
	case errors.As(err, &tooBig):
		writeErrorCode(w, http.StatusRequestEntityTooLarge, "body-too-large",
			fmt.Sprintf("the web bundle archive is larger than %d bytes", webBundleMax))
		return
	case err != nil:
		// The body stopped arriving: the request failed, the archive was
		// not refused.
		writeError(w, http.StatusBadRequest, "the web bundle archive stopped arriving")
		return
	}
	q := r.URL.Query()
	version, contract := q.Get("version"), q.Get("contract")
	build, err := strconv.Atoi(q.Get("build"))
	if err != nil {
		writeErrorCode(w, http.StatusBadRequest, "web-bundle-invalid", "build must be a number")
		return
	}
	sigs := webbundle.Signatures{File: []byte(r.Header.Get("X-HyperDrop-Signature"))}
	if sent := r.Header.Values("X-HyperDrop-Signature-MLDSA"); len(sent) > 0 {
		// A header value holds the file's text without its newline.
		if sigs.MLDSA, err = pqsig.ParseFile([]byte(sent[0] + "\n")); err != nil {
			writeWebBundleRefusal(w, err)
			return
		}
	}
	// The bundle's signature and window are checked before the step-up, so
	// a bundle that would be refused anyway spends no code.
	if err := h.dep.Web.Check(archive, sigs, version, build, contract); err != nil {
		writeWebBundleRefusal(w, err)
		return
	}
	if err := h.dep.Web.AllowInstall(version, build); err != nil {
		writeWebBundleRefusal(w, err)
		return
	}
	if !h.requireStepUp(w, r, r.Header.Get("X-HyperDrop-Password"), r.Header.Get("X-HyperDrop-TOTP")) {
		return
	}
	was := h.auditWebVersion()
	if err := h.dep.Web.Install(archive, sigs, version, build, contract); err != nil {
		writeWebBundleRefusal(w, err)
		return
	}
	if h.auditOn() {
		h.audit(r, auditlog.ActServerUpdated, auditWhat{Target: "web",
			Detail: auditlog.SettingChanged{Field: "version", Old: was, New: version}})
	}
	writeJSON(w, http.StatusOK, map[string]any{"version": version, "build": build})
}

// writeWebBundleRefusal answers a Check or Install error of a bundle an admin
// sent.
func writeWebBundleRefusal(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, webbundle.ErrMalformed), errors.Is(err, webbundle.ErrUntrusted), errors.Is(err, webapp.ErrBadArchive),
		errors.Is(err, pqsig.ErrMissing), errors.Is(err, pqsig.ErrMalformed), errors.Is(err, pqsig.ErrUntrusted):
		writeErrorCode(w, http.StatusBadRequest, "web-bundle-invalid", err.Error())
	case errors.Is(err, webapp.ErrPinned):
		writeErrorCode(w, http.StatusConflict, "web-bundle-pinned", err.Error())
	case errors.Is(err, webapp.ErrOutsideWindow):
		writeErrorCode(w, http.StatusConflict, "web-bundle-outside-window", err.Error())
	default:
		writeRefusal(w, err)
	}
}
