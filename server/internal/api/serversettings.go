package api

import (
	"io"
	"net/http"
	"time"

	"hyperdrop/core/domainconn"
	"hyperdrop/core/loginnotice"
	"hyperdrop/core/updatenotice"
	"hyperdrop/server/internal/metadb"
	"hyperdrop/server/internal/selfupdate"
)

// serverSettingsOut is GET /api/server/settings: whether this server
// updates itself, and what an admin is told about its updates.
type serverSettingsOut struct {
	AutoUpdate      bool                  `json:"autoUpdate"`
	SelfUpdate      string                `json:"selfUpdate"`
	Latest          string                `json:"latest,omitempty"`
	UpdateAvailable bool                  `json:"updateAvailable"`
	CheckedAt       *time.Time            `json:"checkedAt,omitempty"`
	Failed          *selfupdate.Failure   `json:"failed,omitempty"`
	LastAutoUpdate  *selfupdate.Done      `json:"lastAutoUpdate,omitempty"`
	Notices         []updatenotice.Notice `json:"notices,omitempty"`
	// WebApp is the web client's switch and bundle (webswitch.go).
	WebApp webAppOut `json:"webApp"`
	// DesktopSignIn is whether a computer may sign in with a phone
	// (desktopsignin.go).
	DesktopSignIn bool `json:"desktopSignIn"`
	// RequireTwoFactor is whether every account signing in owes a second
	// factor (requiretwofactor.go); absent while it is off.
	RequireTwoFactor bool `json:"requireTwoFactor,omitempty"`
	// DefaultGroups are the ids of the groups an account an administrator
	// creates joins besides Everyone, an empty list meaning none; absent
	// when the list cannot be read.
	DefaultGroups *[]string `json:"defaultGroups,omitempty"`
	// CodeSignIn is whether an app with no browser may sign in with the
	// company login by a typed code (browsersignin.go).
	CodeSignIn *bool `json:"codeSignIn,omitempty"`
	// WhoSeesWhom is which accounts a person sees and may share with
	// (nobody, group or everyone): nobody while it was never written, and
	// absent only when it cannot be read.
	WhoSeesWhom string `json:"whoSeesWhom,omitempty"`
	// SharingPaused is whether sharing with people is paused
	// (sharingpause.go); absent while it is not.
	SharingPaused bool `json:"sharingPaused,omitempty"`
	// DomainChanges is the last week's moves of this server's address,
	// oldest first, worded for an administrator.
	DomainChanges []domainconn.ChangeNotice `json:"domainChanges,omitempty"`
	// LoginTrustNotices is the last week's trust changes of the SAML logins
	// (pushlogintrust.go), at most loginnotice.TrustChangesKept, oldest
	// first, worded for an administrator; absent when there are none or they
	// cannot be read.
	LoginTrustNotices []loginnotice.TrustNotice `json:"loginTrustNotices,omitempty"`
	// AuditLog is whether the audit log records (auditswitch.go); absent
	// while it is off.
	AuditLog bool `json:"auditLog,omitempty"`
	// AuditRetentionDays, AuditEntries and AuditBytes are the log's
	// retention as chosen (a lowered one while it waits to take effect), its
	// entry count and its size on disk, while it is on or has a file; absent
	// otherwise.
	AuditRetentionDays int   `json:"auditRetentionDays,omitempty"`
	AuditEntries       int64 `json:"auditEntries,omitempty"`
	AuditBytes         int64 `json:"auditBytes,omitempty"`
	// AuditRetentionEraseFrom, AuditRetentionChangedBy and
	// AuditRetentionInEffectDays are present only while a lowered retention
	// waits to take effect: when it does, erasing the entries older than
	// AuditRetentionDays (the retention chosen), the username of the
	// administrator who chose it, and the retention that keeps entries until
	// then.
	AuditRetentionEraseFrom    *time.Time `json:"auditRetentionEraseFrom,omitempty"`
	AuditRetentionChangedBy    string     `json:"auditRetentionChangedBy,omitempty"`
	AuditRetentionInEffectDays int        `json:"auditRetentionInEffectDays,omitempty"`
	// AuditState is paused or failing once the log, on, has not been
	// recording for auditlog.FailingAfter; absent otherwise.
	AuditState string `json:"auditState,omitempty"`
	// AIApps is whether an AI app may connect at the MCP endpoint
	// (agentauth.go); absent while it is off.
	AIApps bool `json:"aiApps,omitempty"`
}

func wireTime(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	u := t.UTC().Truncate(time.Second)
	return &u
}

func settingsOut(f selfupdate.Facts) serverSettingsOut {
	out := serverSettingsOut{AutoUpdate: f.AutoUpdate, SelfUpdate: f.SelfUpdate, Latest: f.Latest,
		UpdateAvailable: f.UpdateAvailable,
		CheckedAt:       wireTime(f.CheckedAt), Notices: f.Notices}
	if f.Failed != nil {
		c := *f.Failed
		c.At = c.At.UTC().Truncate(time.Second)
		out.Failed = &c
	}
	if f.LastAutoUpdate != nil {
		c := *f.LastAutoUpdate
		c.At = c.At.UTC().Truncate(time.Second)
		out.LastAutoUpdate = &c
	}
	return out
}

// settings is the GET document, or the error of a read the document cannot
// be answered without (the audit log's retention).
func (h *handler) settings() (serverSettingsOut, error) {
	out := settingsOut(h.updates.Facts())
	out.WebApp = h.webAppSettings()
	out.DesktopSignIn = h.desktopSignInOn()
	if ids, err := h.db.DefaultGroups(); err == nil {
		out.DefaultGroups = &ids
	}
	code := h.codeSignInOn()
	out.CodeSignIn = &code
	_, out.RequireTwoFactor = h.requireTwoFactorSince()
	if mode, _, err := h.db.WhoSeesWhomSetting(); err == nil {
		out.WhoSeesWhom = string(mode)
	}
	out.SharingPaused = h.sharingPausedNow()
	out.AIApps = h.agentsOn()
	if changes, err := h.db.DomainChanges(time.Now()); err == nil {
		for _, c := range changes {
			out.DomainChanges = append(out.DomainChanges, domainconn.NoticeOf(c))
		}
	}
	if notices, err := loginTrustNotices(h.db, time.Now()); err == nil {
		out.LoginTrustNotices = notices
	}
	if err := h.auditSettings(&out); err != nil {
		return serverSettingsOut{}, err
	}
	return out, nil
}

// writeSettings answers the settings document, or the refusal for the read
// it could not make.
func (h *handler) writeSettings(w http.ResponseWriter) {
	out, err := h.settings()
	if err != nil {
		writeRefusal(w, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func (h *handler) serverSettings(w http.ResponseWriter, r *http.Request) {
	h.writeSettings(w)
}

// patchServerSettings turns automatic updates, the web client, signing
// computers in by phone and requiring a second factor of every account on
// or off, chooses the default groups of new accounts, turns sign-in by
// typed code on or off, sets who sees whom, turns the audit log on or off
// and sets its retention, and turns AI apps on or off; at least one is
// named. Every request takes the caller's step-up (currentPassword, and totp
// when the account has a second factor), which must verify as the caller's
// own before any switch moves: without it the answer is 403
// step-up-required. Automatic updates are refused where the box cannot
// install on its own (Unsupported), default groups naming a group that does
// not exist (404 not-found), a who sees whom that is no mode and a retention
// outside 30 to 3,650 days (400 invalid), and a retention while the audit
// log is off and has no file (409 audit-log-off), before the step-up is
// checked, so the refusal spends no code; the other switches move on every
// box. The audit log turns on before anything else moves, so audit-on comes
// before the request's other entries, and off after everything else, so
// audit-off is its last; its retention moves between the two. A log whose
// file does not move it in time or refuses it answers 503
// audit-log-unavailable.
func (h *handler) patchServerSettings(w http.ResponseWriter, r *http.Request) {
	var in struct {
		AutoUpdate       *bool   `json:"autoUpdate"`
		WebApp           *bool   `json:"webApp"`
		WebUpdatePolicy  *string `json:"webUpdatePolicy"`
		DesktopSignIn    *bool   `json:"desktopSignIn"`
		RequireTwoFactor *bool   `json:"requireTwoFactor"`
		// DefaultGroups are the group ids a new account joins.
		DefaultGroups *[]string `json:"defaultGroups"`
		// CodeSignIn allows an app with no browser to sign in by a typed
		// code.
		CodeSignIn *bool `json:"codeSignIn"`
		// WhoSeesWhom is nobody, group or everyone.
		WhoSeesWhom *string `json:"whoSeesWhom"`
		// AuditLog turns the audit log on or off.
		AuditLog *bool `json:"auditLog"`
		// AuditRetentionDays is how many days the audit log keeps an entry.
		AuditRetentionDays *int `json:"auditRetentionDays"`
		// AIApps lets AI apps connect at the MCP endpoint; off also
		// revokes every connection.
		AIApps          *bool  `json:"aiApps"`
		CurrentPassword string `json:"currentPassword"`
		TOTP            string `json:"totp"`
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 4<<10))
	if err == nil {
		err = decodeRequest(body, &in)
	}
	badPolicy := in.WebUpdatePolicy != nil && *in.WebUpdatePolicy != "server" && *in.WebUpdatePolicy != "automatic"
	if err != nil || badPolicy ||
		(in.AutoUpdate == nil && in.WebApp == nil && in.WebUpdatePolicy == nil && in.DesktopSignIn == nil && in.RequireTwoFactor == nil &&
			in.DefaultGroups == nil && in.CodeSignIn == nil && in.WhoSeesWhom == nil && in.AuditLog == nil && in.AuditRetentionDays == nil &&
			in.AIApps == nil) ||
		(in.WhoSeesWhom != nil && !validWhoSeesWhom(*in.WhoSeesWhom)) ||
		(in.AuditRetentionDays != nil && !validAuditRetention(*in.AuditRetentionDays)) {
		writeInvalidBody(w, err, `expected {"autoUpdate": true or false, "webApp": true or false, "webUpdatePolicy": "server" or "automatic", "desktopSignIn": true or false, "requireTwoFactor": true or false, "defaultGroups": ["<group id>", ...], "codeSignIn": true or false, "whoSeesWhom": "nobody", "group" or "everyone", "auditLog": true or false, "auditRetentionDays": 30 to 3650, "aiApps": true or false}, at least one of them`)
		return
	}
	auditOn := in.AuditLog != nil && *in.AuditLog
	auditOff := in.AuditLog != nil && !*in.AuditLog
	if in.AuditRetentionDays != nil {
		if why := h.auditRetentionRefused(auditOn); why != "" {
			writeErrorCode(w, http.StatusConflict, "audit-log-off", why)
			return
		}
	}
	if in.WebUpdatePolicy != nil && (h.dep.WebFetcher == nil || (*in.WebUpdatePolicy == "automatic" && !h.dep.WebFetcher.Available())) {
		writeErrorCode(w, http.StatusConflict, "web-unavailable", "Independent web updates are unavailable on this server.")
		return
	}
	if in.AutoUpdate != nil {
		if why := h.updates.Unsupported(); why != "" {
			writeErrorCode(w, http.StatusConflict, "self-update-unavailable", why)
			return
		}
	}
	var defaults []string
	if in.DefaultGroups != nil {
		if defaults, err = h.groupIDs(*in.DefaultGroups); err != nil {
			writeRefusal(w, err)
			return
		}
	}
	if !h.requireStepUp(w, r, in.CurrentPassword, in.TOTP) {
		return
	}
	if auditOn {
		if err := h.setAuditLog(r, true); err != nil {
			writeAuditRefusal(w, err)
			return
		}
	}
	if in.AuditRetentionDays != nil {
		if err := h.setAuditRetention(r, *in.AuditRetentionDays); err != nil {
			writeRefusal(w, err)
			return
		}
	}
	if in.WebUpdatePolicy != nil {
		h.webPolicyMu.Lock()
		defer h.webPolicyMu.Unlock()
	}
	named := settingFields{in.AutoUpdate != nil, in.WebApp != nil, in.DesktopSignIn != nil, in.RequireTwoFactor != nil,
		in.DefaultGroups != nil, in.CodeSignIn != nil, in.WhoSeesWhom != nil, in.AIApps != nil, in.WebUpdatePolicy != nil}
	before := h.auditSettingValues(named)
	if in.AutoUpdate != nil {
		if err := h.updates.SetAuto(*in.AutoUpdate); err != nil {
			writeRefusal(w, err)
			return
		}
	}
	if in.WebApp != nil {
		if err := h.setWebSwitch(*in.WebApp); err != nil {
			writeRefusal(w, err)
			return
		}
	}
	if in.DesktopSignIn != nil {
		if err := h.setDesktopSwitch(*in.DesktopSignIn); err != nil {
			writeRefusal(w, err)
			return
		}
	}
	if in.RequireTwoFactor != nil {
		if err := h.setRequireTwoFactor(*in.RequireTwoFactor, time.Now()); err != nil {
			writeRefusal(w, err)
			return
		}
	}
	if in.DefaultGroups != nil {
		if err := h.db.SetDefaultGroups(defaults); err != nil {
			writeRefusal(w, err)
			return
		}
	}
	if in.CodeSignIn != nil {
		if err := h.db.SetCodeSignIn(*in.CodeSignIn); err != nil {
			writeRefusal(w, err)
			return
		}
	}
	if in.AIApps != nil {
		if err := h.setAgentSwitch(*in.AIApps); err != nil {
			writeRefusal(w, err)
			return
		}
	}
	if in.WhoSeesWhom != nil {
		if err := h.db.SetWhoSeesWhom(metadb.WhoSeesWhom(*in.WhoSeesWhom), time.Now()); err != nil {
			writeRefusal(w, err)
			return
		}
	}
	if in.WebUpdatePolicy != nil {
		if err := h.setWebPolicy(*in.WebUpdatePolicy); err != nil {
			writeRefusal(w, err)
			return
		}
	}
	h.auditSettingsChanged(r, before, h.auditSettingValues(named))
	if auditOff {
		if err := h.setAuditLog(r, false); err != nil {
			writeAuditRefusal(w, err)
			return
		}
	}
	h.writeSettings(w)
}
