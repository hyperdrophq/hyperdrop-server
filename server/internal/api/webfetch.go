package api

import "log"

// A server installer’s automatic-update preference never implies consent
// to a separate stream of browser code. Only an explicit opt-in counts.
const webPolicyKey = "webapp.updatePolicy"

func (h *handler) loadWebPolicy() {
	if f := h.dep.WebFetcher; f != nil {
		mode, _, err := h.db.Setting(webPolicyKey)
		if err != nil {
			log.Printf("web client: cannot read update policy, using the bundled version: %v", err)
		}
		f.SetAutomatic(err == nil && mode == "automatic" && f.Available())
	}
}

func (h *handler) webPolicy() string {
	if h.dep.Web.Automatic() {
		return "automatic"
	}
	return "server"
}

func (h *handler) setWebPolicy(mode string) error {
	if err := h.db.SetSetting(webPolicyKey, mode); err != nil {
		return err
	}
	h.dep.WebFetcher.SetAutomatic(mode == "automatic")
	h.nudgeWebFetch()
	return nil
}

func (h *handler) nudgeWebFetch() {
	if h.dep.WebFetcher != nil && h.dep.Web.Automatic() {
		h.dep.WebFetcher.Nudge()
	}
}
