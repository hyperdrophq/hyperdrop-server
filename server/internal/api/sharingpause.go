package api

// sharingPausedNow reports whether sharing with people is paused. A setting
// that cannot be read reads as paused, so a door built on it fails closed,
// and is logged once as noteSwitchRead logs it.
func (h *handler) sharingPausedNow() bool {
	paused, err := h.db.SharingPaused()
	if noteSwitchRead(err, &h.sharingPauseUnread, "sharing", "the pause", "sharing with people reads as paused") != nil {
		return true
	}
	return paused
}
