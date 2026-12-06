package apibase

import (
	"context"
	"time"

	"hyperdrop/core/domainconn"
)

// ServerSettings is GET /api/server/settings (admins): whether the server
// updates itself and what an admin is told about its updates. SelfUpdate is
// the state a client drives the switch from (on, off, nas, manual, failed):
// a NAS answers AutoUpdate true and still refuses the switch.
type ServerSettings struct {
	AutoUpdate      bool            `json:"autoUpdate"`
	SelfUpdate      string          `json:"selfUpdate"`
	Latest          string          `json:"latest,omitempty"`
	UpdateAvailable bool            `json:"updateAvailable"`
	CheckedAt       *time.Time      `json:"checkedAt,omitempty"`
	Failed          *UpdateFailure  `json:"failed,omitempty"`
	LastAutoUpdate  *AutoUpdate     `json:"lastAutoUpdate,omitempty"`
	Notices         []UpdateNotice  `json:"notices,omitempty"`
	WebApp          *WebAppSettings `json:"webApp,omitempty"`
	// DomainChanges are the moves of the server's address in the last
	// week, oldest first (server 1.4, admins).
	DomainChanges []domainconn.ChangeNotice `json:"domainChanges,omitempty"`
	// RequireTwoFactor is the server's "require two-factor for every
	// account" switch (server 1.5); absent means off.
	RequireTwoFactor bool `json:"requireTwoFactor,omitempty"`
	// WhoSeesWhom is the server's who sees whom (server 1.9): "nobody",
	// "group" or "everyone". The server always sends it ("nobody" while an
	// administrator never set it) and leaves it out only when it could not
	// read it, which a client treats as unknown.
	WhoSeesWhom string `json:"whoSeesWhom,omitempty"`
	// SharingPaused reports that an administrator paused sharing with
	// people (server 1.9); absent means not paused.
	SharingPaused bool `json:"sharingPaused,omitempty"`
}

// UpdateFailure is the newest release that did not install itself.
type UpdateFailure struct {
	Version string    `json:"version"`
	Reason  string    `json:"reason"`
	At      time.Time `json:"at"`
}

// AutoUpdate is a self-update that came up.
type AutoUpdate struct {
	From string    `json:"from"`
	To   string    `json:"to"`
	At   time.Time `json:"at"`
}

// UpdateNotice is one reminder the server says is due; Key is stable, so a
// client that remembers keys posts each one once.
type UpdateNotice struct {
	Key   string `json:"key"`
	Title string `json:"title"`
	Body  string `json:"body"`
}

// ServerSettings reads GET /api/server/settings.
func (c *Client) ServerSettings(ctx context.Context) (ServerSettings, error) {
	var s ServerSettings
	err := c.Do(ctx, "GET", "api/server/settings", true, nil, &s)
	return s, err
}

// SetAutoUpdate turns the server's automatic updates on or off. A server
// that cannot switch (a NAS, a box that cannot stage) refuses 409
// self-update-unavailable for both values. A non-empty stepUp needs server
// 1.4 and is verified by the server.
func (c *Client) SetAutoUpdate(ctx context.Context, on bool, stepUp StepUp) (ServerSettings, error) {
	var s ServerSettings
	err := c.Do(ctx, "PATCH", "api/server/settings", true, stepUp.With(map[string]any{"autoUpdate": on}), &s)
	return s, TOTPErr(err)
}
