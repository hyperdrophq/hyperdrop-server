package apibase

import "time"

// WebAppSettings is the web client's part of GET /api/server/settings: the
// administrator's switch, the bundle installed and what the last fetch of
// the web manifest found. A server older than 1.2 sends none.
type WebAppSettings struct {
	UpdatePolicy   string `json:"updatePolicy,omitempty"`
	BundledVersion string `json:"bundledVersion,omitempty"`

	Enabled   bool       `json:"enabled"`
	Installed bool       `json:"installed"`
	Version   string     `json:"version,omitempty"`
	Build     int        `json:"build,omitempty"`
	Latest    string     `json:"latest,omitempty"`
	CheckedAt *time.Time `json:"checkedAt,omitempty"`
	Failed    string     `json:"failed,omitempty"`
}
