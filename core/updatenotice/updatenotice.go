// Package updatenotice decides which reminders about a server update are
// due now, and words them for any device. The server's pusher sends each
// one to admins' iPhones once and the Mac posts each one once when it
// refreshes status; both read the same list from GET /api/server/settings,
// keyed so a reminder is never repeated. Pure: no I/O and no clock of its
// own (server/pureimports_test.go lists it).
package updatenotice

import (
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"hyperdrop/core/releasemanifest"
)

// The self-update states a server reports (GET /api/server/settings
// selfUpdate).
const (
	On     = "on"     // installs each newer release itself
	Off    = "off"    // an admin turned automatic updates off
	NAS    = "nas"    // Package Center owns the binary
	Failed = "failed" // the newest release did not install itself
	Manual = "manual" // this box cannot install on its own
)

// Facts is what the server knows about its update.
type Facts struct {
	Running, Latest string
	// RequiredBy is when current clients stop working with Running; zero
	// when no newer contract is published.
	RequiredBy    time.Time
	SelfUpdate    string
	FailedVersion string
	FailedReason  string
}

// Notice is one reminder. Key is stable for as long as the reminder means
// the same thing, so a sender that remembers keys sends each one once.
type Notice struct {
	Key   string `json:"key"`
	Title string `json:"title"`
	Body  string `json:"body"`
}

// milestones are the days before RequiredBy a reminder is repeated,
// tightest first.
var milestones = []int{1, 3, 7}

const maxReason = 160

// Due answers the reminders due at now, the most pressing first. Nothing is
// due while the server is current or updates itself. A failed attempt is
// due once per version, and stands in for the newest release's own notice
// when that release is the one that failed. A newer release is due once, and
// once its deadline is 7, 3 or 1 days away only the tightest of those is due
// instead. A failure is due even before the manifest is read (a box that
// rolled a failed update back restarts without it): the failed version then
// stands as the newest release.
func Due(f Facts, now time.Time) []Notice {
	if f.Latest == "" && f.SelfUpdate == Failed {
		f.Latest = f.FailedVersion
	}
	if f.Latest == "" || !releasemanifest.Less(f.Running, f.Latest) || f.SelfUpdate == On {
		return nil
	}
	var out []Notice
	failed := f.SelfUpdate == Failed && f.FailedVersion != ""
	if failed {
		// The deadline is named here too, as the banner names it: when the
		// failed version is the newest, no release notice carries it.
		body := "HyperDrop Server " + f.FailedVersion + " did not install: " + reason(f.FailedReason) + " "
		if !f.RequiredBy.IsZero() {
			body += stopsWorking(f)
		}
		out = append(out, Notice{Key: "failed:" + f.FailedVersion,
			Title: "The server could not update itself", Body: body + action(f.SelfUpdate)})
	}
	if !f.RequiredBy.IsZero() {
		left := daysLeft(f.RequiredBy, now)
		for _, m := range milestones {
			if left <= m {
				return append(out, due(f, m, left))
			}
		}
	}
	if failed && f.FailedVersion == f.Latest {
		return out
	}
	return append(out, release(f))
}

// Day writes the UTC calendar day of t, "Oct 31": a deadline is a date, not
// a moment, and every device must name the same one.
func Day(t time.Time) string { return t.UTC().Format("Jan 2") }

func release(f Facts) Notice {
	n := Notice{Key: "release:" + f.Latest, Title: "Server update available",
		Body: "HyperDrop Server " + f.Latest + " is out. "}
	if !f.RequiredBy.IsZero() {
		n.Title = "Server update needed by " + Day(f.RequiredBy)
		n.Body += stopsWorking(f)
	}
	n.Body += action(f.SelfUpdate)
	return n
}

func due(f Facts, m, left int) Notice {
	n := Notice{Key: "due" + strconv.Itoa(m) + ":" + f.RequiredBy.UTC().Format("2006-01-02")}
	if left <= 0 {
		n.Title = "Update the server now"
		n.Body = "HyperDrop apps no longer work with this server. " + action(f.SelfUpdate)
		return n
	}
	days := strconv.Itoa(left) + " days"
	if left == 1 {
		days = "1 day"
	}
	n.Title = "Update the server by " + Day(f.RequiredBy)
	n.Body = days + " left. " + stopsWorking(f) + action(f.SelfUpdate)
	return n
}

func stopsWorking(f Facts) string {
	return "After " + Day(f.RequiredBy) + ", HyperDrop apps stop working with this server until it is updated. "
}

func action(state string) string {
	switch state {
	case NAS:
		return "Update HyperDrop in Package Center on the NAS."
	case Off:
		return "Automatic updates are off: update it with Update Server in HyperDrop, or turn them back on."
	case Manual:
		return "This server cannot install updates on its own: update it with Update Server in HyperDrop."
	default:
		return "Update it with Update Server in HyperDrop."
	}
}

// daysLeft is the whole days until t, rounded up; 0 once t has passed.
func daysLeft(t, now time.Time) int {
	d := t.Sub(now)
	if d <= 0 {
		return 0
	}
	return int((d + 24*time.Hour - 1) / (24 * time.Hour))
}

func reason(r string) string {
	r = strings.TrimSuffix(strings.TrimSpace(r), ".")
	if r == "" {
		return "the update failed."
	}
	if utf8.RuneCountInString(r) > maxReason {
		r = string([]rune(r)[:maxReason]) + "…"
	}
	return r + "."
}
