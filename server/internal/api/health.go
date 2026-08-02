package api

// The server's own verdict on whether it is in trouble, so a self-hosted box
// can say so before it is too late. This product has no console: if the
// server runs out of disk, of memory, or of index budget, the owner's only
// chance of hearing about it is the app, and the app can only report what the
// server tells it.
//
// Thresholds, deliberately, not trends: a projection needs a history file and
// a rate, and the failure it would catch (a slow fill) is caught by the warn
// level anyway, just with less notice.

import (
	"fmt"
	"runtime"

	"hyperdrop/server/internal/store"
)

// Health levels, ordered: a verdict takes the worst of its signals.
const (
	healthOK       = "ok"
	healthWarn     = "warn"
	healthCritical = "critical"
)

// Reason codes. Stable strings: clients word them for the user, so renaming
// one silently downgrades a warning to "something is wrong".
const (
	reasonDiskLow      = "disk-low"
	reasonMemoryLow    = "memory-low"
	reasonSharesHigh   = "shares-high"
	reasonIndexEvicted = "index-degraded"
)

// Signal thresholds. Disk is measured against the store's own system reserve
// (max(10%, 1 GB)) rather than a flat percentage, because that reserve is
// already the line below which uploads start failing: warning at twice it
// means "you have about as much room again as the server insists on keeping".
const (
	diskWarnReserveMultiple = 2.0
	memWarnFraction         = 0.15
	memCriticalFraction     = 0.08
	sharesWarnFraction      = 0.75
)

type healthReason struct {
	Code string `json:"code"`
	Text string `json:"text"`
}

type healthVerdict struct {
	Level   string         `json:"level"`
	Reasons []healthReason `json:"reasons,omitempty"`
}

// healthInputs is everything the verdict is computed from, so the rule is a
// pure function of numbers and can be table-tested without a server.
type healthInputs struct {
	FreeBytes    int64
	ReserveBytes int64
	MemTotal     int64
	MemAvailable int64
	Shares       int
	MaxShares    int
	// AdmissionLimit is the count at which the server actually starts
	// refusing new shares. Critical is defined as "reached it", rather than
	// as a fraction of MaxShares that merely happens to be near it: the two
	// were separate constants and disagreed, so a server refusing creation
	// could report itself healthy (measured live at a small ceiling: 2 of 3
	// shares, creation answering 507, health "ok").
	AdmissionLimit int
	// OverCapacity > 0 means the index is a window onto the volume.
	OverCapacity int
}

func worse(a, b string) string {
	rank := map[string]int{healthOK: 0, healthWarn: 1, healthCritical: 2}
	if rank[b] > rank[a] {
		return b
	}
	return a
}

// evaluateHealth is the whole rule. Each signal contributes at most one
// reason, and the level is the worst of them.
func evaluateHealth(in healthInputs) healthVerdict {
	v := healthVerdict{Level: healthOK}
	add := func(level, code, text string) {
		v.Level = worse(v.Level, level)
		v.Reasons = append(v.Reasons, healthReason{Code: code, Text: text})
	}

	// Disk. Below the reserve, uploads are already failing.
	if in.ReserveBytes > 0 {
		switch {
		case in.FreeBytes < in.ReserveBytes:
			add(healthCritical, reasonDiskLow, fmt.Sprintf(
				"only %s of disk left, below the %s this server keeps free: new shares are being refused",
				byteText(in.FreeBytes), byteText(in.ReserveBytes)))
		case float64(in.FreeBytes) < float64(in.ReserveBytes)*diskWarnReserveMultiple:
			add(healthWarn, reasonDiskLow, fmt.Sprintf(
				"%s of disk left. Below %s, this server stops accepting shares",
				byteText(in.FreeBytes), byteText(in.ReserveBytes)))
		}
	}

	// Memory. Host-wide, which is what the server competes for.
	if in.MemTotal > 0 {
		frac := float64(in.MemAvailable) / float64(in.MemTotal)
		switch {
		case frac < memCriticalFraction:
			add(healthCritical, reasonMemoryLow, fmt.Sprintf(
				"only %s of memory available out of %s: the server is close to being killed by the system",
				byteText(in.MemAvailable), byteText(in.MemTotal)))
		case frac < memWarnFraction:
			add(healthWarn, reasonMemoryLow, fmt.Sprintf(
				"%s of memory available out of %s", byteText(in.MemAvailable), byteText(in.MemTotal)))
		}
	}

	// Index headroom. Reported before the refusals start, so "you are nearly
	// full" arrives while there is still room to act.
	if in.OverCapacity > 0 {
		add(healthCritical, reasonIndexEvicted, fmt.Sprintf(
			"this server holds %s more than it has memory to list. It is serving downloads "+
				"and accepting deletions, but not new shares or changes",
			plural(in.OverCapacity, "share", "shares")))
	} else if in.MaxShares > 0 {
		switch {
		case in.AdmissionLimit > 0 && in.Shares >= in.AdmissionLimit:
			add(healthCritical, reasonSharesHigh, fmt.Sprintf(
				"%d of %d shares: this server is no longer accepting new ones",
				in.Shares, in.MaxShares))
		case float64(in.Shares) >= float64(in.MaxShares)*sharesWarnFraction:
			add(healthWarn, reasonSharesHigh, fmt.Sprintf(
				"%d of the %d shares this server has memory for", in.Shares, in.MaxShares))
		}
	}
	return v
}

// byteText renders a size the way a person reads one. Kept here rather than
// borrowed from the client so a server message never depends on which client
// is asking.
func byteText(n int64) string {
	const unit = 1000
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := int64(unit), 0
	for v := n / unit; v >= unit && exp < 4; v /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %cB", float64(n)/float64(div), "kMGTP"[exp])
}

// health gathers the live numbers and evaluates them.
func (h *handler) healthVerdict(du store.DiskUsage, memTotal, memAvail int64) healthVerdict {
	return evaluateHealth(healthInputs{
		FreeBytes: du.FreeBytes, ReserveBytes: du.ReserveBytes,
		MemTotal: memTotal, MemAvailable: memAvail,
		Shares: h.st.CountShares(), MaxShares: h.st.MaxShares(),
		AdmissionLimit: h.st.AdmissionLimit(),
		OverCapacity:   h.st.OverCapacity(),
	})
}

// indexReport is the measured cost of the index, not a figure derived from
// the per-share constant: an unforeseen allocation or unusually long share
// names have to show up as real pressure rather than be hidden by the model.
func indexReport(st *store.Store) map[string]any {
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	out := map[string]any{
		"degraded":  st.Degraded(),
		"heapBytes": int64(m.HeapAlloc),
	}
	if limit := store.MemoryLimit(); limit > 0 {
		out["limitBytes"] = limit
	}
	return out
}
