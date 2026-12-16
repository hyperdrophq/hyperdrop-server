// Package auditnotice words what a server tells its administrators about its
// audit log: that it has stopped recording, paused because the data volume is
// low on free space or failing because the log's file cannot be written; and
// that an administrator lowered how long it keeps entries, so older ones are
// erased once the change takes effect. It is pure: no I/O, no clock, no
// platform. The server's push and the core's status take their words from
// here.
package auditnotice

import (
	"crypto/sha256"
	"encoding/hex"
	"strconv"
	"strings"
	"time"
)

// The two states a log that has stopped recording is in, spelled as the
// server reports them.
const (
	Paused  = "paused"
	Failing = "failing"
)

// Notice is one thing to tell the administrators.
type Notice struct {
	Title string `json:"title"`
	Body  string `json:"body"`
}

const title = "The audit log isn't recording"

// For words the notice for state, Paused or Failing; any other state has
// nothing to tell and answers false.
func For(state string) (Notice, bool) {
	switch state {
	case Paused:
		return Notice{Title: title,
			Body: "The server paused the audit log because its data volume is low on free space. " +
				"It starts recording again by itself once space is freed."}, true
	case Failing:
		return Notice{Title: title,
			Body: "The server can't write to the audit log, so nothing is being recorded until that is fixed. " +
				"Open the server's Settings page to see its state."}, true
	}
	return Notice{}, false
}

// RetentionNotice is what the other administrators are told while a lowered
// retention waits to take effect. Key is stable per change and differs between
// changes, two made within one second included, so a client posts each one
// once; EraseFrom is when the lower retention takes effect and older
// entries are erased.
type RetentionNotice struct {
	Key       string    `json:"key"`
	Title     string    `json:"title"`
	Body      string    `json:"body"`
	EraseFrom time.Time `json:"eraseFrom"`
}

// RetentionLowered words the notice for a retention of days that by chose and
// that takes effect at eraseFrom. The day is eraseFrom's in its own location,
// so the caller puts it in the reader's; it names no year, since eraseFrom is
// at most a week away. A blank by is "An admin". The key is
// audit-retention:<eraseFrom unix seconds>:<days>:<8 hex of SHA-256(by)>.
func RetentionLowered(by string, days int, eraseFrom time.Time) RetentionNotice {
	who := strings.TrimSpace(by)
	if who == "" {
		who = "An admin"
	}
	return RetentionNotice{
		Key:   "audit-retention:" + strconv.FormatInt(eraseFrom.Unix(), 10) + ":" + strconv.Itoa(days) + ":" + byHash(by),
		Title: "Audit log entries will be erased",
		Body: who + " set the audit log to keep entries for " + strconv.Itoa(days) + " days. " +
			"Older entries are erased on " + eraseFrom.Format("2 January") + " unless an admin changes it back.",
		EraseFrom: eraseFrom,
	}
}

// byHash is 8 hex characters of SHA-256(by): enough to tell two
// administrators' changes in one second apart without naming either in a key.
func byHash(by string) string {
	sum := sha256.Sum256([]byte(by))
	return hex.EncodeToString(sum[:4])
}
