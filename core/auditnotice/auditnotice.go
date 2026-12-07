// Package auditnotice words what a server tells its administrators when its
// audit log has stopped recording: paused because the data volume is low on
// free space, or failing because the log's file cannot be written. It is
// pure: no I/O, no clock, no platform. The server's push takes its words
// from here.
package auditnotice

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
