package api

import (
	"testing"

	"hyperdrop/core/updatenotice"
)

func TestAServerUpdateReminderIsPushedOnceToAdmins(t *testing.T) {
	r := newPushRig(t) // alice is a user; the seeded admin registers below
	r.register(testToken, "entry-a")
	notices := []updatenotice.Notice{{Key: "release:1.1.1", Title: "Server update available", Body: "b"}}
	r.hd.push.updates = func() []updatenotice.Notice { return notices }
	if sent := r.pass(); len(sent) != 0 {
		t.Fatal("the first pass announced a reminder that was already due")
	}
	notices = append(notices, updatenotice.Notice{Key: "failed:1.1.1", Title: "The server could not update itself", Body: "f"})
	sent := r.pass()
	if len(sent) != 1 {
		t.Fatalf("sent %d, want the admin's one device", len(sent))
	}
	m := r.open(sent[0])
	if m.Kind != "serverUpdate" || m.Title != "The server could not update itself" || m.Body != "f" ||
		m.Thread != "server-update" || m.Tag != "entry-a" || sent[0].CollapseID != "su-failed:1.1.1" {
		t.Fatalf("message %+v collapse %q", m, sent[0].CollapseID)
	}
	if again := r.pass(); len(again) != 0 {
		t.Fatal("a reminder was pushed twice")
	}
	notices = nil // the box updated: nothing due
	if again := r.pass(); len(again) != 0 {
		t.Fatal("pushed with nothing due")
	}
}

func TestAMutedServerUpdateKindStaysQuiet(t *testing.T) {
	r := newPushRig(t)
	r.register(testToken, "entry-a", "serverUpdate")
	var notices []updatenotice.Notice
	r.hd.push.updates = func() []updatenotice.Notice { return notices }
	r.pass()
	notices = []updatenotice.Notice{{Key: "due7:2026-11-15", Title: "t", Body: "b"}}
	if sent := r.pass(); len(sent) != 0 {
		t.Fatal("a muted kind was sent")
	}
}

// Who to tell is read before the reminder is recorded: when the admins
// cannot be read, nothing is recorded and the next pass sends it.
func TestAReminderWaitsForTheAdminsToBeReadable(t *testing.T) {
	r := newPushRig(t)
	r.register(testToken, "entry-a")
	var notices []updatenotice.Notice
	r.hd.push.updates = func() []updatenotice.Notice { return notices }
	r.pass()
	notices = []updatenotice.Notice{{Key: "release:1.1.1", Title: "t", Body: "b"}}
	read := r.hd.push.adminNames
	r.hd.push.adminNames = func() ([]string, error) { return nil, errInjected }
	for i := range 3 {
		if sent := r.pass(); len(sent) != 0 {
			t.Fatalf("pass %d sent %d without the admins", i, len(sent))
		}
	}
	var mem struct {
		Sent []string `json:"sent"`
	}
	if r.hd.push.loadState(pushStateServer, pushStateUpdate, &mem) && len(mem.Sent) != 0 {
		t.Fatalf("recorded %v while the admins could not be read", mem.Sent)
	}
	r.hd.push.adminNames = read
	if sent := r.pass(); len(sent) != 1 {
		t.Fatalf("once the admins read, sent %d, want the reminder once", len(sent))
	}
	if sent := r.pass(); len(sent) != 0 {
		t.Fatal("the reminder was sent again")
	}
}
