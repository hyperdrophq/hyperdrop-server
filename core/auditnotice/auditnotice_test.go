package auditnotice

import "testing"

func TestTheWordsOfEachState(t *testing.T) {
	paused, ok := For(Paused)
	if !ok || paused.Title != "The audit log isn't recording" ||
		paused.Body != "The server paused the audit log because its data volume is low on free space. "+
			"It starts recording again by itself once space is freed." {
		t.Fatalf("paused: %+v %v", paused, ok)
	}
	failing, ok := For(Failing)
	if !ok || failing.Title != paused.Title ||
		failing.Body != "The server can't write to the audit log, so nothing is being recorded until that is fixed. "+
			"Open the server's Settings page to see its state." {
		t.Fatalf("failing: %+v %v", failing, ok)
	}
}

func TestNoOtherStateHasWords(t *testing.T) {
	for _, s := range []string{"", "ok", "Paused", "off"} {
		if n, ok := For(s); ok || n != (Notice{}) {
			t.Errorf("%q has words: %+v", s, n)
		}
	}
}
