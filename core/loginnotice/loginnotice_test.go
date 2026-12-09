package loginnotice

import (
	"strings"
	"testing"
	"time"
)

func TestFailingIsDueADayAfterItStarted(t *testing.T) {
	since := time.Unix(2_000_000_000, 0)
	if FailingDue(since, since.Add(FailingAfter-time.Second)) {
		t.Fatal("a login failing for less than a day is due a notice")
	}
	if !FailingDue(since, since.Add(FailingAfter)) || !FailingDue(since, since.Add(3*FailingAfter)) {
		t.Fatal("a login failing for a day or more is not due a notice")
	}
}

func TestAnOutageThatStartsAgainIsANewNotice(t *testing.T) {
	first := time.Unix(2_000_000_000, 5)
	a, b := ChecksFailing("p1", "Example ID", first), ChecksFailing("p1", "Example ID", first)
	if a.Key != b.Key {
		t.Fatalf("one outage has two keys: %q, %q", a.Key, b.Key)
	}
	if again := ChecksFailing("p1", "Example ID", first.Add(time.Hour)); again.Key == a.Key {
		t.Fatal("a new outage has the old one's key")
	}
	if other := ChecksFailing("p2", "Example ID", first); other.Key == a.Key {
		t.Fatal("two logins share a key")
	}
}

func TestEachAddressIsANewNotice(t *testing.T) {
	a := NeedsAddress("p1", "Example ID", "https://a.example/login/p1/callback")
	if b := NeedsAddress("p1", "Example ID", "https://a.example/login/p1/callback"); b.Key != a.Key {
		t.Fatalf("one address has two keys: %q, %q", a.Key, b.Key)
	}
	if c := NeedsAddress("p1", "Example ID", "https://b.example/login/p1/callback"); c.Key == a.Key {
		t.Fatal("two addresses share a key")
	}
}

// The words name the login by its label, never by a provider's own name.
func TestTheWordsNameTheLoginByItsLabel(t *testing.T) {
	for _, n := range []Notice{
		ChecksFailing("p1", "Example ID", time.Unix(2_000_000_000, 0)),
		NeedsAddress("p1", "Example ID", "https://new.example/login/p1/callback"),
	} {
		if n.Title == "" || n.Body == "" || !strings.Contains(n.Title, "Example ID") || !strings.Contains(n.Body, "Example ID") {
			t.Errorf("%+v does not name the label", n)
		}
		if strings.Contains(n.Title+n.Body, "Slack") {
			t.Errorf("%+v names a provider instead of the label", n)
		}
	}
	if n := NeedsAddress("p1", "Example ID", "https://new.example/login/p1/callback"); !strings.Contains(n.Body, "https://new.example/login/p1/callback") {
		t.Errorf("the address notice does not name the address: %q", n.Body)
	}
}

// Every notice names the screen as the web app's navigation labels it.
func TestTheNoticesNameTeamSettingsAsItsLabelReads(t *testing.T) {
	for _, n := range []Notice{
		ChecksFailing("p1", "Example ID", time.Unix(2_000_000_000, 0)),
		NeedsAddress("p1", "Example ID", "https://new.example/login/p1/callback"),
	} {
		if !strings.Contains(n.Body, "Open Team Settings of HyperDrop on the web") {
			t.Errorf("%q does not name Team Settings", n.Body)
		}
	}
}
