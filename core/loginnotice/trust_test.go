package loginnotice

import (
	"strings"
	"testing"
	"time"
)

func TestTheTrustDigestIgnoresTheCertificatesOrder(t *testing.T) {
	a := TrustDigest([]string{"aa", "bb"}, "https://idp.example/sso")
	if b := TrustDigest([]string{"bb", "aa"}, "https://idp.example/sso"); b != a {
		t.Fatalf("one set has two digests: %q, %q", a, b)
	}
	if c := TrustDigest([]string{"aa", "cc"}, "https://idp.example/sso"); c == a {
		t.Fatal("two certificate sets share a digest")
	}
	if d := TrustDigest([]string{"aa", "bb"}, "https://idp.example/other"); d == a {
		t.Fatal("two sign-in addresses share a digest")
	}
	if e := TrustDigest([]string{"aa,bb"}, "https://idp.example/sso"); e == a {
		t.Fatal("a fingerprint list and one joined fingerprint share a digest")
	}
	if len(a) != 16 {
		t.Fatalf("digest %q is not 16 hex", a)
	}
}

func TestEachTrustChangeIsANewNotice(t *testing.T) {
	at := time.Unix(2_000_000_000, 0)
	c := TrustChange{Login: "p1", Certificates: true, Digest: TrustDigest([]string{"aa"}, "https://idp.example/sso"), At: at}
	a, b := TrustChanged(c, "Example ID"), TrustChanged(c, "Example ID")
	if a.Key != b.Key || !a.At.Equal(at) {
		t.Fatalf("one change has two keys or loses its time: %+v, %+v", a, b)
	}
	if !strings.HasPrefix(a.Key, "trust:p1:"+c.Digest+":") {
		t.Fatalf("the key %q does not carry the login and the digest", a.Key)
	}
	other := c
	other.Login = "p2"
	if TrustChanged(other, "Example ID").Key == a.Key {
		t.Fatal("two logins share a key")
	}
	other = c
	other.Digest = TrustDigest([]string{"bb"}, "https://idp.example/sso")
	if TrustChanged(other, "Example ID").Key == a.Key {
		t.Fatal("two certificate sets share a key")
	}
	// The same set taken up again after a change back is another change.
	other = c
	other.At = at.Add(time.Hour)
	if TrustChanged(other, "Example ID").Key == a.Key {
		t.Fatal("a later change to the same set has the earlier one's key")
	}
}

func TestTheTrustWordsSayWhatChanged(t *testing.T) {
	c := TrustChange{Login: "p1", Certificates: true, Digest: "0123456789abcdef", At: time.Unix(2_000_000_000, 0)}
	n := TrustChanged(c, "Example ID")
	if n.Title != "Example ID's sign-in certificate changed" {
		t.Errorf("title %q", n.Title)
	}
	const body = "HyperDrop took up the change from the provider's metadata. If you didn't expect it, check the login's page in Team Settings."
	if n.Body != body {
		t.Errorf("body %q", n.Body)
	}
	c.Certificates = false
	if n := TrustChanged(c, "Example ID"); n.Title != "Example ID's sign-in address changed" || n.Body != body {
		t.Errorf("address only: %+v", n)
	}
}

func TestRecordTrustChangeKeepsTheNewestEightOfTheLastWeek(t *testing.T) {
	now := time.Unix(2_000_000_000, 0)
	var list []TrustChange
	list = RecordTrustChange(list, TrustChange{Login: "old", At: now.Add(-8 * 24 * time.Hour)}, now)
	if len(list) != 0 {
		t.Fatalf("an 8-day-old change was kept: %v", list)
	}
	for i := 0; i < 10; i++ {
		list = RecordTrustChange(list, TrustChange{Login: "p", At: now.Add(time.Duration(i-10) * time.Hour)}, now)
	}
	if len(list) != TrustChangesKept {
		t.Fatalf("kept %d, want %d", len(list), TrustChangesKept)
	}
	if !list[0].At.Equal(now.Add(-8*time.Hour)) || !list[7].At.Equal(now.Add(-1*time.Hour)) {
		t.Errorf("not the newest eight, oldest first: %v", list)
	}
}

func TestTrustChangesShownDropsAWeekOldChange(t *testing.T) {
	now := time.Unix(2_000_000_000, 0)
	got := TrustChangesShown([]TrustChange{
		{Login: "a", At: now.Add(-TrustChangeShownFor)},
		{Login: "b", At: now.Add(-TrustChangeShownFor + time.Minute)},
	}, now)
	if len(got) != 1 || got[0].Login != "b" {
		t.Errorf("got %v", got)
	}
}
