package metadb

import (
	"errors"
	"testing"
	"time"

	"hyperdrop/core/loginnotice"
)

// A refresh that takes up a trust change records it in the same write, and a
// refused one records nothing.
func TestARefreshRecordsItsTrustChange(t *testing.T) {
	db := openTest(t)
	p := adoptedSAML(t, db)
	read := *samlPending().Settings.SAML
	read.SSOURL = "https://idp.example.test/sso2"
	now := time.Unix(1_795_100_000, 0)
	change := &loginnotice.TrustChange{Login: p.ID, Digest: "0123456789abcdef", At: now}

	if err := db.RefreshSAMLMetadata(p.ID, loginNow.Add(time.Second), samlEntity, read, change); !errors.Is(err, ErrLoginExpired) {
		t.Fatalf("another verified_at: err = %v, want ErrLoginExpired", err)
	}
	if got, err := db.LoginTrustChanges(now); err != nil || len(got) != 0 {
		t.Fatalf("a refused refresh recorded %+v, %v", got, err)
	}
	if err := db.RefreshSAMLMetadata(p.ID, *p.VerifiedAt, samlEntity, read, change); err != nil {
		t.Fatal(err)
	}
	got, err := db.LoginTrustChanges(now)
	if err != nil || len(got) != 1 || !sameTrustChange(got[0], *change) {
		t.Fatalf("recorded %+v, %v; want %+v", got, err, *change)
	}
	if err := db.RefreshSAMLMetadata(p.ID, *p.VerifiedAt, samlEntity, read, nil); err != nil {
		t.Fatal(err)
	}
	if again, _ := db.LoginTrustChanges(now); len(again) != 1 {
		t.Fatalf("a refresh with no change recorded one: %+v", again)
	}
	if later, err := db.LoginTrustChanges(now.Add(loginnotice.TrustChangeShownFor)); err != nil || len(later) != 0 {
		t.Fatalf("after a week: %+v, %v", later, err)
	}
}

// sameTrustChange compares two trust changes by their instant, since a
// recorded time reads back in another location than the one it was written
// with.
func sameTrustChange(a, b loginnotice.TrustChange) bool {
	return a.Login == b.Login && a.Certificates == b.Certificates && a.Digest == b.Digest && a.At.Equal(b.At)
}

func TestAnUnreadableTrustChangesValueReadsAsNone(t *testing.T) {
	db := openTest(t)
	if err := db.SetSetting(loginTrustChangesSetting, "{not json"); err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_795_100_000, 0)
	if got, err := db.LoginTrustChanges(now); err != nil || len(got) != 0 {
		t.Fatalf("%+v, %v", got, err)
	}
	p := adoptedSAML(t, db)
	read := *samlPending().Settings.SAML
	if err := db.RefreshSAMLMetadata(p.ID, *p.VerifiedAt, samlEntity, read, &loginnotice.TrustChange{Login: p.ID, At: now}); err != nil {
		t.Fatal(err)
	}
	if got, _ := db.LoginTrustChanges(now); len(got) != 1 {
		t.Fatalf("%+v", got)
	}
}
