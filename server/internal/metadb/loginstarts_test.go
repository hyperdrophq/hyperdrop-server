package metadb

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func newStart(t *testing.T, db *DB, providerID, raw string) LoginStart {
	t.Helper()
	s, err := db.CreateLoginStart(LoginStart{ProviderID: providerID, Nonce: "n-1", Purpose: "sign-in",
		PKCEVerifier: "the-verifier", Keep: true}, raw, loginNow)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestAStartIsOneUse(t *testing.T) {
	db := openTest(t)
	p := newProvider(t, db)

	s := newStart(t, db, p.ID, "state-1")
	if s.ID == "" || !s.ExpiresAt.Equal(loginNow.Add(10*time.Minute)) {
		t.Fatalf("created start = %+v", s)
	}
	got, err := db.ConsumeLoginStart("state-1", loginNow.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if got.ID != s.ID || got.PKCEVerifier != "the-verifier" || got.Nonce != "n-1" || !got.Keep || got.Purpose != "sign-in" {
		t.Fatalf("consumed start = %+v", got)
	}
	if _, err := db.ConsumeLoginStart("state-1", loginNow.Add(time.Minute)); !errors.Is(err, ErrLoginExpired) {
		t.Fatalf("second consume: err = %v, want ErrLoginExpired", err)
	}

	newStart(t, db, p.ID, "state-2")
	if _, err := db.ConsumeLoginStart("state-2", loginNow.Add(10*time.Minute)); !errors.Is(err, ErrLoginExpired) {
		t.Fatalf("consume at +10 min: err = %v, want ErrLoginExpired", err)
	}

	newStart(t, db, p.ID, "state-3")
	consumed, err := db.ConsumeLoginStart("state-3", loginNow.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	consumed.VerifiedSubject, consumed.VerifiedEmail, consumed.VerifiedName = "U1", "anna@example.test", "Anna"
	if err := db.ParkLoginStart(consumed, "code", loginNow.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ConsumeLoginStart("state-3", loginNow.Add(2*time.Minute)); !errors.Is(err, ErrLoginExpired) {
		t.Fatalf("replayed callback on a parked start: err = %v, want ErrLoginExpired", err)
	}
	for i := 0; i < 2; i++ {
		parked, err := db.TakeParkedStart("state-3", "code", loginNow.Add(2*time.Minute))
		if err != nil {
			t.Fatalf("take %d: %v", i+1, err)
		}
		if parked.ID != consumed.ID || parked.NextStep != "code" || parked.VerifiedSubject != "U1" ||
			parked.VerifiedEmail != "anna@example.test" || parked.VerifiedName != "Anna" || !parked.ExpiresAt.Equal(consumed.ExpiresAt) {
			t.Fatalf("take %d = %+v", i+1, parked)
		}
	}
	if err := db.DeleteLoginStart(consumed.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := db.TakeParkedStart("state-3", "code", loginNow.Add(2*time.Minute)); !errors.Is(err, ErrLoginExpired) {
		t.Fatalf("take after delete: err = %v, want ErrLoginExpired", err)
	}
}

func TestAParkedStartAtChoiceIsTakenOnce(t *testing.T) {
	db := openTest(t)
	p := newProvider(t, db)
	newStart(t, db, p.ID, "state-1")
	s, err := db.ConsumeLoginStart("state-1", loginNow)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.ParkLoginStart(s, "choose", loginNow.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if _, err := db.TakeParkedStart("state-1", "code", loginNow); !errors.Is(err, ErrLoginExpired) {
		t.Fatalf("take at another step: err = %v, want ErrLoginExpired", err)
	}
	if _, err := db.TakeParkedStart("state-1", "choose", loginNow); err != nil {
		t.Fatal(err)
	}
	if _, err := db.TakeParkedStart("state-1", "choose", loginNow); !errors.Is(err, ErrLoginExpired) {
		t.Fatalf("second take: err = %v, want ErrLoginExpired", err)
	}
}

func TestAStartKeepsOnlyTheStateHashAndASealedVerifier(t *testing.T) {
	db := openTest(t)
	p := newProvider(t, db)
	s := newStart(t, db, p.ID, "state-raw")
	var hash string
	var sealed []byte
	if err := db.r.QueryRow(`SELECT state_hash, pkce_verifier_sealed FROM login_starts WHERE id = ?`, s.ID).
		Scan(&hash, &sealed); err != nil {
		t.Fatal(err)
	}
	if hash != setupLinkHash("state-raw") {
		t.Fatalf("state_hash = %q, want the hash of the raw state", hash)
	}
	if len(sealed) == 0 || string(sealed) == "the-verifier" {
		t.Fatalf("pkce_verifier_sealed = %q, want a sealed value", sealed)
	}
}

func TestSweepLoginStartsDeletesTheExpired(t *testing.T) {
	db := openTest(t)
	p := newProvider(t, db)
	newStart(t, db, p.ID, "state-1")
	if _, err := db.CreateLoginStart(LoginStart{ProviderID: p.ID, Nonce: "n", Purpose: "sign-in"}, "state-2",
		loginNow.Add(5*time.Minute)); err != nil {
		t.Fatal(err)
	}
	n, err := db.SweepLoginStarts(loginNow.Add(10 * time.Minute))
	if err != nil || n != 1 {
		t.Fatalf("sweep = %d, %v; want 1", n, err)
	}
	if _, err := db.ConsumeLoginStart("state-2", loginNow.Add(10*time.Minute)); err != nil {
		t.Fatalf("the unexpired start: %v", err)
	}
}

func TestDeletingAStartTwiceIsExpired(t *testing.T) {
	db := openTest(t)
	p := newProvider(t, db)
	s := newStart(t, db, p.ID, "state-1")
	if err := db.DeleteLoginStart(s.ID); err != nil {
		t.Fatal(err)
	}
	if err := db.DeleteLoginStart(s.ID); !errors.Is(err, ErrLoginExpired) {
		t.Fatalf("second delete: err = %v, want ErrLoginExpired", err)
	}
}

func TestAStartParksOnlyAtANamedStep(t *testing.T) {
	db := openTest(t)
	p := newProvider(t, db)
	newStart(t, db, p.ID, "state-1")
	s, err := db.ConsumeLoginStart("state-1", loginNow)
	if err != nil {
		t.Fatal(err)
	}
	for _, next := range []string{"", "sign-in", "Code", "anything"} {
		if err := db.ParkLoginStart(s, next, loginNow.Add(time.Minute)); !errors.Is(err, ErrBadRequest) {
			t.Errorf("park at %q: err = %v, want ErrBadRequest", next, err)
		}
	}
	for _, next := range []string{"choose", "code", "connect"} {
		newStart(t, db, p.ID, "state-"+next)
		s, err := db.ConsumeLoginStart("state-"+next, loginNow)
		if err != nil {
			t.Fatal(err)
		}
		if err := db.ParkLoginStart(s, next, loginNow.Add(time.Minute)); err != nil {
			t.Errorf("park at %q: %v", next, err)
		}
	}
}

// A start whose account or provider went away, or that is parked already,
// does not park again: it reads as a sign-in that is no longer valid.
func TestParkingAStartThatCannotBeStoredIsExpired(t *testing.T) {
	db := openTest(t)
	p := newProvider(t, db)
	mustUser(t, db, "anna")

	newStart(t, db, p.ID, "state-1")
	s, err := db.ConsumeLoginStart("state-1", loginNow)
	if err != nil {
		t.Fatal(err)
	}
	s.Username = "anna"
	if err := db.DeleteUser("anna"); err != nil {
		t.Fatal(err)
	}
	if err := db.ParkLoginStart(s, "code", loginNow.Add(time.Minute)); !errors.Is(err, ErrLoginExpired) {
		t.Fatalf("park for a deleted account: err = %v, want ErrLoginExpired", err)
	}

	newStart(t, db, p.ID, "state-2")
	s, err = db.ConsumeLoginStart("state-2", loginNow)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.ParkLoginStart(s, "choose", loginNow.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if err := db.ParkLoginStart(s, "connect", loginNow.Add(time.Minute)); !errors.Is(err, ErrLoginExpired) {
		t.Fatalf("park a parked start again: err = %v, want ErrLoginExpired", err)
	}

	newStart(t, db, p.ID, "state-3")
	s, err = db.ConsumeLoginStart("state-3", loginNow)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.DeleteLoginProvider(p.ID); err != nil {
		t.Fatal(err)
	}
	if err := db.ParkLoginStart(s, "choose", loginNow.Add(time.Minute)); !errors.Is(err, ErrLoginExpired) {
		t.Fatalf("park for a deleted provider: err = %v, want ErrLoginExpired", err)
	}
}

func loginStartRows(t *testing.T, db *DB) int {
	t.Helper()
	var n int
	if err := db.r.QueryRow(`SELECT count(*) FROM login_starts`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// A new start deletes the expired ones in the write that stores it.
func TestANewStartPrunesTheExpired(t *testing.T) {
	db := openTest(t)
	p := newProvider(t, db)
	newStart(t, db, p.ID, "state-1")
	newStart(t, db, p.ID, "state-2")
	if _, err := db.CreateLoginStart(LoginStart{ProviderID: p.ID, Nonce: "n", Purpose: "sign-in"}, "state-3",
		loginNow.Add(LoginStartTTL)); err != nil {
		t.Fatal(err)
	}
	if n := loginStartRows(t, db); n != 1 {
		t.Fatalf("rows after a start at the others' expiry = %d, want 1", n)
	}
}

// The server holds at most LoginStartsMax live starts; past it a new one is
// refused and nothing is stored, until one expires.
func TestTheLiveStartsAreCapped(t *testing.T) {
	db := openTest(t)
	p := newProvider(t, db)
	defer func(n int) { LoginStartsMax = n }(LoginStartsMax)
	LoginStartsMax = 3
	for i := range 3 {
		newStart(t, db, p.ID, "state-"+string(rune('a'+i)))
	}
	if _, err := db.CreateLoginStart(LoginStart{ProviderID: p.ID, Nonce: "n", Purpose: "sign-in"}, "state-x",
		loginNow.Add(time.Minute)); !errors.Is(err, ErrLoginStartsFull) {
		t.Fatalf("a start past the cap: err = %v, want ErrLoginStartsFull", err)
	}
	if n := loginStartRows(t, db); n != 3 {
		t.Fatalf("rows = %d, want 3", n)
	}
	if _, err := db.CreateLoginStart(LoginStart{ProviderID: p.ID, Nonce: "n", Purpose: "sign-in"}, "state-y",
		loginNow.Add(LoginStartTTL)); err != nil {
		t.Fatalf("a start once the others expired: %v", err)
	}
}

// A parked start is stamped with when it was parked, and keeps its expiry.
func TestParkingStampsTheParkTime(t *testing.T) {
	db := openTest(t)
	p := newProvider(t, db)
	created := newStart(t, db, p.ID, "state-1")
	if !created.StoredAt().Equal(loginNow) {
		t.Fatalf("a new start was stored at %v, want %v", created.StoredAt(), loginNow)
	}
	s, err := db.ConsumeLoginStart("state-1", loginNow.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	parkedAt := loginNow.Add(3 * time.Minute)
	if err := db.ParkLoginStart(s, "connect", parkedAt); err != nil {
		t.Fatal(err)
	}
	got, err := db.TakeParkedStart("state-1", "connect", loginNow.Add(4*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if !got.StoredAt().Equal(parkedAt) || !got.ExpiresAt.Equal(created.ExpiresAt) {
		t.Fatalf("the parked start: stored at %v expiring %v, want %v and %v", got.StoredAt(), got.ExpiresAt, parkedAt, created.ExpiresAt)
	}
}

// A start keeps the digest of the pending save it was built from through
// its store, a park and its consume.
func TestAStartKeepsItsPendingDigest(t *testing.T) {
	db := openTest(t)
	p := newProvider(t, db)
	if _, err := db.CreateLoginStart(LoginStart{ProviderID: p.ID, Nonce: "n-1", Purpose: "test",
		PendingDigest: "digest-1"}, "state-1", loginNow); err != nil {
		t.Fatal(err)
	}
	got, err := db.ConsumeLoginStart("state-1", loginNow.Add(time.Minute))
	if err != nil || got.PendingDigest != "digest-1" || got.Purpose != "test" {
		t.Fatalf("consumed start = %+v, %v; want its pending digest", got, err)
	}
	if err := db.ParkLoginStart(got, "code", loginNow.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	parked, err := db.TakeParkedStart("state-1", "code", loginNow.Add(2*time.Minute))
	if err != nil || parked.PendingDigest != "digest-1" {
		t.Fatalf("parked start = %+v, %v; want its pending digest", parked, err)
	}
	newStart(t, db, p.ID, "state-2")
	if got, err := db.ConsumeLoginStart("state-2", loginNow.Add(time.Minute)); err != nil || got.PendingDigest != "" {
		t.Fatalf("a start with no digest = %+v, %v", got, err)
	}
}

// The pending slot's digest names one save: another save, even of the same
// values, has another, and none carries the secret.
func TestThePendingDigestNamesOneSave(t *testing.T) {
	db := openTest(t)
	p := newProvider(t, db)
	if _, d, err := db.PendingSlot(p.ID); err != nil || d != "" {
		t.Fatalf("an empty slot = %q, %v; want no digest", d, err)
	}
	pc := PendingCredentials{ClientID: "c", ClientSecret: "the-secret", Issuer: "https://sso.example",
		Tenants: []LoginTenant{{ID: "https://sso.example"}}}
	if err := db.SavePendingCredentials(p.ID, pc); err != nil {
		t.Fatal(err)
	}
	got, first, err := db.PendingSlot(p.ID)
	if err != nil || got.ClientSecret != "the-secret" || len(first) != 64 || strings.Contains(first, "the-secret") {
		t.Fatalf("the slot = %+v, %q, %v", got, first, err)
	}
	if _, again, _ := db.PendingSlot(p.ID); again != first {
		t.Fatalf("one save read twice = %q then %q", first, again)
	}
	if err := db.SavePendingCredentials(p.ID, pc); err != nil {
		t.Fatal(err)
	}
	if _, second, _ := db.PendingSlot(p.ID); second == first || len(second) != 64 {
		t.Fatalf("a second save of the same values = %q, the first %q", second, first)
	}
}

// A live start is read without being spent: the callback still consumes it.
// A parked, an expired and an unknown state are no live start.
func TestLiveLoginStart(t *testing.T) {
	db := openTest(t)
	p := newProvider(t, db)
	mustUser(t, db, "anna")
	s, err := db.CreateLoginStart(LoginStart{ProviderID: p.ID, Nonce: "n-1", Purpose: "connect", Username: "anna"}, "state-1", loginNow)
	if err != nil {
		t.Fatal(err)
	}
	got, err := db.LiveLoginStart("state-1", loginNow.Add(time.Minute))
	if err != nil || got.ID != s.ID || got.ProviderID != p.ID || got.Purpose != "connect" || got.Username != "anna" {
		t.Fatalf("live start = %+v, %v", got, err)
	}
	if _, err := db.ConsumeLoginStart("state-1", loginNow.Add(time.Minute)); err != nil {
		t.Fatalf("consume after the read: %v", err)
	}
	if _, err := db.LiveLoginStart("state-1", loginNow.Add(time.Minute)); !errors.Is(err, ErrLoginExpired) {
		t.Fatalf("a consumed start: err = %v, want ErrLoginExpired", err)
	}

	newStart(t, db, p.ID, "state-2")
	parked, err := db.ConsumeLoginStart("state-2", loginNow)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.ParkLoginStart(parked, "choose", loginNow); err != nil {
		t.Fatal(err)
	}
	if _, err := db.LiveLoginStart("state-2", loginNow.Add(time.Minute)); !errors.Is(err, ErrLoginExpired) {
		t.Fatalf("a parked start: err = %v, want ErrLoginExpired", err)
	}

	newStart(t, db, p.ID, "state-3")
	if _, err := db.LiveLoginStart("state-3", loginNow.Add(LoginStartTTL)); !errors.Is(err, ErrLoginExpired) {
		t.Fatalf("an expired start: err = %v, want ErrLoginExpired", err)
	}
	if _, err := db.LiveLoginStart("no-such-state", loginNow); !errors.Is(err, ErrLoginExpired) {
		t.Fatalf("an unknown state: err = %v, want ErrLoginExpired", err)
	}
	if n := loginStartRows(t, db); n != 2 {
		t.Fatalf("rows after the reads = %d, want the parked and the expired start", n)
	}
}
