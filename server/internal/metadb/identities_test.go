package metadb

import (
	"errors"
	"strings"
	"sync"
	"testing"
	"time"
)

func identityCount(t *testing.T, db *DB) int {
	t.Helper()
	var n int
	if err := db.r.QueryRow(`SELECT count(*) FROM user_identities`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestCollisionGetsASuffix(t *testing.T) {
	db := openTest(t)
	p := newProvider(t, db)
	mustUser(t, db, "anna-smith")
	mustUser(t, db, "anna-smith-2")
	u, raw, err := db.CreateBoundAccount(NewBoundAccount{ProviderID: p.ID,
		Identity: Identity{Subject: "U1", DisplayName: "Anna Smith", Email: "anna@example.test"}, QuotaBytes: 5 << 20}, loginNow)
	if err != nil {
		t.Fatal(err)
	}
	if u.Username != "anna-smith-3" {
		t.Fatalf("created %q, want anna-smith-3", u.Username)
	}
	if u.Role != RoleUser || !u.SlackOnly() || u.QuotaBytes != 5<<20 || raw != "" || len(u.Tokens) != 0 {
		t.Fatalf("created account = %+v, session %q", u, raw)
	}
	id, err := db.IdentityOf("anna-smith-3")
	if err != nil {
		t.Fatal(err)
	}
	if id.ProviderID != p.ID || id.Subject != "U1" || id.Email != "anna@example.test" || id.DisplayName != "Anna Smith" ||
		!id.BoundAt.Equal(loginNow) || id.LastCheckAt != nil {
		t.Fatalf("identity = %+v", id)
	}

	long := strings.Repeat("b", 32)
	mustUser(t, db, long)
	u, _, err = db.CreateBoundAccount(NewBoundAccount{ProviderID: p.ID,
		Identity: Identity{Subject: "U2", DisplayName: strings.Repeat("b", 40)}}, loginNow)
	if err != nil {
		t.Fatal(err)
	}
	if want := strings.Repeat("b", 30) + "-2"; u.Username != want {
		t.Fatalf("created %q, want %q", u.Username, want)
	}
}

func TestCreateBoundAccountMintsTheSession(t *testing.T) {
	db := openTest(t)
	p := newProvider(t, db)
	u, raw, err := db.CreateBoundAccount(NewBoundAccount{ProviderID: p.ID, Identity: Identity{Subject: "U1", DisplayName: "Anna"},
		Session: &NewWebSession{Label: "Safari", Keep: true}}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(raw, WebTokenPrefix) || len(u.Tokens) != 1 || u.Tokens[0].Kind != TokenKindWeb || !u.Tokens[0].Keep {
		t.Fatalf("account %+v, session %q", u, raw)
	}
	if got, _, err := db.UserByWebSession(raw, ClientInfo{}, time.Now(), false); err != nil || got.Username != u.Username {
		t.Fatalf("UserByWebSession = %q, %v", got.Username, err)
	}
	if _, _, err := db.CreateBoundAccount(NewBoundAccount{ProviderID: p.ID, Identity: Identity{Subject: "U1", DisplayName: "Anna"}},
		time.Now()); !errors.Is(err, ErrIdentityTaken) {
		t.Fatalf("second account for the subject: err = %v, want ErrIdentityTaken", err)
	}
}

func TestTwoFinishesOfOnePickMakeOneAccount(t *testing.T) {
	db := openTest(t)
	p := newProvider(t, db)
	if err := db.PutPick(Pick{ProviderID: p.ID, Subject: "U1", DisplayName: "Anna Smith", PickedBy: "admin",
		QuotaBytes: 1 << 20, PickedAt: loginNow}); err != nil {
		t.Fatal(err)
	}
	before, err := db.Users()
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	errs := make([]error, 2)
	for i := range errs {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_, _, errs[i] = db.CreateBoundAccount(NewBoundAccount{ProviderID: p.ID, PickKey: "U1", QuotaBytes: 1 << 20,
				Identity: Identity{Subject: "U1", DisplayName: "Anna Smith"}, Session: &NewWebSession{Label: "Safari"}}, time.Now())
		}(i)
	}
	wg.Wait()
	ok := 0
	for _, err := range errs {
		switch {
		case err == nil:
			ok++
		case errors.Is(err, ErrIdentityTaken), errors.Is(err, ErrNoAccess):
		default:
			t.Fatalf("unexpected error %v", err)
		}
	}
	if ok != 1 {
		t.Fatalf("%d finishes succeeded (%v), want 1", ok, errs)
	}
	after, err := db.Users()
	if err != nil {
		t.Fatal(err)
	}
	if len(after) != len(before)+1 || identityCount(t, db) != 1 {
		t.Fatalf("users %d -> %d, identities %d; want one of each", len(before), len(after), identityCount(t, db))
	}
	if picks, err := db.Picks(p.ID); err != nil || len(picks) != 0 {
		t.Fatalf("picks after the finish = %v, %v; want none", picks, err)
	}
}

func TestAMissingPickGivesNoAccess(t *testing.T) {
	db := openTest(t)
	p := newProvider(t, db)
	if _, _, err := db.CreateBoundAccount(NewBoundAccount{ProviderID: p.ID, PickKey: "U1",
		Identity: Identity{Subject: "U1", DisplayName: "Anna"}}, loginNow); !errors.Is(err, ErrNoAccess) {
		t.Fatalf("err = %v, want ErrNoAccess", err)
	}
	if identityCount(t, db) != 0 {
		t.Fatal("an identity was stored")
	}
}

func TestAPickIsListedMessagedAndDeleted(t *testing.T) {
	db := openTest(t)
	p := newProvider(t, db)
	want := Pick{ProviderID: p.ID, Subject: "U1", DisplayName: "Anna", Email: "anna@example.test", PickedBy: "admin",
		QuotaBytes: 7, PickedAt: loginNow}
	if err := db.PutPick(want); err != nil {
		t.Fatal(err)
	}
	if err := db.MarkPickMessaged(p.ID, "U1", loginNow.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	picks, err := db.Picks(p.ID)
	if err != nil || len(picks) != 1 {
		t.Fatalf("Picks = %v, %v", picks, err)
	}
	got := picks[0]
	if got.MessagedAt == nil || !got.MessagedAt.Equal(loginNow.Add(time.Hour)) {
		t.Fatalf("MessagedAt = %v", got.MessagedAt)
	}
	got.MessagedAt = nil
	if got != want {
		t.Fatalf("pick = %+v, want %+v", got, want)
	}
	if err := db.DeletePick(p.ID, "U1"); err != nil {
		t.Fatal(err)
	}
	if picks, _ := db.Picks(p.ID); len(picks) != 0 {
		t.Fatalf("picks after delete = %v", picks)
	}
}

func TestBindDropsTheNonAdminPassword(t *testing.T) {
	db := openTest(t)
	p := newProvider(t, db)
	mustUser(t, db, "bob")
	if _, err := db.MintToken("bob", "Mac"); err != nil {
		t.Fatal(err)
	}
	if err := db.BindIdentity(Identity{ProviderID: p.ID, Subject: "U1", Username: "bob"}, true, loginNow); err != nil {
		t.Fatal(err)
	}
	u, err := db.User("bob")
	if err != nil {
		t.Fatal(err)
	}
	if !u.SlackOnly() || len(u.Tokens) != 1 {
		t.Fatalf("bound account: marker %v, tokens %d; want the marker and the token kept", u.SlackOnly(), len(u.Tokens))
	}
}

func TestBindKeepsTheAdminPassword(t *testing.T) {
	db := openTest(t)
	p := newProvider(t, db)
	before, err := db.CreateUser("root", "a-long-password", RoleAdmin, Settings{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.BindIdentity(Identity{ProviderID: p.ID, Subject: "U1", Username: "root"}, true, loginNow); err != nil {
		t.Fatal(err)
	}
	u, err := db.User("root")
	if err != nil {
		t.Fatal(err)
	}
	if u.PasswordHash != before.PasswordHash {
		t.Fatal("binding an administrator replaced its password")
	}
}

func TestASubjectBindsOnce(t *testing.T) {
	db := openTest(t)
	p := newProvider(t, db)
	mustUser(t, db, "alice")
	mustUser(t, db, "bob")
	if err := db.BindIdentity(Identity{ProviderID: p.ID, Subject: "U1", Username: "alice", Email: "a@example.test"}, false, loginNow); err != nil {
		t.Fatal(err)
	}
	if err := db.BindIdentity(Identity{ProviderID: p.ID, Subject: "U1", Username: "bob"}, false, loginNow); !errors.Is(err, ErrIdentityTaken) {
		t.Fatalf("subject on a second account: err = %v, want ErrIdentityTaken", err)
	}
	if err := db.BindIdentity(Identity{ProviderID: p.ID, Subject: "U2", Username: "alice"}, false, loginNow); !errors.Is(err, ErrIdentityTaken) {
		t.Fatalf("second subject on the account: err = %v, want ErrIdentityTaken", err)
	}
	if err := db.BindIdentity(Identity{ProviderID: p.ID, Subject: "U1", Username: "alice", Email: "new@example.test"}, true,
		loginNow.Add(time.Hour)); err != nil {
		t.Fatalf("binding the same subject again: %v", err)
	}
	id, err := db.IdentityBySubject(p.ID, "U1")
	if err != nil {
		t.Fatal(err)
	}
	if id.Username != "alice" || id.Email != "a@example.test" || !id.BoundAt.Equal(loginNow) {
		t.Fatalf("identity after the repeat = %+v, want it unchanged", id)
	}
	if u, _ := db.User("alice"); u.SlackOnly() {
		t.Fatal("the repeat bind dropped the password")
	}
	if err := db.BindIdentity(Identity{ProviderID: p.ID, Subject: "U3", Username: "nobody"}, false, loginNow); !errors.Is(err, ErrUserNotFound) {
		t.Fatalf("bind to an unknown account: err = %v, want ErrUserNotFound", err)
	}
	if err := db.UnbindIdentity("alice"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.IdentityBySubject(p.ID, "U1"); !errors.Is(err, ErrNoSuchIdentity) {
		t.Fatalf("after unbind: err = %v, want ErrNoSuchIdentity", err)
	}
	if _, err := db.IdentityOf("alice"); !errors.Is(err, ErrNoSuchIdentity) {
		t.Fatalf("IdentityOf after unbind: err = %v, want ErrNoSuchIdentity", err)
	}
}

func TestNotAMemberRevokes(t *testing.T) {
	db := openTest(t)
	p := newProvider(t, db)
	mustUser(t, db, "alice")
	if err := db.BindIdentity(Identity{ProviderID: p.ID, Subject: "U1", Username: "alice"}, true, loginNow); err != nil {
		t.Fatal(err)
	}
	if _, err := db.MintToken("alice", "Mac"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.MintWebSession("alice", "Safari", false, time.Now()); err != nil {
		t.Fatal(err)
	}
	share := mustShare(t, db, CreateOptions{Name: "report", Owner: "alice"})
	if err := db.RecordCheck(p.ID, "U1", "deactivated", true, loginNow.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if n := providerTokenCount(t, db, "alice"); n != 0 {
		t.Fatalf("tokens left = %d, want 0", n)
	}
	u, err := db.User("alice")
	if err != nil {
		t.Fatal(err)
	}
	if !u.Active(time.Now()) {
		t.Fatal("the account is no longer active")
	}
	if _, err := db.Share(share.ID); err != nil {
		t.Fatalf("the share: %v", err)
	}
	id, err := db.IdentityOf("alice")
	if err != nil {
		t.Fatal(err)
	}
	if id.LastCheck != "deactivated" || id.LastCheckAt == nil || !id.LastCheckAt.Equal(loginNow.Add(time.Hour)) {
		t.Fatalf("identity = %+v", id)
	}
}

func TestDueForCheckSkipsAccountsWithoutSessions(t *testing.T) {
	db := openTest(t)
	p := newProvider(t, db)
	now := time.Now()
	bind := func(name, subject string) {
		t.Helper()
		mustUser(t, db, name)
		if err := db.BindIdentity(Identity{ProviderID: p.ID, Subject: subject, Username: name}, true, now); err != nil {
			t.Fatal(err)
		}
	}
	bind("alice", "U1") // a device token, never checked
	if _, err := db.MintToken("alice", "Mac"); err != nil {
		t.Fatal(err)
	}
	bind("bob", "U2")   // nothing signed in
	bind("carol", "U3") // only a web session past its limits
	if _, err := db.MintWebSession("carol", "Safari", false, now.Add(-48*time.Hour)); err != nil {
		t.Fatal(err)
	}
	bind("dave", "U4") // a live web session, checked long ago
	if _, err := db.MintWebSession("dave", "Safari", false, now); err != nil {
		t.Fatal(err)
	}
	if err := db.RecordCheck(p.ID, "U4", "ok", false, now.Add(-2*time.Hour)); err != nil {
		t.Fatal(err)
	}
	bind("erin", "U5") // a device token, checked recently
	if _, err := db.MintToken("erin", "Mac"); err != nil {
		t.Fatal(err)
	}
	if err := db.RecordCheck(p.ID, "U5", "ok", false, now.Add(-time.Minute)); err != nil {
		t.Fatal(err)
	}

	due, err := db.DueForCheck(p.ID, now.Add(-time.Hour), 10)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, id := range due {
		names = append(names, id.Username)
	}
	if strings.Join(names, ",") != "alice,dave" {
		t.Fatalf("due = %v, want [alice dave]", names)
	}
	if due, err := db.DueForCheck(p.ID, now.Add(-time.Hour), 1); err != nil || len(due) != 1 || due[0].Username != "alice" {
		t.Fatalf("limit 1: %v, %v", due, err)
	}
}
