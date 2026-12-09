package api

import (
	"context"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"hyperdrop/core/domainconn"
	"hyperdrop/core/pushseal"
	"hyperdrop/server/internal/metadb"
	"hyperdrop/server/internal/pushrelay"
)

// domainChangeRig rigs the seeded admin and a second one, each with a device, beside
// alice (a user with a device).
func domainChangeRig(t *testing.T) *pushRig {
	t.Helper()
	r := newPushRig(t)
	r.register(testToken, "entry-a")
	if _, _, err := r.hd.db.CreateUser("root2", "root2-pw", metadb.RoleAdmin, metadb.Settings{}); err != nil {
		t.Fatal(err)
	}
	tok, err := r.hd.db.MintToken("root2", "test")
	if err != nil {
		t.Fatal(err)
	}
	r.register(tok, "entry-b")
	return r
}

func aChange(to string) domainconn.ChangeNotice {
	return domainconn.NoticeOf(domainconn.Change{From: "old.example", To: to, At: time.Now()})
}

func tagsOf(r *pushRig, sent []pushrelay.Message) map[string]bool {
	out := map[string]bool{}
	for _, m := range sent {
		out[r.open(m).Tag] = true
	}
	return out
}

// adminPushes and userPushes split what a pass sent by whose device took
// it: the rig's two admins hold entry-a and entry-b, alice holds entry-1.
func adminPushes(r *pushRig, sent []pushrelay.Message) (admins, users []pushseal.Message) {
	for _, m := range sent {
		if msg := r.open(m); msg.Tag == "entry-a" || msg.Tag == "entry-b" {
			admins = append(admins, msg)
		} else {
			users = append(users, msg)
		}
	}
	return admins, users
}

func TestADomainChangeIsPushedToEveryAccountOnce(t *testing.T) {
	r := domainChangeRig(t)
	var notices []domainconn.ChangeNotice
	r.hd.push.domainChanges = func() []domainconn.ChangeNotice { return notices }
	r.pass()
	n := aChange("new.example")
	notices = []domainconn.ChangeNotice{n}
	sent := r.pass()
	if len(sent) != 3 {
		t.Fatalf("sent %d, want one per device: two admins and the user", len(sent))
	}
	if tags := tagsOf(r, sent); !tags["entry-a"] || !tags["entry-b"] || !tags["entry-1"] {
		t.Fatalf("sent to %v, want both admins and the user", tags)
	}
	admins, users := adminPushes(r, sent)
	if len(admins) != 2 || len(users) != 1 {
		t.Fatalf("admins were sent %d messages and the user %d: an admin is told once, in the alarm's words", len(admins), len(users))
	}
	for _, m := range admins {
		if m.Kind != "domainChanged" || m.Title != n.Title || m.Body != n.Body || m.Thread != "domain-changed" ||
			m.From != "old.example" || m.To != "new.example" {
			t.Fatalf("admin message %+v", m)
		}
	}
	move := domainconn.MoveNoticeOf(domainconn.Change{From: "old.example", To: "new.example", At: n.At})
	if m := users[0]; m.Kind != "domainChanged" || m.Title != move.Title || m.Body != move.Body || m.Thread != "domain-changed" ||
		m.From != "old.example" || m.To != "new.example" || strings.Contains(m.Body, "password") {
		t.Fatalf("user message %+v, want the move's words and both addresses", m)
	}
	for _, m := range sent {
		if m.CollapseID != domainChangeCollapse(n.Key) {
			t.Fatalf("collapse %q", m.CollapseID)
		}
	}
	if again := r.pass(); len(again) != 0 {
		t.Fatal("a domain change was pushed twice")
	}
}

// A suspended account is not evaluated at all, so it is told nothing; the
// rest are.
func TestASuspendedAccountIsNotToldOfAMove(t *testing.T) {
	r := domainChangeRig(t)
	var notices []domainconn.ChangeNotice
	r.hd.push.domainChanges = func() []domainconn.ChangeNotice { return notices }
	r.pass()
	suspended := true
	if _, err := r.hd.db.UpdateUser("alice", metadb.Settings{Disabled: &suspended}); err != nil {
		t.Fatal(err)
	}
	notices = []domainconn.ChangeNotice{aChange("new.example")}
	sent := r.pass()
	if tags := tagsOf(r, sent); len(sent) != 2 || tags["entry-1"] {
		t.Fatalf("sent %d to %v, want the two admins alone", len(sent), tags)
	}
}

// A user's computer in use does not silence the move: the phone follows the
// server whatever a computer is doing.
func TestAMoveIsPushedWhileTheUsersComputerIsActive(t *testing.T) {
	r := domainChangeRig(t)
	var notices []domainconn.ChangeNotice
	r.hd.push.domainChanges = func() []domainconn.ChangeNotice { return notices }
	r.pass()
	mac, err := r.hd.db.MintToken("alice", "mac")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.hd.db.UserByToken(mac, metadb.ClientInfo{Version: "1.0.1", Platform: "macos"}); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	if err := r.hd.db.SetConsoleActivity(metadb.TokenHash(mac), &now); err != nil {
		t.Fatal(err)
	}
	notices = []domainconn.ChangeNotice{aChange("new.example")}
	if tags := tagsOf(r, r.pass()); !tags["entry-1"] {
		t.Fatalf("sent to %v, want the user told despite the active computer", tags)
	}
}

// A server with many devices tells the first movePaceAfter inside the pass
// and the rest one message at a time, a pause before each, so the relay's
// limit of a burst and then one a second is never outrun.
func TestAMoveToManyDevicesIsPaced(t *testing.T) {
	r := domainChangeRig(t)
	const extra = 60
	for i := range extra {
		name := "user" + strconv.Itoa(i)
		tok := seedUser(t, r.hd.db, name)
		// The handle is the tag's last character repeated, so each device
		// needs a handle of its own.
		if err := r.hd.db.SetPush(metadb.TokenHash(tok), metadb.PushRegistration{Relay: testRelay,
			Handle: "h" + strings.Repeat("0", 28) + strconv.Itoa(100+i), PublicKey: r.phone.PublicKey().Bytes(), Tag: "paced-" + strconv.Itoa(i)}); err != nil {
			t.Fatal(err)
		}
	}
	var notices []domainconn.ChangeNotice
	r.hd.push.domainChanges = func() []domainconn.ChangeNotice { return notices }
	r.pass()
	var mu sync.Mutex
	pauses, sentAtPause := 0, []int{}
	release := make(chan struct{})
	r.hd.push.pause = func(_ context.Context, d time.Duration) bool {
		<-release
		mu.Lock()
		defer mu.Unlock()
		if d != movePaceEvery {
			t.Errorf("paused %v, want %v", d, movePaceEvery)
		}
		pauses++
		r.relay.mu.Lock()
		sentAtPause = append(sentAtPause, len(r.relay.sent))
		r.relay.mu.Unlock()
		return true
	}
	notices = []domainconn.ChangeNotice{aChange("new.example")}
	inPass := r.pass()
	const users = extra + 1 // and alice
	if got := len(inPass); got != movePaceAfter {
		t.Fatalf("the pass itself sent %d, want %d, the two admins' among them", got, movePaceAfter)
	}
	if admins, _ := adminPushes(r, inPass); len(admins) != 2 {
		t.Fatalf("%d admin devices were told inside the pass, want both first", len(admins))
	}
	close(release)
	r.hd.push.settle()
	rest := r.relay.take()
	if got, want := len(rest), 2+users-movePaceAfter; got != want || pauses != want {
		t.Fatalf("paced %d messages with %d pauses, want %d of each", got, pauses, want)
	}
	for i, n := range sentAtPause {
		if n != i {
			t.Fatalf("pause %d came after %d paced sends: each message waits its own pause", i, n)
		}
	}
	seen := map[string]bool{}
	for _, m := range append(inPass, rest...) {
		tag := r.open(m).Tag
		if seen[tag] {
			t.Fatalf("%s was told twice", tag)
		}
		seen[tag] = true
	}
	if len(seen) != 2+users {
		t.Fatalf("%d devices were told, want %d", len(seen), 2+users)
	}
}

func TestADomainChangeIsPushedWhileTheAdminsComputerIsActive(t *testing.T) {
	r := domainChangeRig(t)
	var notices []domainconn.ChangeNotice
	r.hd.push.domainChanges = func() []domainconn.ChangeNotice { return notices }
	r.pass()
	mac, err := r.hd.db.MintToken(metadb.DefaultAdminName, "mac")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.hd.db.UserByToken(mac, metadb.ClientInfo{Version: "1.0.1", Platform: "macos"}); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	if err := r.hd.db.SetConsoleActivity(metadb.TokenHash(mac), &now); err != nil {
		t.Fatal(err)
	}
	if active, _ := r.hd.db.DesktopActiveSince(metadb.DefaultAdminName, now.Add(-time.Minute)); !active {
		t.Fatal("the rig's computer is not in use")
	}
	notices = []domainconn.ChangeNotice{aChange("new.example")}
	if admins, _ := adminPushes(r, r.pass()); len(admins) != 2 {
		t.Fatalf("%d admin devices were told, want both despite the active computer", len(admins))
	}
}

func changeAt(to string, at time.Time) domainconn.ChangeNotice {
	return domainconn.NoticeOf(domainconn.Change{From: "old.example", To: to, At: at})
}

func TestDomainChangesListedBeforeThePushersFirstPassAreNotPushed(t *testing.T) {
	r := domainChangeRig(t)
	n := changeAt("new.example", time.Now().Add(-3*24*time.Hour))
	r.hd.push.domainChanges = func() []domainconn.ChangeNotice { return []domainconn.ChangeNotice{n} }
	if sent := r.pass(); len(sent) != 0 {
		t.Fatalf("the first pass pushed %d changes it only had to record", len(sent))
	}
	var mem sentKeys
	if !r.hd.push.loadState(pushStateServer, pushStateDomainChange, &mem) || len(mem.Sent) != 1 {
		t.Fatalf("recorded %v", mem.Sent)
	}
	if sent := r.pass(); len(sent) != 0 {
		t.Fatal("a recorded change was pushed later")
	}
}

func TestARecentDomainChangeIsPushedOnTheFirstPassAfterAnAbsence(t *testing.T) {
	r := domainChangeRig(t)
	r.hd.push.domainChanges = func() []domainconn.ChangeNotice { return nil }
	r.pass()
	stale := strconv.FormatInt(time.Now().Add(-3*24*time.Hour).Unix(), 10)
	if err := r.hd.db.SetPushState(pushStateServer, pushStateAlive, stale); err != nil {
		t.Fatal(err)
	}
	p := r.restart()
	if !p.amnesia {
		t.Fatal("a pusher back from three days off trusts its memory")
	}
	recent := changeAt("recent.example", time.Now().Add(-time.Minute))
	old := changeAt("old.example", time.Now().Add(-3*24*time.Hour))
	p.domainChanges = func() []domainconn.ChangeNotice { return []domainconn.ChangeNotice{old, recent} }
	sent := r.passOf(p)
	if len(sent) != 3 {
		t.Fatalf("sent %d, want the recent change once per device", len(sent))
	}
	for _, m := range sent {
		if got := r.open(m); got.To != "recent.example" {
			t.Fatalf("pushed %q, want only the recent change", got.Body)
		}
	}
	if again := r.passOf(p); len(again) != 0 {
		t.Fatalf("a recorded change was pushed again: %d", len(again))
	}
}

func TestUnreadableDomainChangeMemorySendsNothing(t *testing.T) {
	r := domainChangeRig(t)
	if err := r.hd.db.SetPushState(pushStateServer, pushStateDomainChange, "not json"); err != nil {
		t.Fatal(err)
	}
	recent := changeAt("recent.example", time.Now().Add(-time.Minute))
	r.hd.push.domainChanges = func() []domainconn.ChangeNotice { return []domainconn.ChangeNotice{recent} }
	if sent := r.pass(); len(sent) != 0 {
		t.Fatalf("unreadable memory pushed %d", len(sent))
	}
}

func TestAMuteOfDomainChangedIsRefused(t *testing.T) {
	h, _ := pushAPI(t)
	_, key := phoneKey(t)
	rec := doReq(t, h, "PUT", "/api/me/push", testToken, pushBody(testRelay, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", key, "entry-1", pushKindDomainChanged))
	if rec.Code != 400 {
		t.Fatalf("muting domainChanged: %d %s, want 400", rec.Code, rec.Body)
	}
}

// relayCollapseID is the names relay's rule for a collapse id.
var relayCollapseID = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,64}$`)

func TestADomainChangeToALongNameHasACollapseIDTheRelayTakes(t *testing.T) {
	r := domainChangeRig(t)
	var notices []domainconn.ChangeNotice
	r.hd.push.domainChanges = func() []domainconn.ChangeNotice { return notices }
	r.pass()
	long := strings.Repeat("a", 48) + ".example.com"
	if len(long) != 60 {
		t.Fatalf("domain is %d characters, want 60", len(long))
	}
	n := aChange(long)
	notices = []domainconn.ChangeNotice{n}
	sent := r.pass()
	if len(sent) != 3 {
		t.Fatalf("sent %d, want one per device", len(sent))
	}
	id := sent[0].CollapseID
	if !relayCollapseID.MatchString(id) || sent[1].CollapseID != id {
		t.Fatalf("collapse ids %q and %q, want one the relay takes for both", id, sent[1].CollapseID)
	}
	if again := domainChangeCollapse(n.Key); again != id {
		t.Fatalf("collapse id %q then %q for one change", id, again)
	}
	if other := domainChangeCollapse(aChange(long + "x").Key); other == id {
		t.Fatal("two changes share a collapse id")
	}
}

// Admins' messages count against the same budget as everyone else's: a
// server with many admin devices and many others never hands the relay more
// than movePaceAfter messages before it paces, whichever account the budget
// ends in, and no device is told twice or left out.
func TestAdminsAndOthersShareOnePacingBudget(t *testing.T) {
	const relayBurst = 60 // names.PushSendPerAddress's burst
	for _, c := range []struct{ adminDevices, others int }{{45, 20}, {70, 5}, {3, 0}, {movePaceAfter, 1}} {
		r := domainChangeRig(t)
		register := func(user, tag string, i int) {
			tok, err := r.hd.db.MintToken(user, "phone")
			if err != nil {
				t.Fatal(err)
			}
			if err := r.hd.db.SetPush(metadb.TokenHash(tok), metadb.PushRegistration{Relay: testRelay,
				Handle: tag[:1] + strings.Repeat("0", 28) + strconv.Itoa(100+i), PublicKey: r.phone.PublicKey().Bytes(), Tag: tag + strconv.Itoa(i)}); err != nil {
				t.Fatal(err)
			}
		}
		// The rig's two admins hold one device each; the rest are more
		// devices of the second admin, so the budget can end inside one
		// account.
		for i := 2; i < c.adminDevices; i++ {
			register("root2", "admin-", i)
		}
		for i := range c.others {
			name := "user" + strconv.Itoa(i)
			seedUser(t, r.hd.db, name)
			register(name, "other-", i)
		}
		var notices []domainconn.ChangeNotice
		r.hd.push.domainChanges = func() []domainconn.ChangeNotice { return notices }
		r.pass()
		var mu sync.Mutex
		pauses := 0
		release := make(chan struct{})
		r.hd.push.pause = func(context.Context, time.Duration) bool {
			<-release
			mu.Lock()
			pauses++
			mu.Unlock()
			return true
		}
		notices = []domainconn.ChangeNotice{aChange("new.example")}
		inPass := r.pass()
		total := max(c.adminDevices, 2) + c.others + 1 // and alice
		if got, want := len(inPass), min(total, movePaceAfter); got != want || got > relayBurst {
			t.Fatalf("%+v: the pass sent %d before pacing, want %d", c, got, want)
		}
		close(release)
		r.hd.push.settle()
		rest := r.relay.take()
		if got, want := len(rest), total-len(inPass); got != want || pauses != want {
			t.Fatalf("%+v: paced %d messages with %d pauses, want %d of each", c, got, pauses, want)
		}
		seen := map[string]bool{}
		for _, m := range append(inPass, rest...) {
			tag := r.open(m).Tag
			if seen[tag] {
				t.Fatalf("%+v: %s was told twice", c, tag)
			}
			seen[tag] = true
		}
		if len(seen) != total {
			t.Fatalf("%+v: %d devices were told, want %d", c, len(seen), total)
		}
	}
}
