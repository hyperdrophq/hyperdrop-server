package api

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"hyperdrop/server/internal/metadb"
	"hyperdrop/server/internal/pushrelay"
)

// shareRig is a push rig on a Teams server: alice (display name Anna)
// owns "Q3 report"; bob and carol, each with a phone, share the Design
// group with her; dave, with a phone, shares no group with anyone.
type shareRig struct {
	*pushRig
	share  string
	design string
	toks   map[string]string
}

func newShareRig(t *testing.T) *shareRig {
	t.Helper()
	r := &shareRig{pushRig: newPushRig(t), toks: map[string]string{}}
	db := r.hd.db
	now := time.Now()
	if err := db.TurnTeamsOn(false, nil, metadb.DefaultAdminName, now); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"bob", "carol", "dave"} {
		r.toks[name] = seedUser(t, db, name)
		r.register(r.toks[name], "entry-"+name)
	}
	login, err := db.CreateLoginProvider("slack", 1<<30, now)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.BindIdentity(metadb.Identity{ProviderID: login.ID, Subject: "U1", Username: "alice", DisplayName: "Anna"}, false, now); err != nil {
		t.Fatal(err)
	}
	g, err := db.CreateGroup("Design", metadb.DefaultAdminName, now)
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range []string{"alice", "bob", "carol"} {
		if err := db.AddGroupMember(g.ID, m, metadb.DefaultAdminName, now); err != nil {
			t.Fatal(err)
		}
	}
	r.design = g.ID
	d, err := db.CreateShare(metadb.CreateOptions{Name: "Q3 report", Owner: "alice"})
	if err != nil {
		t.Fatal(err)
	}
	r.share = d.ID
	return r
}

// grant adds one grant on the rig's share, by by, notifying or not.
func (r *shareRig) grant(by string, notify bool, e metadb.GrantInput) {
	r.t.Helper()
	if _, _, res, err := r.hd.db.PutGrants(r.share, []metadb.GrantInput{e}, metadb.GrantOpts{By: by, Notify: notify}); err != nil {
		r.t.Fatal(err)
	} else if res[0].Outcome != metadb.GrantAdded {
		r.t.Fatalf("the grant of %s by %s = %+v", e.Name, by, res[0])
	}
}

func grantTo(name string, rights metadb.Rights) metadb.GrantInput {
	return metadb.GrantInput{Kind: metadb.GrantUser, Name: name, Rights: rights}
}

// passShared runs the shareAdded pass once and answers what it sent.
func (r *shareRig) passShared() []pushrelay.Message {
	r.hd.push.shareAddedPass(context.Background())
	return r.relay.take()
}

// owed is how many notices are still owed.
func (r *shareRig) owed() int {
	r.t.Helper()
	n, err := r.hd.db.OwedNotices(0)
	if err != nil {
		r.t.Fatal(err)
	}
	return len(n)
}

// byTag opens each message sent and answers them by the device's tag.
func (r *shareRig) byTag(sent []pushrelay.Message) map[string][]openedPush {
	out := map[string][]openedPush{}
	for _, m := range sent {
		o := r.open(m)
		out[o.Tag] = append(out[o.Tag], openedPush{o.Kind, o.Title, o.Body, o.Ref, o.Thread, m.CollapseID})
	}
	return out
}

type openedPush struct{ kind, title, body, ref, thread, collapse string }

// A person added with Notify on is pushed once, on every phone: the share's
// name as the title, the exact sentence naming who shared it, and the share
// it opens. The notice is then dropped, so no later pass sends it again.
func TestAShareGrantPushesTheGrantee(t *testing.T) {
	r := newShareRig(t)
	r.grant("alice", true, grantTo("bob", metadb.Rights{}))
	got := r.byTag(r.passShared())
	want := openedPush{"shareAdded", "Q3 report", "Anna shared “Q3 report” with you", r.share, "shared", shareAddedCollapse(r.share, metadb.NoticeAdded)}
	if len(got) != 1 || len(got["entry-bob"]) != 1 || got["entry-bob"][0] != want {
		t.Fatalf("sent %+v, want bob alone told %+v", got, want)
	}
	if strings.Contains(want.collapse, r.share) || len(want.collapse) > 64 {
		t.Fatalf("the collapse id %q names the share or is too long for the relay", want.collapse)
	}
	if r.owed() != 0 {
		t.Fatal("a notice the relay took is still owed")
	}
	if again := r.passShared(); len(again) != 0 {
		t.Fatalf("a second pass sent %d", len(again))
	}
}

// A group's grant tells each member it reaches, never the granter.
func TestAGroupGrantPushesEachMember(t *testing.T) {
	r := newShareRig(t)
	r.grant("alice", true, metadb.GrantInput{Kind: metadb.GrantGroup, Name: r.design})
	got := r.byTag(r.passShared())
	if len(got) != 2 || len(got["entry-bob"]) != 1 || len(got["entry-carol"]) != 1 {
		t.Fatalf("sent %+v, want bob and carol once each", got)
	}
	if b := got["entry-carol"][0].body; b != "Anna shared “Q3 report” with you" {
		t.Fatalf("carol was told %q", b)
	}
}

// A device that switched shareAdded off is not sent it; the account's other
// device is, and the notice is settled either way.
func TestAMutedDeviceGetsNoShareAdded(t *testing.T) {
	r := newShareRig(t)
	r.register(r.toks["bob"], "entry-bob", "shareAdded")
	second := seedTokenFor(t, r.hd.db, "bob")
	r.register(second, "entry-bob2")
	r.grant("alice", true, grantTo("bob", metadb.Rights{}))
	got := r.byTag(r.passShared())
	if len(got) != 1 || len(got["entry-bob2"]) != 1 {
		t.Fatalf("sent %+v, want only bob's unmuted device", got)
	}
	if r.owed() != 0 {
		t.Fatal("the notice is still owed")
	}
}

// A grant made with Notify off owes nothing and pushes nothing.
func TestNotifyOffOwesNothing(t *testing.T) {
	r := newShareRig(t)
	r.grant("alice", false, grantTo("bob", metadb.Rights{}))
	if r.owed() != 0 {
		t.Fatal("a grant without Notify owes a notice")
	}
	if sent := r.passShared(); len(sent) != 0 {
		t.Fatalf("sent %d", len(sent))
	}
}

// The new owner is told in the owner's sentence, whoever made the change.
func TestChangeOwnerPushesTheNewOwner(t *testing.T) {
	r := newShareRig(t)
	if err := r.hd.db.ChangeOwner(metadb.OwnerChange{ShareID: r.share, From: "alice", To: "bob", By: "alice", KeepGrant: true, Notify: true}); err != nil {
		t.Fatal(err)
	}
	got := r.byTag(r.passShared())
	want := openedPush{"shareAdded", "Q3 report", "Anna made you the owner of “Q3 report”", r.share, "shared", shareAddedCollapse(r.share, metadb.NoticeOwner)}
	if len(got) != 1 || len(got["entry-bob"]) != 1 || got["entry-bob"][0] != want {
		t.Fatalf("sent %+v, want bob told %+v", got, want)
	}
}

// A relay that cannot be reached keeps the notice owed; once it answers the
// notice goes to the devices it did not answer about, once, and is dropped.
func TestAnOwedNoticeOutlivesARelayOutage(t *testing.T) {
	r := newShareRig(t)
	second := seedTokenFor(t, r.hd.db, "bob")
	r.register(second, "entry-bob2")
	down := map[string]bool{strings.Repeat("2", 32): true}
	r.relay.answer = func(m pushrelay.Message) error {
		if down[m.Handle] {
			return &pushrelay.Error{Status: 502, Code: "apns-unavailable"}
		}
		return nil
	}
	r.grant("alice", true, grantTo("bob", metadb.Rights{}))
	if first := r.byTag(r.passShared()); len(first["entry-bob"]) != 1 || len(first["entry-bob2"]) != 1 {
		t.Fatalf("the first pass sent %+v", first)
	}
	if r.owed() != 1 {
		t.Fatal("a notice a device was not told of is no longer owed")
	}
	down = map[string]bool{}
	got := r.byTag(r.passShared())
	if len(got) != 1 || len(got["entry-bob2"]) != 1 {
		t.Fatalf("after the outage sent %+v, want only the device the relay did not answer about", got)
	}
	if r.owed() != 0 {
		t.Fatal("the notice is still owed after every device was told")
	}
	if len(r.hd.push.noticeAnswered) != 0 {
		t.Fatalf("the devices answered about are still remembered: %v", r.hd.push.noticeAnswered)
	}
}

// The devices remembered for a notice that is no longer owed (its grant
// removed during an outage) are forgotten on the next pass.
func TestANoticeTakenAwayIsForgotten(t *testing.T) {
	r := newShareRig(t)
	second := seedTokenFor(t, r.hd.db, "bob")
	r.register(second, "entry-bob2")
	r.relay.answer = func(m pushrelay.Message) error {
		if m.Handle == strings.Repeat("2", 32) {
			return &pushrelay.Error{Status: 502, Code: "apns-unavailable"}
		}
		return nil
	}
	r.grant("alice", true, grantTo("bob", metadb.Rights{}))
	r.passShared()
	if len(r.hd.push.noticeAnswered) != 1 {
		t.Fatalf("remembered %v after a partial send", r.hd.push.noticeAnswered)
	}
	if err := r.hd.db.RemoveGrant(r.share, metadb.GrantUser, "bob", "alice", time.Now()); err != nil {
		t.Fatal(err)
	}
	if sent := r.passShared(); len(sent) != 0 || len(r.hd.push.noticeAnswered) != 0 {
		t.Fatalf("after the grant went: sent %d, remembered %v", len(sent), r.hd.push.noticeAnswered)
	}
}

// The sentence names who acted only to someone who sees them; anyone else
// is told without a name, for a share given and for a share made theirs.
func TestAShareAddedNamesOnlySomeoneTheRecipientSees(t *testing.T) {
	r := newShareRig(t)
	if err := r.hd.db.AddGroupMember(r.design, metadb.DefaultAdminName, metadb.DefaultAdminName, time.Now()); err != nil {
		t.Fatal(err)
	}
	r.grant("alice", false, grantTo(metadb.DefaultAdminName, metadb.Rights{Share: true}))
	r.grant(metadb.DefaultAdminName, true, grantTo("dave", metadb.Rights{}))
	got := r.byTag(r.passShared())
	if len(got["entry-dave"]) != 1 || got["entry-dave"][0].body != "“Q3 report” was shared with you" {
		t.Fatalf("dave, who sees no one, was sent %+v", got)
	}
	if err := r.hd.db.ChangeOwner(metadb.OwnerChange{ShareID: r.share, From: "alice", To: "dave", By: metadb.DefaultAdminName, Notify: true}); err != nil {
		t.Fatal(err)
	}
	got = r.byTag(r.passShared())
	if len(got["entry-dave"]) != 1 || got["entry-dave"][0].body != "You are now the owner of “Q3 report”" {
		t.Fatalf("dave, made the owner by an admin he does not see, was sent %+v", got)
	}
}

// A share's name goes only to someone who can open it: a notice whose
// recipient no longer views the share when the pass runs is dropped unsent.
func TestANoticeForAShareNoLongerViewedIsDropped(t *testing.T) {
	r := newShareRig(t)
	r.grant("alice", true, grantTo("bob", metadb.Rights{}))
	if err := r.hd.db.TurnTeamsOff(time.Now()); err != nil {
		t.Fatal(err)
	}
	if sent := r.passShared(); len(sent) != 0 {
		t.Fatalf("sent %d about a share bob no longer views", len(sent))
	}
	if r.owed() != 0 {
		t.Fatal("the notice is still owed")
	}
}

// A notice older than a day is dropped unsent.
func TestAStaleNoticeIsDroppedUnsent(t *testing.T) {
	r := newShareRig(t)
	r.grant("alice", true, grantTo("bob", metadb.Rights{}))
	r.ahead = shareNoticeMaxAge + time.Minute
	if sent := r.passShared(); len(sent) != 0 || r.owed() != 0 {
		t.Fatalf("a stale notice: sent %d, owed %d", len(sent), r.owed())
	}
}

// A computer of the account in use when the share was given announces it
// through its feed, so the phones are not pushed; being made the owner has
// no such signal and is pushed whatever the computer.
func TestAComputerInUseAnnouncesAShareGivenButNotAnOwnership(t *testing.T) {
	r := newShareRig(t)
	mac, err := r.hd.db.MintToken("bob", "mac")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.hd.db.UserByToken(mac, metadb.ClientInfo{Version: "1.9.0", Platform: "macos"}); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	if err := r.hd.db.ReportConsoleActivity(metadb.TokenHash(mac), &now); err != nil {
		t.Fatal(err)
	}
	r.grant("alice", true, grantTo("bob", metadb.Rights{}))
	if sent := r.passShared(); len(sent) != 0 || r.owed() != 0 {
		t.Fatalf("with bob's computer in use: sent %d, owed %d", len(sent), r.owed())
	}
	if err := r.hd.db.ChangeOwner(metadb.OwnerChange{ShareID: r.share, From: "alice", To: "bob", By: "alice", Notify: true}); err != nil {
		t.Fatal(err)
	}
	if got := r.byTag(r.passShared()); len(got["entry-bob"]) != 1 {
		t.Fatalf("being made the owner was not pushed: %+v", got)
	}
}

// GET /api/me/push lists the kinds a device can mute, shareAdded among
// them, and a registration muting it is stored.
func TestTheMutableKindsAreListed(t *testing.T) {
	r := newShareRig(t)
	h := r.hd.routes()
	rec := doReq(t, h, "GET", "/api/me/push", r.toks["bob"], "")
	var st struct {
		Mutable []string `json:"mutable"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &st); err != nil || rec.Code != http.StatusOK {
		t.Fatalf("GET = %d %s", rec.Code, rec.Body)
	}
	if !slices.Equal(st.Mutable, metadb.PushKinds) || !slices.Contains(st.Mutable, "shareAdded") {
		t.Fatalf("mutable %v", st.Mutable)
	}
	_, key := phoneKey(t)
	if rec := doReq(t, h, "PUT", "/api/me/push", r.toks["bob"], pushBody(testRelay, strings.Repeat("b", 32), key, "entry-bob", "shareAdded")); rec.Code != http.StatusOK {
		t.Fatalf("muting shareAdded = %d %s", rec.Code, rec.Body)
	}
}

// seedTokenFor mints another device token for an existing account.
func seedTokenFor(t *testing.T, db *metadb.DB, name string) string {
	t.Helper()
	tok, err := db.MintToken(name, "second")
	if err != nil {
		t.Fatal(err)
	}
	return tok
}
