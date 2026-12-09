package api

import (
	"fmt"
	"net/http/httptest"
	"strconv"
	"sync"
	"testing"
	"time"

	"hyperdrop/server/internal/auditlog"
	"hyperdrop/server/internal/metadb"
)

// capFix is a transfer fixture that keeps every entry handed to the log.
type capFix struct {
	transferFix
	mu  sync.Mutex
	got []auditlog.Entry
}

func newCapFix(t *testing.T) *capFix {
	t.Helper()
	x := &capFix{transferFix: newTransferFix(t)}
	x.hd.auditAppended = func(e auditlog.Entry) {
		x.mu.Lock()
		x.got = append(x.got, e)
		x.mu.Unlock()
	}
	return x
}

// taken answers the entries handed to the log since the last call.
func (x *capFix) taken() []auditlog.Entry {
	x.mu.Lock()
	defer x.mu.Unlock()
	got := x.got
	x.got = nil
	return got
}

// capFile is the nth file of the fixture's share: each is a transfer of its
// own, so no visit is a retry of another.
func capFile(n int) *fileView {
	return &fileView{File: metadb.File{Path: "f/" + strconv.Itoa(n) + ".jpg", Slug: fmt.Sprintf("0f8fad5b-d9cb-469f-a165-%012d", n)}}
}

// visit is one transfer of the nth file of v by action to who from addr.
func (x *capFix) visit(addr string, n int, action string, v shareView, who reader) {
	r := httptest.NewRequest("GET", "/view/x/y", nil)
	r.RemoteAddr = addr
	r.Header.Set("User-Agent", "Robot/1.0")
	x.hd.auditTransfer(r, action, v, capFile(n), who, nil)
}

var linkVisitor = reader{Kind: auditlog.KindVisitor, Via: auditlog.ViaLink}

func (x *capFix) visits(addr string, from, to int) {
	for n := from; n < to; n++ {
		x.visit(addr, n, auditlog.ActFileViewed, x.v, linkVisitor)
	}
}

func counted(t *testing.T, e auditlog.Entry) auditlog.VisitsCounted {
	t.Helper()
	if e.Action != auditlog.ActVisitsCounted || e.ActorKind != auditlog.KindVisitor {
		t.Fatalf("entry %+v, want a visitor's %s", e, auditlog.ActVisitsCounted)
	}
	d, ok := e.Detail.(auditlog.VisitsCounted)
	if !ok {
		t.Fatalf("detail %#v, want VisitsCounted", e.Detail)
	}
	return d
}

func TestTheVisitCapWritesSixHundredAnHourAndCountsTheRest(t *testing.T) {
	t.Parallel()
	x := newCapFix(t)
	start := x.clock.now()

	x.visits("192.0.2.1:1", 0, auditVisitCap)
	if got := x.taken(); len(got) != auditVisitCap {
		t.Fatalf("%d visits from one address wrote %d entries, want %d", auditVisitCap, len(got), auditVisitCap)
	}
	x.clock.add(10 * time.Second)
	x.visits("192.0.2.1:2", auditVisitCap, 1000)
	if got := x.taken(); len(got) != 0 {
		t.Fatalf("visits %d to 1000 wrote %d entries, want none", auditVisitCap+1, len(got))
	}
	// Another address is unaffected.
	x.visits("192.0.2.2:1", 0, 3)
	if got := x.taken(); len(got) != 3 {
		t.Errorf("another address's 3 visits wrote %d entries, want 3", len(got))
	}

	// The next minute's summary counts them.
	x.clock.add(time.Minute)
	x.hd.writeVisitSummaries()
	got := x.taken()
	if len(got) != 1 {
		t.Fatalf("the summary pass wrote %d entries, want 1: %+v", len(got), got)
	}
	e := got[0]
	d := counted(t, e)
	if d.Visits != 1000-auditVisitCap || d.Address != "192.0.2.1" || d.Unlisted != 0 {
		t.Errorf("the summary %+v, want %d visits from 192.0.2.1", d, 1000-auditVisitCap)
	}
	if !d.From.Equal(start.Add(10*time.Second)) || !d.To.Equal(d.From) {
		t.Errorf("the summary spans %v to %v, want both at %v", d.From, d.To, start.Add(10*time.Second))
	}
	if len(d.Actions) != 1 || d.Actions[auditlog.ActFileViewed] != 1000-auditVisitCap {
		t.Errorf("the summary's actions %v", d.Actions)
	}
	if len(d.Shares) != 1 || d.Shares[0] != x.v.ID {
		t.Errorf("the summary's shares %v, want [%s]", d.Shares, x.v.ID)
	}
	if e.Address != "192.0.2.1" || e.Agent != "Robot/1.0" || e.Via != auditlog.ViaLink || e.ShareID != x.v.ID || e.ShareName != x.v.Name || e.Visitor != "" || e.FileSlug != "" {
		t.Errorf("the summary entry %+v", e)
	}
	x.hd.writeVisitSummaries()
	if got := x.taken(); len(got) != 0 {
		t.Errorf("a pass with nothing counted wrote %+v", got)
	}

	// Still within the hour, the address stays capped.
	x.clock.add(30 * time.Minute)
	x.visits("192.0.2.1:3", 1000, 1005)
	if got := x.taken(); len(got) != 0 {
		t.Errorf("visits within the hour wrote %d entries, want none", len(got))
	}
	x.hd.writeVisitSummaries()
	if got := x.taken(); len(got) != 1 || counted(t, got[0]).Visits != 5 {
		t.Errorf("the next summary %+v, want 5 visits", got)
	}

	// An hour after the first visits, the address writes again.
	x.clock.add(31 * time.Minute)
	x.visits("192.0.2.1:4", 2000, 2010)
	if got := x.taken(); len(got) != 10 {
		t.Errorf("visits an hour later wrote %d entries, want 10", len(got))
	}
}

func TestTheVisitCapCountsAnIPv6AddressByItsSlash64(t *testing.T) {
	t.Parallel()
	x := newCapFix(t)
	for n := range auditVisitCap {
		x.visit("[2001:db8:1:2::"+strconv.FormatInt(int64(n+1), 16)+"]:1", n, auditlog.ActFileViewed, x.v, linkVisitor)
	}
	if got := x.taken(); len(got) != auditVisitCap {
		t.Fatalf("%d visits from one /64 wrote %d entries", auditVisitCap, len(got))
	}
	x.visit("[2001:db8:1:2:ffff::1]:1", 5000, auditlog.ActFileViewed, x.v, linkVisitor)
	x.visit("[2001:db8:1:3::1]:1", 5001, auditlog.ActFileViewed, x.v, linkVisitor)
	if got := x.taken(); len(got) != 1 || got[0].Address != "2001:db8:1:3::1" {
		t.Fatalf("a visit from the capped /64 and one from the next wrote %+v, want only the next's", got)
	}
	x.hd.writeVisitSummaries()
	got := x.taken()
	if len(got) != 1 {
		t.Fatalf("the summary pass wrote %+v", got)
	}
	if d := counted(t, got[0]); d.Visits != 1 || d.Address != "2001:db8:1:2::/64" || got[0].Address != "2001:db8:1:2:ffff::1" {
		t.Errorf("the summary %+v of %+v", d, got[0])
	}
}

func TestTheVisitCapLeavesEveryOtherEntryAlone(t *testing.T) {
	t.Parallel()
	x := newCapFix(t)
	x.visits("192.0.2.1:1", 0, auditVisitCap+1)
	x.taken()

	// An account's reads from the capped address.
	alice := reader{Kind: auditlog.KindUser, Name: "alice", Via: auditlog.ViaToken}
	for n := range 1000 {
		x.visit("192.0.2.1:1", 10_000+n, auditlog.ActFileDownloaded, x.v, alice)
	}
	if got := x.taken(); len(got) != 1000 {
		t.Errorf("an account's 1000 reads wrote %d entries, want 1000", len(got))
	}
	// A visitor's password typed right, and a refusal.
	r := httptest.NewRequest("GET", "/share/x", nil)
	r.RemoteAddr = "192.0.2.1:1"
	x.hd.auditGuess(r, x.v, auditlog.ViaLink, true, true)
	x.hd.auditGuess(r, x.v, auditlog.ViaLink, false, true)
	got := x.taken()
	if len(got) != 2 || got[0].Action != auditlog.ActPasswordPassed || got[1].Action != auditlog.ActPasswordWrong {
		t.Errorf("a password passed and a wrong one from the capped address wrote %+v", got)
	}
	// Each read action of a visitor is capped.
	for i, action := range []string{auditlog.ActShareOpened, auditlog.ActFileDownloaded, auditlog.ActZipDownloaded, auditlog.ActLiveRelayed} {
		x.visit("192.0.2.1:1", 20_000+i, action, x.v, reader{Kind: auditlog.KindVisitor, Via: auditlog.ViaFileLink})
	}
	if got := x.taken(); len(got) != 0 {
		t.Errorf("a visitor's reads past the cap wrote %+v", got)
	}
	x.hd.writeVisitSummaries()
	got = x.taken()
	if len(got) != 1 {
		t.Fatalf("the summary pass wrote %+v", got)
	}
	d := counted(t, got[0])
	if d.Visits != 5 || len(d.Actions) != 5 || d.Actions[auditlog.ActFileViewed] != 1 || d.Actions[auditlog.ActLiveRelayed] != 1 {
		t.Errorf("the summary %+v", d)
	}
	if got[0].Via != "" {
		t.Errorf("visits by a link and a file link summed as via %q, want none", got[0].Via)
	}
}

func TestTheVisitSummaryNamesTwentySharesAndCountsTheRest(t *testing.T) {
	t.Parallel()
	x := newCapFix(t)
	x.visits("192.0.2.1:1", 0, auditVisitCap)
	x.taken()
	for s := range 25 {
		v := shareView{Share: metadb.Share{ID: fmt.Sprintf("AbCdEfGhIjKl%04d", s), Name: "S" + strconv.Itoa(s)}}
		for n := range 2 {
			x.visit("192.0.2.1:1", 1000+s*10+n, auditlog.ActShareOpened, v, linkVisitor)
		}
	}
	x.hd.writeVisitSummaries()
	got := x.taken()
	if len(got) != 1 {
		t.Fatalf("the summary pass wrote %+v", got)
	}
	d := counted(t, got[0])
	if d.Visits != 50 || len(d.Shares) != auditlog.VisitsCountedSharesMax || d.Unlisted != 10 || d.Shares[0] != "AbCdEfGhIjKl0000" {
		t.Errorf("the summary %+v, want 50 visits, %d shares and 10 unlisted", d, auditlog.VisitsCountedSharesMax)
	}
	if got[0].ShareID != "" || got[0].ShareName != "" {
		t.Errorf("a summary of many shares names %q (%q)", got[0].ShareID, got[0].ShareName)
	}
}

func TestTheVisitCapHoldsABoundedNumberOfAddresses(t *testing.T) {
	t.Parallel()
	x := newCapFix(t)
	addr := func(i int) string {
		return "10." + strconv.Itoa(i>>16) + "." + strconv.Itoa(i>>8&255) + "." + strconv.Itoa(i&255) + ":1"
	}
	// The oldest address is over its cap with visits counted.
	x.visits(addr(0), 0, auditVisitCap+3)
	x.taken()
	for i := 1; i < auditVisitCapAddresses; i++ {
		x.visit(addr(i), 0, auditlog.ActFileViewed, x.v, linkVisitor)
	}
	if n := x.hd.auditVisitCap.len(); n != auditVisitCapAddresses {
		t.Fatalf("the cap holds %d addresses, want %d", n, auditVisitCapAddresses)
	}
	if got := x.taken(); len(got) != auditVisitCapAddresses-1 {
		t.Fatalf("one visit from each other address wrote %d entries", len(got))
	}
	// A new address drops the oldest, whose count is written at once.
	x.visit(addr(auditVisitCapAddresses), 0, auditlog.ActFileViewed, x.v, linkVisitor)
	if n := x.hd.auditVisitCap.len(); n != auditVisitCapAddresses {
		t.Errorf("the cap holds %d addresses, want %d", n, auditVisitCapAddresses)
	}
	got := x.taken()
	if len(got) != 2 || got[0].Address != "10.0.0.0" || counted(t, got[0]).Visits != 3 || got[1].Action != auditlog.ActFileViewed {
		t.Fatalf("a new address in a full cap wrote %+v, want the dropped address's summary and its own entry", got)
	}
	// The dropped address starts again at zero.
	x.visit(addr(0), 9999, auditlog.ActFileViewed, x.v, linkVisitor)
	if got := x.taken(); len(got) != 1 || got[0].Action != auditlog.ActFileViewed {
		t.Errorf("the dropped address's next visit wrote %+v, want its entry", got)
	}
}

func TestTheVisitCountIsWrittenBeforeTheLogTurnsOffAndAtDrain(t *testing.T) {
	t.Parallel()
	x := newCapFix(t)
	x.visits("192.0.2.1:1", 0, auditVisitCap+4)
	x.taken()
	if err := x.hd.moveAuditLog(false, x.hd.auditEntryBy(auditlog.KindOperator, auditlog.ActAuditOff, auditWhat{})); err != nil {
		t.Fatal(err)
	}
	if got := x.taken(); len(got) != 1 || counted(t, got[0]).Visits != 4 {
		t.Fatalf("turning the log off wrote %+v, want the summary of 4 visits", got)
	}
	if n := x.hd.auditVisitCap.len(); n != 0 {
		t.Errorf("the cap holds %d addresses with the log off, want none", n)
	}
	x.visits("192.0.2.1:1", 0, 5)
	if got := x.taken(); len(got) != 0 || x.hd.auditVisitCap.len() != 0 {
		t.Errorf("with the log off visits wrote %+v and left %d addresses", got, x.hd.auditVisitCap.len())
	}

	// On again: the count starts at zero, and the drain writes what it holds.
	if err := x.log.TurnOn(x.hd.auditEntryBy(auditlog.KindOperator, auditlog.ActAuditOn, auditWhat{})); err != nil {
		t.Fatal(err)
	}
	x.clock.add(2 * time.Hour)
	x.visits("192.0.2.1:1", 0, auditVisitCap+2)
	if got := x.taken(); len(got) != auditVisitCap {
		t.Fatalf("after turning on again, %d visits wrote %d entries", auditVisitCap+2, len(got))
	}
	x.hd.drainVisitCap()
	if got := x.taken(); len(got) != 1 || counted(t, got[0]).Visits != 2 {
		t.Fatalf("the drain wrote %+v, want the summary of 2 visits", got)
	}
	// After the drain a visit past the cap writes its own entry, since no
	// summary pass is left to count it.
	x.visits("192.0.2.1:1", 3000, 3002)
	if got := x.taken(); len(got) != 2 {
		t.Errorf("visits after the drain wrote %d entries, want 2", len(got))
	}
}
