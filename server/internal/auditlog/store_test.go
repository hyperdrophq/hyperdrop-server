package auditlog

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"hyperdrop/server/internal/shareid"
)

func openTemp(t *testing.T) (*Store, string) {
	t.Helper()
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s, dir
}

func appendAll(t *testing.T, s *Store, batch []Entry) []Entry {
	t.Helper()
	if err := s.Append(batch); err != nil {
		t.Fatal(err)
	}
	return batch
}

func seqs(es []Entry) []int64 {
	out := make([]int64, len(es))
	for i, e := range es {
		out[i] = e.Seq
	}
	return out
}

func TestAppendAndQuery(t *testing.T) {
	s, _ := openTemp(t)
	base := time.Unix(1_800_000_000, 0).UTC()
	b1 := appendAll(t, s, []Entry{
		{At: base, ActorKind: KindUser, Actor: "alice", Address: "192.0.2.1", Agent: "a\x00gent", Via: ViaToken, Action: ActSignIn, Detail: SignedIn{Method: "password", Device: "MacBook"}},
		{At: base.Add(time.Second), ActorKind: KindVisitor, Address: "192.0.2.9", Action: ActSignInRefused, Result: "no-access", Detail: Refused{Code: "no-access", Reason: "not-picked"}},
	})
	b2 := appendAll(t, s, []Entry{
		{At: base.Add(2 * time.Second), ActorKind: KindUser, Actor: "alice", Action: ActGrantAdded, ShareID: "s1", ShareName: "Q3", Target: "bob", Detail: &GrantChanged{Kind: "group", Level: "edit", Others: true}},
	})
	b3 := appendAll(t, s, []Entry{
		{At: base.Add(3 * time.Second), ActorKind: KindVisitor, Visitor: "0123456789abcdef", Via: ViaLink, Action: ActFileDownloaded, ShareID: "s1", ShareName: "Q3", FilePath: "a/b.pdf", FileSlug: "slug"},
		{At: base.Add(4 * time.Second), ActorKind: KindSystem, Action: ActAuditGap, Detail: Gap{Dropped: 3, From: base, To: base.Add(time.Minute), Why: "queue full"}},
		{At: base.Add(5 * time.Second), ActorKind: KindUser, Actor: "carol", Action: ActUserCreated, Target: "dave"},
	})
	all := slices.Concat(b1, b2, b3)
	for i := 1; i < len(all); i++ {
		if all[i].Seq <= all[i-1].Seq {
			t.Fatalf("seq does not increase across batches: %v", seqs(all))
		}
	}

	var got []Entry
	before := int64(0)
	for pages := 0; ; pages++ {
		if pages > 10 {
			t.Fatal("paging does not end")
		}
		page, next, err := s.Query(Filter{Limit: 2, Before: before})
		if err != nil {
			t.Fatal(err)
		}
		if len(page) > 2 {
			t.Fatalf("a page of %d with limit 2", len(page))
		}
		got = append(got, page...)
		if next == 0 {
			break
		}
		before = next
	}
	want := slices.Clone(seqs(all))
	slices.Reverse(want)
	if !slices.Equal(seqs(got), want) {
		t.Fatalf("paged seqs %v, want %v", seqs(got), want)
	}

	bySeq := map[int64]Entry{}
	for _, e := range got {
		bySeq[e.Seq] = e
	}
	first := bySeq[b1[0].Seq]
	if first.Result != "ok" {
		t.Errorf("an empty result read back %q", first.Result)
	}
	if first.Agent != "agent" {
		t.Errorf("the agent was stored uncleaned: %q", first.Agent)
	}
	if !first.At.Equal(base) || first.Actor != "alice" || first.Address != "192.0.2.1" || first.Via != ViaToken || first.ActorKind != KindUser {
		t.Errorf("fields did not read back: %+v", first)
	}
	if bySeq[b1[1].Seq].Result != "no-access" {
		t.Errorf("a refusal's result read back %q", bySeq[b1[1].Seq].Result)
	}
	if bySeq[b3[2].Seq].Detail != nil {
		t.Errorf("an entry without detail read back %#v", bySeq[b3[2].Seq].Detail)
	}
	dl := bySeq[b3[0].Seq]
	if dl.Visitor != "0123456789abcdef" || dl.FilePath != "a/b.pdf" || dl.FileSlug != "slug" || dl.ShareID != "s1" || dl.ShareName != "Q3" {
		t.Errorf("the access entry did not read back: %+v", dl)
	}
	if bySeq[b3[2].Seq].Target != "dave" {
		t.Error("target did not read back")
	}

	for _, c := range []struct {
		seq  int64
		want string
	}{
		{b1[0].Seq, `{"method":"password","device":"MacBook"}`},
		{b1[1].Seq, `{"code":"no-access","reason":"not-picked"}`},
		{b2[0].Seq, `{"kind":"group","level":"edit","others":true}`},
		{b3[1].Seq, `{"dropped":3,"from":"2027-01-15T08:00:00Z","to":"2027-01-15T08:01:00Z","why":"queue full"}`},
	} {
		b, err := json.Marshal(bySeq[c.seq].Detail)
		if err != nil {
			t.Fatal(err)
		}
		if string(b) != c.want {
			t.Errorf("seq %d detail %s, want %s", c.seq, b, c.want)
		}
	}
	if r, ok := bySeq[b1[1].Seq].Detail.(Refused); !ok || r.Reason != "not-picked" {
		t.Errorf("Refused did not read back as Refused: %#v", bySeq[b1[1].Seq].Detail)
	}
	if g, ok := bySeq[b2[0].Seq].Detail.(GrantChanged); !ok || g.Kind != "group" {
		t.Errorf("GrantChanged did not read back as GrantChanged: %#v", bySeq[b2[0].Seq].Detail)
	}
}

func TestEveryDetailReadsBack(t *testing.T) {
	s, _ := openTemp(t)
	at := time.Unix(1_800_000_000, 0).UTC()
	details := []Detail{
		SignedIn{Method: "invite", Device: "d"},
		Refused{Code: "c", Reason: "suspended"},
		SettingChanged{Field: "f", Old: "1", New: "2"},
		FieldChanged{Field: "quota", Old: "1", New: "2"},
		GrantChanged{Kind: "person", Level: "view"},
		ShareMade{Kind: "files", Links: true},
		Zipped{Files: 7},
		Uploaded{Name: "a.txt", Bytes: 1 << 40},
		MemberChange{By: "recheck"},
		GroupSynced{Added: 1, Removed: 2, Names: []string{"x", "y"}},
		SignedOut{N: 4},
		Messaged{N: 5},
		Exported{Format: "csv", Filters: []string{"actor", "kind", "from", "outside"}, Kind: "access", From: at},
		Gap{Dropped: 1, From: at, To: at.Add(time.Hour), Why: "w"},
		Retention{Days: 90},
		VisitsCounted{Visits: 400, From: at, To: at.Add(time.Minute), Address: "2001:db8:1:2::/64",
			Actions: map[string]int{ActFileViewed: 399, ActShareOpened: 1}, Shares: map[string]int{idQ3: 397}, Unlisted: 3, UnlistedShares: 2},
	}
	batch := make([]Entry, len(details))
	for i, d := range details {
		batch[i] = Entry{At: at, ActorKind: KindSystem, Action: ActSettingChanged, Detail: d}
	}
	appendAll(t, s, batch)
	got, _, err := s.Query(Filter{Limit: 500})
	if err != nil {
		t.Fatal(err)
	}
	slices.Reverse(got)
	for i, d := range details {
		if !equalJSON(t, got[i].Detail, d) {
			t.Errorf("%T read back as %#v", d, got[i].Detail)
		}
	}
}

func equalJSON(t *testing.T, a, b any) bool {
	t.Helper()
	x, err := json.Marshal(a)
	if err != nil {
		t.Fatal(err)
	}
	y, err := json.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	return string(x) == string(y)
}

func TestGroupSyncedKeepsFiftyNames(t *testing.T) {
	s, _ := openTemp(t)
	names := make([]string, 80)
	for i := range names {
		names[i] = "g" + strings.Repeat("x", i%3)
	}
	appendAll(t, s, []Entry{{ActorKind: KindDirectory, Action: ActGroupSynced, Detail: GroupSynced{Added: 80, Names: names}}})
	got, _, err := s.Query(Filter{Limit: 1})
	if err != nil {
		t.Fatal(err)
	}
	if g := got[0].Detail.(GroupSynced); len(g.Names) != GroupSyncedNamesMax || g.Added != 80 {
		t.Errorf("kept %d names, added %d", len(g.Names), g.Added)
	}
	if got[0].At.IsZero() {
		t.Error("an entry without a time was not stamped")
	}
}

func TestVisitsCountedKeepsItsBoundOfShares(t *testing.T) {
	s, _ := openTemp(t)
	shares := map[string]int{}
	for i := range VisitsCountedSharesMax + 10 {
		shares[fmt.Sprintf("Rk3mK2pR9v%06d", i)] = 2
	}
	appendAll(t, s, []Entry{{ActorKind: KindVisitor, Action: ActVisitsCounted,
		Detail: VisitsCounted{Visits: 2*(VisitsCountedSharesMax+10) + 1, Shares: shares, Unlisted: 1, UnlistedShares: 1}}})
	got, _, err := s.Query(Filter{Limit: 1})
	if err != nil {
		t.Fatal(err)
	}
	v := got[0].Detail.(VisitsCounted)
	if len(v.Shares) != VisitsCountedSharesMax || v.Unlisted != 21 || v.UnlistedShares != 11 {
		t.Errorf("kept %d shares, %d unlisted reads of %d shares", len(v.Shares), v.Unlisted, v.UnlistedShares)
	}
	if _, ok := v.Shares["Rk3mK2pR9v000000"]; !ok {
		t.Error("the bound kept other than the first ids")
	}
}

// Share ids in the shape shareid mints. idMimic's share is named after
// idQ3, and idNamed is in id shape but names no share's id.
const (
	idQ3      = "Rk3mK2pR9vABCDEF"
	idPrivate = "Hq7tW4xZ2nBCDEFG"
	idDone    = "Mv5sN8yP3jCDEFGH"
	idHundred = "Tz9uX6wQ4kDEFGHJ"
	idMimic   = "Wb2cY7vR5mEFGHJK"
	idNamed   = "Pd4eZ8tS6nFGHJKL"
)

func TestFilters(t *testing.T) {
	s, _ := openTemp(t)
	base := time.Unix(1_800_000_000, 0).UTC()
	at := func(m int) time.Time { return base.Add(time.Duration(m) * time.Minute) }
	es := appendAll(t, s, []Entry{
		/*0*/ {At: at(0), ActorKind: KindUser, Actor: "alice", Address: "192.0.2.1", Action: ActShareCreated, ShareID: idQ3, ShareName: "Q3 Report.pdf share", Detail: ShareMade{Kind: "files", Links: true}},
		/*1*/ {At: at(1), ActorKind: KindUser, Actor: "alice", Address: "192.0.2.1", Action: ActShareCreated, ShareID: idPrivate, ShareName: "Private", Detail: ShareMade{Kind: "files"}},
		/*2*/ {At: at(2), ActorKind: KindUser, Actor: "bob", Address: "192.0.2.2", Action: ActLinksOn, ShareID: idPrivate, ShareName: "Private"},
		/*3*/ {At: at(3), ActorKind: KindUser, Actor: "bob", Address: "192.0.2.2", Action: ActFileLinkMinted, ShareID: idPrivate, ShareName: "Private"},
		/*4*/ {At: at(4), ActorKind: KindVisitor, Address: "198.51.100.7", Action: ActFileViewed, ShareID: idQ3, ShareName: "Q3 Report.pdf share"},
		/*5*/ {At: at(5), ActorKind: KindUser, Actor: "carol", Address: "192.0.2.3", Via: ViaGrant, Action: ActFileDownloaded, ShareID: idQ3, ShareName: "Q3 Report.pdf share"},
		/*6*/ {At: at(6), ActorKind: KindUser, Actor: "alice", Address: "192.0.2.1", Action: ActSignIn},
		/*7*/ {At: at(7), ActorKind: KindUser, Actor: "alice", Address: "192.0.2.1", Action: ActLinksOff, ShareID: idDone, ShareName: "100%_done"},
		/*8*/ {At: at(8), ActorKind: KindVisitor, Address: "198.51.100.7", Action: ActPasswordWrong, Result: "wrong-password", ShareID: idDone, ShareName: "100%_done"},
		/*9*/ {At: at(9), ActorKind: KindUser, Actor: "dave", Action: ActUserEdited, Target: idQ3},
		/*10*/ {At: at(10), ActorKind: KindVisitor, Address: "198.51.100.8", Action: ActShareOpened, ShareID: idHundred, ShareName: "100 done"},
		/*11*/ {At: at(11), ActorKind: KindUser, Actor: "erin", Action: ActShareRenamed, ShareID: idMimic, ShareName: idQ3 + " " + idNamed},
	})
	idx := func(got []Entry) []int {
		var out []int
		for _, g := range got {
			for i, e := range es {
				if e.Seq == g.Seq {
					out = append(out, i)
				}
			}
		}
		slices.Sort(out)
		return out
	}
	for _, c := range []struct {
		name string
		f    Filter
		want []int
	}{
		{"none", Filter{}, []int{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11}},
		{"actor", Filter{Actor: "alice"}, []int{0, 1, 6, 7}},
		{"actor is exact", Filter{Actor: "ali"}, nil},
		{"address", Filter{Address: "198.51.100.7"}, []int{4, 8}},
		{"action", Filter{Action: ActShareCreated}, []int{0, 1}},
		{"group access", Filter{Group: "access"}, []int{4, 5, 8, 10}},
		{"group security", Filter{Group: "security"}, []int{6}},
		{"group share", Filter{Group: "share"}, []int{0, 1, 2, 3, 7, 11}},
		{"group admin", Filter{Group: "admin"}, []int{9}},
		{"group unknown", Filter{Group: "nope"}, nil},
		{"from", Filter{From: at(8)}, []int{8, 9, 10, 11}},
		{"to", Filter{To: at(2)}, []int{0, 1}},
		{"from and to", Filter{From: at(3), To: at(5)}, []int{3, 4}},
		{"after", Filter{After: es[7].Seq}, []int{8, 9, 10, 11}},
		{"after and before", Filter{After: es[2].Seq, Before: es[5].Seq}, []int{3, 4}},
		{"actor and action", Filter{Actor: "alice", Action: ActShareCreated}, []int{0, 1}},
		{"actor and group", Filter{Actor: "alice", Group: "share"}, []int{0, 1, 7}},
		{"address and from", Filter{Address: "192.0.2.1", From: at(5)}, []int{6, 7}},
		{"share by id", Filter{Share: idPrivate}, []int{1, 2, 3}},
		{"share id is exact", Filter{Share: idPrivate[:shareid.IDLen-1]}, nil},
		{"an id that names no share matches names", Filter{Share: idNamed}, []int{11}},
		{"a name equal to another share's id is not that share", Filter{Share: idQ3}, []int{0, 4, 5}},
		{"share by name part", Filter{Share: "report"}, []int{0, 4, 5}},
		{"percent is literal", Filter{Share: "100%"}, []int{7, 8}},
		{"underscore is literal", Filter{Share: "%_d"}, []int{7, 8}},
		{"backslash is literal", Filter{Share: `\`}, nil},
		{"share and actor", Filter{Share: "report", Actor: "carol"}, []int{5}},
		{"outside", Filter{Outside: true}, []int{0, 2, 3, 4, 8, 10}},
		{"outside and address", Filter{Outside: true, Address: "198.51.100.7"}, []int{4, 8}},
	} {
		t.Run(c.name, func(t *testing.T) {
			got, next, err := s.Query(c.f)
			if err != nil {
				t.Fatal(err)
			}
			if next != 0 {
				t.Errorf("nextBefore %d with everything on one page", next)
			}
			if g := idx(got); !slices.Equal(g, c.want) {
				t.Errorf("got %v, want %v", g, c.want)
			}
			for i := 1; i < len(got); i++ {
				if got[i].Seq >= got[i-1].Seq {
					t.Fatal("not newest first")
				}
			}
		})
	}
}

func FuzzShareFilter(f *testing.F) {
	for _, s := range [][2]string{{"Q3 Report.pdf share", "report"}, {"100%_done", "%_"}, {`a\b`, `\`}, {"x", ""}, {"Ünïcode", "nïc"}, {"0", "\x00"}, {"ab", "a\x00"}} {
		f.Add(s[0], s[1])
	}
	dir := f.TempDir()
	s, err := Open(dir)
	if err != nil {
		f.Fatal(err)
	}
	defer s.Close()
	f.Fuzz(func(t *testing.T, name, part string) {
		// Names and filters arrive as JSON text, so both are valid UTF-8,
		// and instr compares whole characters.
		if !utf8.ValidString(name) || !utf8.ValidString(part) {
			t.Skip()
		}
		batch := []Entry{{ActorKind: KindUser, Action: ActShareOpened, ShareID: idQ3, ShareName: name}}
		if err := s.Append(batch); err != nil {
			t.Fatal(err)
		}
		seq := batch[0].Seq
		got, _, err := s.Query(Filter{Share: part, After: seq - 1, Limit: 1})
		if err != nil {
			t.Fatal(err)
		}
		found := len(got) == 1 && got[0].Seq == seq
		if found && got[0].ShareName != name {
			t.Fatalf("name %q read back %q", name, got[0].ShareName)
		}
		// The share's id finds it by id. Any other part of the name always
		// finds it, and a part that is not in the name only by case.
		want := part == idQ3 || strings.Contains(name, part)
		if want && !found {
			t.Fatalf("%q is in %q but was not found", part, name)
		}
		if part != idQ3 && found && !want && !strings.Contains(strings.ToLower(name), strings.ToLower(part)) && !strings.EqualFold(name, part) {
			t.Fatalf("%q is not in %q but was found", part, name)
		}
	})
}

func TestPrune(t *testing.T) {
	s, _ := openTemp(t)
	base := time.Unix(1_800_000_000, 0).UTC()
	var batch []Entry
	for i := range 10 {
		batch = append(batch, Entry{At: base.Add(time.Duration(i) * time.Hour), ActorKind: KindSystem, Action: ActSignIn})
	}
	appendAll(t, s, batch)
	n, bytes, err := s.Stats()
	if err != nil || n != 10 || bytes <= 0 {
		t.Fatalf("stats %d %d %v", n, bytes, err)
	}
	cut := base.Add(6 * time.Hour) // entries 0..5 are older
	if d, err := s.Prune(cut, 4); err != nil || d != 4 {
		t.Fatalf("first prune deleted %d, %v", d, err)
	}
	if n, _, _ := s.Stats(); n != 6 {
		t.Fatalf("stats after the first prune: %d", n)
	}
	if d, err := s.Prune(cut, 4); err != nil || d != 2 {
		t.Fatalf("second prune deleted %d, %v", d, err)
	}
	if d, err := s.Prune(cut, 4); err != nil || d != 0 {
		t.Fatalf("third prune deleted %d, %v", d, err)
	}
	got, _, err := s.Query(Filter{})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(seqs(got), []int64{batch[9].Seq, batch[8].Seq, batch[7].Seq, batch[6].Seq}) {
		t.Fatalf("kept %v", seqs(got))
	}
	if n, _, _ := s.Stats(); n != 4 {
		t.Fatalf("stats after pruning: %d", n)
	}
	if _, err := s.Prune(cut, 0); err == nil {
		t.Error("a prune of no batch was accepted")
	}
	// A pruned seq is never handed out again.
	next := appendAll(t, s, []Entry{{ActorKind: KindSystem, Action: ActSignIn}})
	if next[0].Seq <= batch[9].Seq {
		t.Errorf("seq %d reused", next[0].Seq)
	}
}

func TestState(t *testing.T) {
	s, dir := openTemp(t)
	if v, err := s.State("heartbeat"); err != nil || v != "" {
		t.Fatalf("an absent key answered %q, %v", v, err)
	}
	if err := s.SetState("heartbeat", "1"); err != nil {
		t.Fatal(err)
	}
	if err := s.SetState("heartbeat", "2"); err != nil {
		t.Fatal(err)
	}
	if v, _ := s.State("heartbeat"); v != "2" {
		t.Fatalf("read %q", v)
	}
	s.Close()
	s2, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()
	if v, _ := s2.State("heartbeat"); v != "2" {
		t.Fatalf("after reopening read %q", v)
	}
}

func TestASchemaFromANewerServerIsRefused(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.w.Exec(`PRAGMA user_version = 99`); err != nil {
		t.Fatal(err)
	}
	s.Close()
	if _, err := Open(dir); err == nil {
		t.Fatal("a file at stamp 99 was opened")
	}
	if _, err := OpenExisting(dir); err == nil {
		t.Fatal("a file at stamp 99 was opened as existing")
	}
}

func TestAFileThatIsNotOursIsRefused(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, FileName)
	if err := os.WriteFile(path, []byte(strings.Repeat("not a database ", 100)), 0o600); err != nil {
		t.Fatal(err)
	}
	if s, err := Open(dir); err == nil {
		s.Close()
		t.Fatal("a file that is not a database was opened")
	}
}

func TestADetailThisBuildDoesNotKnowReadsBackAsItsJSON(t *testing.T) {
	s, _ := openTemp(t)
	if _, err := s.w.Exec(`INSERT INTO events (at, actor_kind, actor, address, agent, visitor, via, action, result,
		share_id, share_name, file_path, file_slug, target, detail_kind, detail, outside)
		VALUES (1, 'system', '', '', '', '', '', 'future-act', 'ok', '', '', '', '', '', 'future', '{"x":1}', 0),
		       (2, 'system', '', '', '', '', '', 'sign-in', 'ok', '', '', '', '', '', 'signed-in', 'not json', 0)`); err != nil {
		t.Fatal(err)
	}
	got, _, err := s.Query(Filter{})
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := json.Marshal(got[1].Detail); string(b) != `{"x":1}` {
		t.Errorf("an unknown detail read back %s", b)
	}
	if b, _ := json.Marshal(got[0].Detail); string(b) != `null` {
		t.Errorf("a detail that is not JSON read back %s", b)
	}
	// A detail read back is appended as none: Unknown is not one of the
	// structs an entry is written with.
	batch := []Entry{{ActorKind: KindSystem, Action: ActSignIn, Detail: got[1].Detail}, {ActorKind: KindSystem, Action: ActSignIn, Detail: (*Refused)(nil)}}
	appendAll(t, s, batch)
	again, _, err := s.Query(Filter{After: got[0].Seq})
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range again {
		if e.Detail != nil {
			t.Errorf("seq %d read back detail %#v", e.Seq, e.Detail)
		}
	}
}

func TestTimesOutsideTheNanosecondRange(t *testing.T) {
	s, _ := openTemp(t)
	base := time.Unix(1_800_000_000, 0).UTC()
	appendAll(t, s, []Entry{
		{At: base, ActorKind: KindSystem, Action: ActSignIn},
		{At: base.Add(time.Hour), ActorKind: KindSystem, Action: ActSignIn},
	})
	early := time.Date(1500, 1, 1, 0, 0, 0, 0, time.UTC)
	late := time.Date(2300, 1, 1, 0, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		name string
		f    Filter
		want int
	}{
		{"from 1500", Filter{From: early}, 2},
		{"to 2300", Filter{To: late}, 2},
		{"from 1500 to 2300", Filter{From: early, To: late}, 2},
		{"from 2300", Filter{From: late}, 0},
		{"to 1500", Filter{To: early}, 0},
	} {
		got, _, err := s.Query(c.f)
		if err != nil {
			t.Fatal(err)
		}
		if len(got) != c.want {
			t.Errorf("%s: %d entries, want %d", c.name, len(got), c.want)
		}
	}
	if d, err := s.Prune(early, 10); err != nil || d != 0 {
		t.Fatalf("a prune before 1500 deleted %d, %v", d, err)
	}
	if d, err := s.Prune(late, 10); err != nil || d != 2 {
		t.Fatalf("a prune before 2300 deleted %d, %v", d, err)
	}
	// An entry stamped past 2262 is kept at the last time the column holds,
	// after every entry stamped earlier.
	appendAll(t, s, []Entry{{At: late, ActorKind: KindSystem, Action: ActSignIn}, {At: base, ActorKind: KindSystem, Action: ActSignIn}})
	got, _, err := s.Query(Filter{From: base.Add(time.Minute)})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].At.Year() != 2262 {
		t.Fatalf("an entry from 2300 read back as %v", got)
	}
}

// The count row moves with every append and prune, in the same transaction.
func TestTheCountRowFollowsAppendAndPrune(t *testing.T) {
	s, _ := openTemp(t)
	if n, known, err := s.Count(); err != nil || !known || n != 0 {
		t.Fatalf("a new file's count = %d, %v, %v", n, known, err)
	}
	base := time.Unix(1_800_000_000, 0).UTC()
	var batch []Entry
	for i := range 10 {
		batch = append(batch, Entry{At: base.Add(time.Duration(i) * time.Hour), ActorKind: KindSystem, Action: ActSignIn})
	}
	appendAll(t, s, batch)
	if n, _, _ := s.Count(); n != 10 {
		t.Fatalf("after ten appends: %d", n)
	}
	if d, err := s.Prune(base.Add(6*time.Hour), 4); err != nil || d != 4 {
		t.Fatalf("prune %d %v", d, err)
	}
	if n, _, _ := s.Count(); n != 6 {
		t.Fatalf("after pruning four: %d", n)
	}
}
