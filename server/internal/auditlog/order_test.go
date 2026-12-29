package auditlog

import (
	"context"
	"fmt"
	"math"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
	"time"
)

// planOf is the EXPLAIN QUERY PLAN of one statement, a line per step.
func planOf(t *testing.T, s *Store, query string, args ...any) string {
	t.Helper()
	rows, err := s.r.Query("EXPLAIN QUERY PLAN "+query, args...)
	if err != nil {
		t.Fatalf("explain %s: %v", query, err)
	}
	defer rows.Close()
	var lines []string
	for rows.Next() {
		var id, parent, unused int
		var detail string
		if err := rows.Scan(&id, &parent, &unused, &detail); err != nil {
			t.Fatal(err)
		}
		lines = append(lines, detail)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return strings.Join(lines, "\n")
}

// readPlan is the plan of the statement read runs for f.
func readPlan(t *testing.T, s *Store, f Filter) string {
	t.Helper()
	tx, err := s.r.Begin()
	if err != nil {
		t.Fatal(err)
	}
	sc, err := f.scopeOf(context.Background(), tx)
	if err != nil {
		t.Fatal(err)
	}
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	clause, args, _ := f.where(sc)
	return planOf(t, s, `SELECT seq, at, actor, share_name FROM events`+clause+` ORDER BY seq DESC LIMIT ?`, append(args, 501)...)
}

func order(t *testing.T, s *Store) (timeOrder, bool) {
	t.Helper()
	tx, err := s.r.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	o, covered, err := coveringOrder(tx)
	if err != nil {
		t.Fatal(err)
	}
	return o, covered
}

// rawAppend inserts an entry timed at as a build that keeps no order record
// does: the row and nothing else.
func rawAppend(t *testing.T, s *Store, at time.Time) {
	t.Helper()
	if _, err := s.w.Exec(`INSERT INTO events (at, actor_kind, actor, address, agent, visitor, via, action, result,
		share_id, share_name, file_path, file_slug, target, detail_kind, detail, outside)
		VALUES (?, 'user', 'old', '', '', '', '', ?, 'ok', '', '', '', '', '', '', '', 0)`, nanos(at), ActSignIn); err != nil {
		t.Fatal(err)
	}
}

// inside answers the seqs of the entries all timed from From and before To,
// newest first, as a read of every entry finds them.
func inside(all []Entry, from, to time.Time) []int64 {
	var out []int64
	for _, e := range all {
		if (from.IsZero() || !e.At.Before(from)) && (to.IsZero() || e.At.Before(to)) {
			out = append(out, e.Seq)
		}
	}
	slices.Sort(out)
	slices.Reverse(out)
	return out
}

func queryAll(t *testing.T, s *Store, f Filter) []int64 {
	t.Helper()
	var out []int64
	for {
		page, next, err := s.Query(f)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, seqs(page)...)
		if next == 0 {
			return out
		}
		f.Before = next
	}
}

func TestANewFileHoldsItsOrderRecordAndEveryAppendMovesIt(t *testing.T) {
	s, _ := openTemp(t)
	if s.SettleOwed() {
		t.Fatal("a new file owes a settle")
	}
	if o, covered := order(t, s); !covered || o != (timeOrder{maxAt: math.MinInt64}) {
		t.Fatalf("a new file's record = %+v, covered %v", o, covered)
	}
	base := time.Unix(1_800_000_000, 0).UTC()
	es := appendAll(t, s, []Entry{{At: base, Action: ActSignIn}, {At: base.Add(time.Minute), Action: ActSignIn}})
	if o, covered := order(t, s); !covered || o != (timeOrder{seq: es[1].Seq, maxAt: nanos(base.Add(time.Minute))}) {
		t.Fatalf("after two entries in order the record = %+v, covered %v", o, covered)
	}
	// An entry timed 40 s before one already written is the slack.
	es = appendAll(t, s, []Entry{{At: base.Add(20 * time.Second), Action: ActSignIn}})
	want := timeOrder{seq: es[0].Seq, maxAt: nanos(base.Add(time.Minute)), slack: int64(40 * time.Second)}
	if o, covered := order(t, s); !covered || o != want {
		t.Fatalf("after an entry out of order the record = %+v, covered %v; want %+v", o, covered, want)
	}
	// A smaller step back leaves the slack, and a write of state alone the record.
	appendAll(t, s, []Entry{{At: base.Add(50 * time.Second), Action: ActSignIn}})
	if o, _ := order(t, s); o.slack != int64(40*time.Second) {
		t.Fatalf("the slack = %d after a smaller step back", o.slack)
	}
	before, _ := order(t, s)
	if err := s.appendState(nil, map[string]string{"k": "v"}); err != nil {
		t.Fatal(err)
	}
	if o, covered := order(t, s); !covered || o != before {
		t.Fatalf("a write of state alone moved the record to %+v", o)
	}
	if s.SettleOwed() {
		t.Fatal("a file this build alone wrote owes a settle")
	}
}

// The seq bounds a read takes from From and To never cost it an entry: with
// times in order, a little out of order and far out of order, before and
// after a prune, every window answers what a read of every entry finds.
func TestADateWindowAnswersWhatAReadOfEveryEntryFinds(t *testing.T) {
	base := time.Unix(1_800_000_000, 0).UTC()
	for _, c := range []struct {
		name   string
		jitter time.Duration // how far an entry's time may fall behind its place
	}{{"in order", 0}, {"a little out of order", 3 * time.Second}, {"far out of order", 2 * time.Hour}} {
		t.Run(c.name, func(t *testing.T) {
			s, _ := openTemp(t)
			rng := rand.New(rand.NewPCG(7, uint64(c.jitter)))
			var all []Entry
			for i := 0; i < 1300; {
				batch := make([]Entry, 1+rng.IntN(40))
				for j := range batch {
					at := base.Add(time.Duration(i) * time.Second)
					if c.jitter > 0 {
						at = at.Add(-time.Duration(rng.Int64N(int64(c.jitter))))
					}
					if rng.IntN(9) == 0 && i > 0 {
						at = all[len(all)-1].At // equal times
					}
					batch[j] = Entry{At: at, ActorKind: KindUser, Actor: fmt.Sprintf("u%d", i%3), Action: ActSignIn}
					all = append(all, batch[j])
					i++
				}
				got := appendAll(t, s, batch)
				copy(all[len(all)-len(got):], got)
			}
			if o, covered := order(t, s); !covered || (c.jitter == 0) != (o.slack == 0) {
				t.Fatalf("the record = %+v, covered %v", o, covered)
			}
			check := func(when string) {
				t.Helper()
				points := []time.Time{{}, base.Add(-time.Hour), base, base.Add(time.Second), base.Add(400 * time.Second),
					base.Add(400*time.Second + 1), base.Add(650 * time.Second), base.Add(1299 * time.Second),
					base.Add(1300 * time.Second), base.Add(48 * time.Hour), time.Unix(0, math.MinInt64).UTC(), time.Unix(0, math.MaxInt64).UTC()}
				for range 40 {
					points = append(points, base.Add(time.Duration(rng.Int64N(int64(1500*time.Second)))-100*time.Second))
				}
				for _, from := range points {
					for _, to := range points {
						want := inside(all, from, to)
						if got := queryAll(t, s, Filter{From: from, To: to, Limit: 97}); !slices.Equal(got, want) {
							t.Fatalf("%s: from %v to %v answers %d entries, want %d", when, from, to, len(got), len(want))
						}
					}
					// With another filter the bounds narrow that filter's index.
					var want []int64
					for _, e := range all {
						if e.Actor == "u1" && (from.IsZero() || !e.At.Before(from)) {
							want = append(want, e.Seq)
						}
					}
					slices.Reverse(want)
					if got := queryAll(t, s, Filter{From: from, Actor: "u1"}); !slices.Equal(got, want) {
						t.Fatalf("%s: from %v for one actor answers %d entries, want %d", when, from, len(got), len(want))
					}
				}
			}
			check("as written")
			// The export reads the same window oldest first.
			from, to := base.Add(300*time.Second), base.Add(900*time.Second)
			asc, err := s.read(context.Background(), Filter{From: from, To: to}, "ASC", 5000)
			if err != nil {
				t.Fatal(err)
			}
			want := inside(all, from, to)
			slices.Reverse(want)
			if !slices.Equal(seqs(asc), want) {
				t.Fatalf("oldest first the window answers %d entries, want %d", len(asc), len(want))
			}
			cut := base.Add(500 * time.Second)
			for {
				n, err := s.Prune(cut, 300)
				if err != nil {
					t.Fatal(err)
				}
				if n < 300 {
					break
				}
			}
			all = slices.DeleteFunc(all, func(e Entry) bool { return e.At.Before(cut) })
			check("after a prune")
		})
	}
}

// With times in order a date window is read as a range of seq, never the
// whole file, and a window with another filter as a range of that filter's
// index.
func TestADateWindowReadsARangeOfSeq(t *testing.T) {
	s, _ := openTemp(t)
	base := time.Unix(1_800_000_000, 0).UTC()
	batch := make([]Entry, 200)
	for i := range batch {
		batch[i] = Entry{At: base.Add(time.Duration(i) * time.Second), Actor: "alice", Action: ActSignIn}
	}
	appendAll(t, s, batch)
	from, to := base.Add(50*time.Second), base.Add(60*time.Second)
	if plan := readPlan(t, s, Filter{From: from, To: to}); !strings.Contains(plan, "INTEGER PRIMARY KEY (rowid>? AND rowid<?)") {
		t.Fatalf("the window is not read as a range of seq:\n%s", plan)
	}
	if plan := readPlan(t, s, Filter{From: from}); !strings.Contains(plan, "INTEGER PRIMARY KEY (rowid>?)") {
		t.Fatalf("an open window is not read as a range of seq:\n%s", plan)
	}
	if plan := readPlan(t, s, Filter{From: from, To: to, Actor: "alice"}); !strings.Contains(plan, "events_actor (actor=? AND seq>? AND seq<?)") {
		t.Fatalf("one actor's window is not read as a range of the actor index:\n%s", plan)
	}
	// The bounds are the entries next to the window: 49 s and 60 s.
	tx, err := s.r.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	sc, err := Filter{From: from, To: to}.scopeOf(context.Background(), tx)
	if err != nil {
		t.Fatal(err)
	}
	if !sc.ordered || !sc.hasAfter || !sc.hasBefore || sc.after != batch[49].Seq || sc.before != batch[60].Seq {
		t.Fatalf("the scope = %+v, want after %d and before %d", sc, batch[49].Seq, batch[60].Seq)
	}
}

// Entries a build that keeps no order record appended are not covered by
// the record: a read then takes no bound from it and still answers every
// entry of the window, and Settle reads those entries alone.
func TestEntriesAnotherBuildAppendedAreSettledBeforeTheRecordIsUsed(t *testing.T) {
	s, dir := openTemp(t)
	base := time.Unix(1_800_000_000, 0).UTC()
	appendAll(t, s, []Entry{{At: base, Action: ActSignIn}, {At: base.Add(10 * time.Second), Action: ActSignIn}})
	// The other build's clock stood an hour behind.
	rawAppend(t, s, base.Add(-time.Hour))
	rawAppend(t, s, base.Add(20*time.Second))
	if _, covered := order(t, s); covered {
		t.Fatal("the record covers entries it never saw")
	}
	window := Filter{From: base.Add(-2 * time.Hour), To: base.Add(-30 * time.Minute)}
	if got := queryAll(t, s, window); len(got) != 1 || got[0] != 3 {
		t.Fatalf("the window over the uncovered entry answers %v, want [3]", got)
	}
	if plan := readPlan(t, s, window); strings.Contains(plan, "rowid>") || strings.Contains(plan, "rowid<") {
		t.Fatalf("a read took seq bounds from a record that does not cover the file:\n%s", plan)
	}
	// This build's next append leaves the record where it stands.
	appendAll(t, s, []Entry{{At: base.Add(30 * time.Second), Action: ActSignIn}})
	if o, covered := order(t, s); covered || o.seq != 2 || !s.SettleOwed() {
		t.Fatalf("after an append past uncovered entries the record = %+v, covered %v, owed %v", o, covered, s.SettleOwed())
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	// A reader finds the work owed and does none of it.
	r, err := OpenExisting(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !r.SettleOwed() {
		t.Fatal("a reopened file with uncovered entries owes no settle")
	}
	if got := queryAll(t, r, window); len(got) != 1 || got[0] != 3 {
		t.Fatalf("a reader's window answers %v, want [3]", got)
	}
	if o, covered := order(t, r); covered || o.seq != 2 {
		t.Fatalf("opening the file moved its record to %+v", o)
	}
	if err := r.Settle(); err != nil {
		t.Fatal(err)
	}
	want := timeOrder{seq: 5, maxAt: nanos(base.Add(30 * time.Second)), slack: int64(time.Hour + 10*time.Second)}
	if o, covered := order(t, r); !covered || o != want || r.SettleOwed() {
		t.Fatalf("after Settle the record = %+v, covered %v, owed %v; want %+v", o, covered, r.SettleOwed(), want)
	}
	if got := queryAll(t, r, window); len(got) != 1 || got[0] != 3 {
		t.Fatalf("the settled window answers %v, want [3]", got)
	}
	if got := queryAll(t, r, Filter{From: base.Add(5 * time.Second)}); !slices.Equal(got, []int64{5, 4, 2}) {
		t.Fatalf("the settled open window answers %v, want [5 4 2]", got)
	}
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
}

// A file an earlier build stamped has no order record and no later index.
// Opening it changes nothing; Settle gives it both, and it then has a new
// file's shape.
func TestAnEarlierFileIsSettledIntoANewFilesShape(t *testing.T) {
	shape := func(s *Store) (out []string) {
		rows, err := s.r.Query(`SELECT type || ' ' || name || ' ' || coalesce(sql, '') FROM sqlite_schema ORDER BY name`)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		for rows.Next() {
			var line string
			if err := rows.Scan(&line); err != nil {
				t.Fatal(err)
			}
			out = append(out, line)
		}
		return out
	}
	fresh, _ := openTemp(t)
	want := shape(fresh)

	s, dir := openTemp(t)
	base := time.Unix(1_800_000_000, 0).UTC()
	appendAll(t, s, []Entry{
		{At: base.Add(time.Minute), Action: ActSignIn},
		{At: base, ActorKind: KindVisitor, Via: ViaLink, Action: ActFileViewed, ShareID: "s1"},
		{At: base.Add(2 * time.Minute), Action: ActSignIn},
	})
	for _, ix := range laterIndexes {
		if _, err := s.w.Exec(`DROP INDEX ` + ix.name); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.w.Exec(`DELETE FROM state WHERE key = ?`, keyOrder); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	earlier := func(s *Store) {
		t.Helper()
		if !s.SettleOwed() {
			t.Fatal("an earlier file owes no settle")
		}
		if got := shape(s); slices.Equal(got, want) {
			t.Fatal("opening an earlier file built its later indexes")
		}
		if v, err := s.State(keyOrder); err != nil || v != "" {
			t.Fatalf("opening an earlier file wrote its order record %q, %v", v, err)
		}
		if got := queryAll(t, s, Filter{Outside: true}); !slices.Equal(got, []int64{2}) {
			t.Fatalf("the entries sent outside = %v, want [2]", got)
		}
		if got := queryAll(t, s, Filter{From: base.Add(30 * time.Second)}); !slices.Equal(got, []int64{3, 1}) {
			t.Fatalf("the window = %v, want [3 1]", got)
		}
	}
	for _, open := range []func(string) (*Store, error){OpenExisting, Open} {
		s, err := open(dir)
		if err != nil {
			t.Fatal(err)
		}
		earlier(s)
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
	}
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := s.Settle(); err != nil {
		t.Fatal(err)
	}
	if got := shape(s); !slices.Equal(got, want) {
		t.Fatalf("the settled file's shape:\n%s\nwant a new file's:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	wantOrder := timeOrder{seq: 3, maxAt: nanos(base.Add(2 * time.Minute)), slack: int64(time.Minute)}
	if o, covered := order(t, s); !covered || o != wantOrder || s.SettleOwed() {
		t.Fatalf("the settled record = %+v, covered %v, owed %v; want %+v", o, covered, s.SettleOwed(), wantOrder)
	}
	if got := queryAll(t, s, Filter{Outside: true}); !slices.Equal(got, []int64{2}) {
		t.Fatalf("the entries sent outside = %v, want [2]", got)
	}
	if err := s.Settle(); err != nil {
		t.Fatal(err)
	}
	if o, _ := order(t, s); o != wantOrder {
		t.Fatalf("a second Settle moved the record to %+v", o)
	}
}

// A record this build cannot read is no record: no read trusts it, and
// Settle writes it again from every entry.
func TestAnUnreadableOrderRecordIsWrittenAgain(t *testing.T) {
	for _, bad := range []string{"", "12", "1 2 x", "3 5 -1"} {
		s, _ := openTemp(t)
		base := time.Unix(1_800_000_000, 0).UTC()
		appendAll(t, s, []Entry{{At: base.Add(time.Second), Action: ActSignIn}, {At: base, Action: ActSignIn}})
		if err := s.SetState(keyOrder, bad); err != nil {
			t.Fatal(err)
		}
		if _, covered := order(t, s); covered {
			t.Fatalf("%q reads as a record that covers the file", bad)
		}
		if got := queryAll(t, s, Filter{To: base.Add(time.Second)}); !slices.Equal(got, []int64{2}) {
			t.Fatalf("%q: the window = %v, want [2]", bad, got)
		}
		if err := s.Settle(); err != nil {
			t.Fatal(err)
		}
		want := timeOrder{seq: 2, maxAt: nanos(base.Add(time.Second)), slack: int64(time.Second)}
		if o, covered := order(t, s); !covered || o != want {
			t.Fatalf("%q: the settled record = %+v, covered %v; want %+v", bad, o, covered, want)
		}
	}
}

// Times at the two ends of the int64 range are further apart than the slack
// can hold: it is stored at the top of the range, and a read takes no bound
// from it.
func TestTheSlackOfTimesAtTheEndsOfTheRange(t *testing.T) {
	s, _ := openTemp(t)
	appendAll(t, s, []Entry{
		{At: time.Unix(0, math.MaxInt64).UTC(), Action: ActSignIn},
		{At: time.Unix(0, math.MinInt64+1).UTC(), Action: ActSignIn},
		{At: time.Unix(1_800_000_000, 0).UTC(), Action: ActSignIn},
	})
	if o, covered := order(t, s); !covered || o.slack != math.MaxInt64 {
		t.Fatalf("the record = %+v, covered %v", o, covered)
	}
	for _, f := range []Filter{
		{From: time.Unix(1_700_000_000, 0)}, {To: time.Unix(1_900_000_000, 0)},
		{From: time.Unix(-1, 0), To: time.Unix(1_900_000_000, 0)},
	} {
		var want []int64
		for seq, at := range map[int64]int64{1: math.MaxInt64, 2: math.MinInt64 + 1, 3: 1_800_000_000 * int64(time.Second)} {
			if (f.From.IsZero() || at >= nanos(f.From)) && (f.To.IsZero() || at < nanos(f.To)) {
				want = append(want, seq)
			}
		}
		slices.Sort(want)
		slices.Reverse(want)
		if got := queryAll(t, s, f); !slices.Equal(got, want) {
			t.Fatalf("from %v to %v = %v, want %v", f.From, f.To, got, want)
		}
	}
}

// A share filter in an id's shape is one condition the read decided before
// its statement: the share index when an entry names that id, the name
// otherwise; and the entries sent outside are read from their own index.
func TestTheShareAndOutsideFiltersReadTheirIndexes(t *testing.T) {
	s, _ := openTemp(t)
	const id, other = "AbCdEfGhJkLmNpQr", "ZzYyXxWwVvUuTtSs"
	appendAll(t, s, []Entry{
		{Action: ActShareCreated, ShareID: id, ShareName: "plans"},
		{Action: ActShareCreated, ShareID: "s2", ShareName: "about " + other},
		{ActorKind: KindVisitor, Via: ViaLink, Action: ActFileViewed, ShareID: id, ShareName: "plans"},
	})
	if plan := readPlan(t, s, Filter{Share: id}); !strings.Contains(plan, "events_share (share_id=?)") {
		t.Fatalf("a share id is not read from the share index:\n%s", plan)
	}
	if got := queryAll(t, s, Filter{Share: id}); !slices.Equal(got, []int64{3, 1}) {
		t.Fatalf("the share id answers %v, want [3 1]", got)
	}
	if got := queryAll(t, s, Filter{Share: other}); !slices.Equal(got, []int64{2}) {
		t.Fatalf("an id no entry names answers %v by name, want [2]", got)
	}
	if plan := readPlan(t, s, Filter{Outside: true}); !strings.Contains(plan, "events_outside") {
		t.Fatalf("the entries sent outside are not read from their index:\n%s", plan)
	}
}

// The writer settles an earlier file after its first cycle's writes, never
// at Start, and a log that is off leaves it as it is.
func TestTheWriterSettlesAnEarlierFile(t *testing.T) {
	earlier := func(t *testing.T) string {
		dir := t.TempDir()
		s, err := Open(dir)
		if err != nil {
			t.Fatal(err)
		}
		mustDo(t, s.Append([]Entry{sec(1), sec(2)}))
		mustDo(t, s.SetState(keyRecording, "on"))
		if _, err := s.w.Exec(`DROP INDEX events_outside`); err != nil {
			t.Fatal(err)
		}
		if _, err := s.w.Exec(`DELETE FROM state WHERE key = ?`, keyOrder); err != nil {
			t.Fatal(err)
		}
		mustDo(t, s.Close())
		return dir
	}
	settled := func(t *testing.T, dir string) bool {
		s, err := OpenExisting(dir)
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		return !s.SettleOwed()
	}
	t.Run("on", func(t *testing.T) {
		dir := earlier(t)
		h := newHarness(t, dir, t0)
		mustDo(t, h.l.Start(true, KindOperator))
		if settled(t, dir) {
			t.Fatal("Start settled the file")
		}
		h.l.FlushNow()
		if !settled(t, dir) {
			t.Fatal("the writer's first cycle left the file unsettled")
		}
		h.l.Append(sec(3))
		h.l.FlushNow()
		if !settled(t, dir) {
			t.Fatal("an append after the settle left the record behind")
		}
	})
	t.Run("off", func(t *testing.T) {
		dir := earlier(t)
		h := newHarness(t, dir, t0)
		mustDo(t, h.l.Start(false, KindOperator))
		h.l.FlushNow()
		if settled(t, dir) {
			t.Fatal("a log that is off settled the file")
		}
	})
}
