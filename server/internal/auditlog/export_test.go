package auditlog

import (
	"bufio"
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// exportHeader is the CSV header, and the keys of a JSON Lines object in
// their order.
var exportHeader = []string{"seq", "at", "actorKind", "actor", "address", "agent", "visitor", "via", "action",
	"result", "shareId", "shareName", "filePath", "fileSlug", "target", "detail"}

// jsonEntry is one JSON Lines object as a script reads it.
type jsonEntry struct {
	Seq       int64           `json:"seq"`
	At        time.Time       `json:"at"`
	ActorKind string          `json:"actorKind"`
	Actor     string          `json:"actor"`
	Address   string          `json:"address"`
	Agent     string          `json:"agent"`
	Visitor   string          `json:"visitor"`
	Via       string          `json:"via"`
	Action    string          `json:"action"`
	Result    string          `json:"result"`
	ShareID   string          `json:"shareId"`
	ShareName string          `json:"shareName"`
	FilePath  string          `json:"filePath"`
	FileSlug  string          `json:"fileSlug"`
	Target    string          `json:"target"`
	Detail    json.RawMessage `json:"detail"`
}

func exportOf(t *testing.T, s *Store, format string, f Filter) (string, int64) {
	t.Helper()
	var b bytes.Buffer
	last, err := s.Export(context.Background(), &b, format, f)
	if err != nil {
		t.Fatalf("export %s: %v", format, err)
	}
	return b.String(), last
}

// readCSV answers out's records after the header, which it checks.
func readCSV(t *testing.T, out string) [][]string {
	t.Helper()
	r := csv.NewReader(strings.NewReader(out))
	r.FieldsPerRecord = len(exportHeader)
	recs, err := r.ReadAll()
	if err != nil {
		t.Fatalf("the CSV does not parse: %v", err)
	}
	if len(recs) == 0 || !slices.Equal(recs[0], exportHeader) {
		t.Fatalf("header %v", recs)
	}
	return recs[1:]
}

// readJSONL answers out's entries and its trailer's last, checking that every
// line is one object and that the trailer is the final line.
func readJSONL(t *testing.T, out string) ([]jsonEntry, int64) {
	t.Helper()
	sc := bufio.NewScanner(strings.NewReader(out))
	sc.Buffer(nil, 1<<20)
	var lines []string
	for sc.Scan() {
		lines = append(lines, sc.Text())
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(out, "\n") || len(lines) == 0 {
		t.Fatalf("no trailer line in %q", out)
	}
	var trailer map[string]json.RawMessage
	if err := json.Unmarshal([]byte(lines[len(lines)-1]), &trailer); err != nil || len(trailer) != 1 {
		t.Fatalf("trailer %q: %v", lines[len(lines)-1], err)
	}
	last, err := strconv.ParseInt(string(trailer["last"]), 10, 64)
	if err != nil {
		t.Fatalf("trailer %q", lines[len(lines)-1])
	}
	var es []jsonEntry
	for _, l := range lines[:len(lines)-1] {
		if keys := objectKeys(t, l); !slices.Equal(keys, exportHeader) {
			t.Fatalf("keys %v in %q", keys, l)
		}
		var e jsonEntry
		d := json.NewDecoder(strings.NewReader(l))
		d.DisallowUnknownFields()
		if err := d.Decode(&e); err != nil {
			t.Fatalf("line %q: %v", l, err)
		}
		es = append(es, e)
	}
	return es, last
}

// objectKeys answers the top-level keys of the JSON object line, in order.
func objectKeys(t *testing.T, line string) []string {
	t.Helper()
	d := json.NewDecoder(strings.NewReader(line))
	if tok, err := d.Token(); err != nil || tok != json.Delim('{') {
		t.Fatalf("not an object: %q", line)
	}
	var keys []string
	for d.More() {
		tok, err := d.Token()
		if err != nil {
			t.Fatal(err)
		}
		keys = append(keys, tok.(string))
		var skip json.RawMessage
		if err := d.Decode(&skip); err != nil {
			t.Fatal(err)
		}
	}
	return keys
}

// fixtures answers n entries with every field set and a detail of each kind
// in turn, some with none.
func fixtures(n int) []Entry {
	base := time.Unix(1_800_000_000, 123_456_789).UTC()
	details := []Detail{
		nil,
		SignedIn{Method: "password", Device: "MacBook <Pro> & co"},
		&Refused{Code: "no-access", Reason: "not-picked"},
		FieldChanged{Field: "quota", Old: "1 GB", New: "2 GB"},
		GroupSynced{Added: 2, Removed: 1, Names: []string{"a", "b"}},
		Gap{Dropped: 3, From: base, To: base.Add(time.Minute), Why: "queue full"},
		Exported{Format: "csv", Filters: []string{"after", "actor"}, After: 7},
	}
	acts := []string{ActSignIn, ActFileDownloaded, ActShareRenamed, ActUserEdited}
	es := make([]Entry, n)
	for i := range es {
		es[i] = Entry{
			At:        base.Add(time.Duration(i) * time.Millisecond),
			ActorKind: KindUser,
			Actor:     fmt.Sprintf("user%d", i%7),
			Address:   fmt.Sprintf("192.0.2.%d", i%250),
			Agent:     "HyperDrop/1.9 (Mac)",
			Visitor:   fmt.Sprintf("%016x", i),
			Via:       ViaToken,
			Action:    acts[i%len(acts)],
			Result:    "ok",
			ShareID:   fmt.Sprintf("share-%d", i%11),
			ShareName: fmt.Sprintf("Report, \"Q%d\"", i%4),
			FilePath:  fmt.Sprintf("dir/file %d.pdf", i),
			FileSlug:  fmt.Sprintf("slug-%d", i),
			Target:    fmt.Sprintf("target-%d", i%3),
			Detail:    details[i%len(details)],
		}
	}
	return es
}

func detailJSON(t *testing.T, d Detail) string {
	t.Helper()
	if d == nil {
		return ""
	}
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(d); err != nil {
		t.Fatal(err)
	}
	return strings.TrimSuffix(b.String(), "\n")
}

func sameJSON(t *testing.T, a, b []byte) bool {
	t.Helper()
	decode := func(p []byte) any {
		d := json.NewDecoder(bytes.NewReader(p))
		d.UseNumber()
		var v any
		if err := d.Decode(&v); err != nil {
			t.Fatalf("%q: %v", p, err)
		}
		return v
	}
	return reflect.DeepEqual(decode(a), decode(b))
}

func checkCSVRecord(t *testing.T, rec []string, e Entry) {
	t.Helper()
	want := []string{strconv.FormatInt(e.Seq, 10), e.At.UTC().Format(time.RFC3339Nano), e.ActorKind, e.Actor,
		e.Address, e.Agent, e.Visitor, e.Via, e.Action, e.Result, e.ShareID, e.ShareName, e.FilePath, e.FileSlug,
		e.Target, detailJSON(t, e.Detail)}
	if !slices.Equal(rec, want) {
		t.Fatalf("CSV record\n%q\nwant\n%q", rec, want)
	}
}

func checkJSONEntry(t *testing.T, got jsonEntry, e Entry) {
	t.Helper()
	want := jsonEntry{Seq: e.Seq, At: e.At.UTC(), ActorKind: e.ActorKind, Actor: e.Actor, Address: e.Address,
		Agent: e.Agent, Visitor: e.Visitor, Via: e.Via, Action: e.Action, Result: e.Result, ShareID: e.ShareID,
		ShareName: e.ShareName, FilePath: e.FilePath, FileSlug: e.FileSlug, Target: e.Target}
	detail := got.Detail
	got.Detail = nil
	if !got.At.Equal(want.At) {
		t.Fatalf("seq %d at %v, want %v", e.Seq, got.At, want.At)
	}
	got.At, want.At = time.Time{}, time.Time{}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("JSON entry\n%+v\nwant\n%+v", got, want)
	}
	wantDetail, err := json.Marshal(e.Detail)
	if err != nil {
		t.Fatal(err)
	}
	if !sameJSON(t, detail, wantDetail) {
		t.Fatalf("seq %d detail %s, want %s", e.Seq, detail, wantDetail)
	}
}

func TestExportFormats(t *testing.T) {
	s, _ := openTemp(t)
	es := appendAll(t, s, fixtures(1200))

	// Empty: the header alone, and the trailer alone with last = After.
	if out, last := exportOf(t, s, "csv", Filter{Actor: "nobody"}); out != strings.Join(exportHeader, ",")+"\n" || last != 0 {
		t.Fatalf("an empty CSV export is %q, last %d", out, last)
	}
	if out, last := exportOf(t, s, "jsonl", Filter{Actor: "nobody", After: 42}); out != `{"last":42}`+"\n" || last != 42 {
		t.Fatalf("an empty JSON Lines export is %q, last %d", out, last)
	}
	if out, last := exportOf(t, s, "jsonl", Filter{Group: "no-such-group", After: 3}); out != `{"last":3}`+"\n" || last != 3 {
		t.Fatalf("an unknown group exports %q, last %d", out, last)
	}

	// Everything, oldest first, across three pages.
	out, last := exportOf(t, s, "csv", Filter{})
	recs := readCSV(t, out)
	if len(recs) != len(es) || last != es[len(es)-1].Seq {
		t.Fatalf("CSV: %d records, last %d", len(recs), last)
	}
	for i, rec := range recs {
		checkCSVRecord(t, rec, es[i])
	}
	out, last = exportOf(t, s, "jsonl", Filter{})
	got, trailer := readJSONL(t, out)
	if len(got) != len(es) || last != es[len(es)-1].Seq || trailer != last {
		t.Fatalf("JSON Lines: %d entries, last %d, trailer %d", len(got), last, trailer)
	}
	for i := range got {
		checkJSONEntry(t, got[i], es[i])
	}

	// From After, with a filter: resuming from a trailer's last continues.
	cut := es[599].Seq
	got, trailer = readJSONL(t, func() string { o, _ := exportOf(t, s, "jsonl", Filter{After: cut, Actor: "user3"}); return o }())
	var want []Entry
	for _, e := range es[600:] {
		if e.Actor == "user3" {
			want = append(want, e)
		}
	}
	if len(got) != len(want) || trailer != want[len(want)-1].Seq {
		t.Fatalf("after %d for user3: %d entries, trailer %d; want %d", cut, len(got), trailer, len(want))
	}
	for i := range got {
		checkJSONEntry(t, got[i], want[i])
	}
	if out, last := exportOf(t, s, "jsonl", Filter{After: trailer, Actor: "user3"}); out != fmt.Sprintf(`{"last":%d}`+"\n", trailer) || last != trailer {
		t.Fatalf("resuming from the trailer exported %q", out)
	}

	// Before bounds the export.
	recs = readCSV(t, func() string { o, _ := exportOf(t, s, "csv", Filter{Before: es[10].Seq}); return o }())
	if len(recs) != 10 {
		t.Fatalf("before seq %d: %d records", es[10].Seq, len(recs))
	}

	// An unknown format is an error before a byte is written.
	var b bytes.Buffer
	if _, err := s.Export(context.Background(), &b, "xml", Filter{}); err == nil || b.Len() != 0 {
		t.Fatalf("format xml: %v, %d bytes written", err, b.Len())
	}
	if _, err := s.Export(context.Background(), &b, "CSV", Filter{}); err == nil || b.Len() != 0 {
		t.Fatalf("format CSV: %v, %d bytes written", err, b.Len())
	}
}

func TestExportOfAnEmptyLog(t *testing.T) {
	s, _ := openTemp(t)
	if out, last := exportOf(t, s, "csv", Filter{}); out != strings.Join(exportHeader, ",")+"\n" || last != 0 {
		t.Fatalf("CSV %q, last %d", out, last)
	}
	if out, last := exportOf(t, s, "jsonl", Filter{}); out != `{"last":0}`+"\n" || last != 0 {
		t.Fatalf("JSON Lines %q, last %d", out, last)
	}
}

// ExportNone writes what Export writes when it selects nothing.
func TestExportNone(t *testing.T) {
	s, _ := openTemp(t)
	for _, format := range []string{FormatCSV, FormatJSONL} {
		for _, after := range []int64{0, 7} {
			want, _ := exportOf(t, s, format, Filter{After: after})
			var b bytes.Buffer
			if err := ExportNone(&b, format, after); err != nil || b.String() != want {
				t.Errorf("ExportNone(%s, %d) = %q %v, want %q", format, after, b.String(), err, want)
			}
		}
	}
	var b bytes.Buffer
	if err := ExportNone(&b, "xml", 0); err == nil || b.Len() != 0 {
		t.Fatalf("ExportNone of an unknown format: %v, %d bytes written", err, b.Len())
	}
}

func TestCSVFormulaGuard(t *testing.T) {
	s, _ := openTemp(t)
	var batch []Entry
	for _, c := range []string{"=", "+", "-", "@", "\t", "\r"} {
		v := c + "HYPERLINK(\"http://evil\")"
		batch = append(batch, Entry{ActorKind: KindVisitor, Action: ActFileViewed, ShareName: v, FilePath: v + ".pdf",
			Agent: "-" + v, Detail: FieldChanged{Field: "name", Old: v, New: v}})
	}
	appendAll(t, s, batch)
	if _, err := s.w.Exec(`INSERT INTO events (at, actor_kind, actor, address, agent, visitor, via, action, result,
		share_id, share_name, file_path, file_slug, target, detail_kind, detail, outside)
		VALUES (1, 'system', '', '', '', '', '', 'future-act', 'ok', '', '', '', '', '', 'future', '-1', 0)`); err != nil {
		t.Fatal(err)
	}
	out, _ := exportOf(t, s, "csv", Filter{})
	recs := readCSV(t, out)
	if len(recs) != len(batch)+1 {
		t.Fatalf("%d records", len(recs))
	}
	for i, rec := range recs {
		for j, cell := range rec {
			if cell != "" && strings.ContainsRune("=+-@\t\r", rune(cell[0])) {
				t.Errorf("record %d %s begins with %q: %q", i, exportHeader[j], cell[0], cell)
			}
		}
	}
	for i, e := range batch {
		rec := recs[i]
		if want := "'" + e.ShareName; rec[11] != want {
			t.Errorf("share name %q, want %q", rec[11], want)
		}
		if want := "'" + e.FilePath; rec[12] != want {
			t.Errorf("file %q, want %q", rec[12], want)
		}
		if want := "'" + CleanAgent(e.Agent); rec[5] != want {
			t.Errorf("agent %q, want %q", rec[5], want)
		}
		// The detail cell is its JSON and begins with {; the value inside
		// keeps its text.
		if want := detailJSON(t, e.Detail); rec[15] != want {
			t.Errorf("detail %q, want %q", rec[15], want)
		}
	}
	if rec := recs[len(recs)-1]; rec[15] != "'-1" {
		t.Errorf("a detail of a kind this build does not know, -1, exported as %q", rec[15])
	}
	// JSON Lines is data for a script and carries every value unchanged.
	got, _ := readJSONL(t, func() string { o, _ := exportOf(t, s, "jsonl", Filter{}); return o }())
	for i, e := range batch {
		if got[i].ShareName != e.ShareName {
			t.Errorf("JSON Lines share name %q, want %q", got[i].ShareName, e.ShareName)
		}
	}
}

// hostileNames is the Review Focus list: names an outsider chose.
var hostileNames = []string{
	"a,b,c",
	`say "hi"`,
	`"`,
	"line one\nline two",
	"carriage\rreturn",
	"windows\r\nline",
	"\n",
	"=1+2",
	"=cmd|' /C calc'!A0",
	strings.Repeat("x,\"\n", 1024), // 4 KiB
	strings.Repeat("é", 2048),      // 4 KiB of two-byte characters
	"bad \xff\xfe utf8",
	"\xed\xa0\x80 a surrogate",
	"trailing \xe2\x82",
	"nul\x00byte",
	" separator ",
	"",
}

// toValid answers s with each byte of invalid UTF-8 as U+FFFD, as JSON
// encoding writes it.
func toValid(s string) string {
	b, _ := json.Marshal(s)
	var out string
	if err := json.Unmarshal(b, &out); err != nil {
		panic(err)
	}
	return out
}

// guarded answers s with the formula guard's quote when it begins as a
// formula.
func guarded(s string) string {
	if s != "" && strings.ContainsRune("=+-@\t\r", rune(s[0])) {
		return "'" + s
	}
	return s
}

// unguard answers a CSV cell without the formula guard's quote.
func unguard(cell string) string {
	if len(cell) > 1 && cell[0] == '\'' && strings.ContainsRune("=+-@\t\r", rune(cell[1])) {
		return cell[1:]
	}
	return cell
}

func TestHostileNames(t *testing.T) {
	s, _ := openTemp(t)
	var batch []Entry
	for _, n := range hostileNames {
		batch = append(batch, Entry{ActorKind: KindVisitor, Action: ActFileDownloaded, ShareID: "id", ShareName: n,
			FilePath: n + "/" + n, Target: n, Agent: n, Detail: Uploaded{Name: n, Bytes: 1}})
	}
	appendAll(t, s, batch)

	out, _ := exportOf(t, s, "csv", Filter{})
	recs := readCSV(t, out)
	if len(recs) != len(batch) {
		t.Fatalf("%d entries made %d CSV records", len(batch), len(recs))
	}
	jout, _ := exportOf(t, s, "jsonl", Filter{})
	if n := strings.Count(jout, "\n"); n != len(batch)+1 {
		t.Fatalf("%d entries made %d JSON Lines lines", len(batch), n)
	}
	got, _ := readJSONL(t, jout)
	if len(got) != len(batch) {
		t.Fatalf("%d entries made %d JSON objects", len(batch), len(got))
	}
	// encoding/csv reads \r\n inside a quoted cell as \n.
	crlf := strings.NewReplacer("\r\n", "\n")
	for i, n := range hostileNames {
		rec, j := recs[i], got[i]
		want := toValid(n)
		if j.ShareName != want || j.FilePath != want+"/"+want || j.Target != want {
			t.Errorf("name %q: JSON Lines told %q, %q, %q", n, j.ShareName, j.FilePath, j.Target)
		}
		if rec[11] != crlf.Replace(guarded(want)) || rec[12] != crlf.Replace(guarded(want+"/"+want)) || rec[14] != crlf.Replace(guarded(want)) {
			t.Errorf("name %q: CSV told %q, %q, %q", n, rec[11], rec[12], rec[14])
		}
		if unguard(rec[5]) != j.Agent {
			t.Errorf("agent %q: CSV %q, JSON Lines %q", n, rec[5], j.Agent)
		}
		// The detail cell is JSON, whose strings carry a line break escaped.
		var d struct{ Name string }
		if err := json.Unmarshal([]byte(rec[15]), &d); err != nil || d.Name != want {
			t.Errorf("name %q: the CSV detail %q read %q, %v", n, rec[15], d.Name, err)
		}
		if !sameJSON(t, j.Detail, []byte(rec[15])) {
			t.Errorf("name %q: details differ: %s and %s", n, j.Detail, rec[15])
		}
	}
}

// slowWriter takes its time over every write, as a slow client does.
type slowWriter struct {
	w     io.Writer
	delay time.Duration
}

func (s slowWriter) Write(p []byte) (int, error) {
	time.Sleep(s.delay)
	return s.w.Write(p)
}

// checkpointWriter is slowWriter that, at every tenth write, truncates the
// WAL with a checkpoint on s and keeps whether it was blocked: a read
// transaction left open across the export's writes would hold the WAL, and
// the checkpoint would answer busy.
type checkpointWriter struct {
	slowWriter
	s      *Store
	writes int
	ran    int
	busy   []int
	err    error
	// appends answers how many appends have landed; at each checkpoint the
	// writer waits for one more than at the one before, so the export
	// cannot end before the appends have gone on beside it.
	appends func() int
	seen    int
	stalled []int
}

func (c *checkpointWriter) Write(p []byte) (int, error) {
	c.writes++
	if c.writes%10 == 0 && c.err == nil {
		var busy, frames, done int
		c.err = c.s.w.QueryRow(`PRAGMA wal_checkpoint(TRUNCATE)`).Scan(&busy, &frames, &done)
		c.ran++
		if busy != 0 {
			c.busy = append(c.busy, c.writes)
		}
		if c.appends != nil {
			deadline := time.Now().Add(15 * time.Second)
			for c.appends() <= c.seen && time.Now().Before(deadline) {
				time.Sleep(time.Millisecond)
			}
			if n := c.appends(); n > c.seen {
				c.seen = n
			} else {
				c.stalled = append(c.stalled, c.writes)
			}
		}
	}
	return c.slowWriter.Write(p)
}

// An export holds no read transaction between its pages, so the writer's
// appends, prunes and checkpoints go on while it runs: every checkpoint
// taken during it truncates the WAL, and an append lands between each two.
func TestExportDuringWrites(t *testing.T) {
	for _, format := range []string{"jsonl", "csv"} {
		t.Run(format, func(t *testing.T) {
			s, _ := openTemp(t)
			old := time.Unix(1_000_000_000, 0).UTC()
			// The newest seqs are the oldest entries, so the prune deletes
			// ahead of the export's cursor.
			pre := make([]Entry, 3000)
			for i := range pre {
				pre[i] = Entry{At: old.Add(time.Duration(len(pre)-i) * time.Second), ActorKind: KindUser, Actor: fmt.Sprintf("pre%d", i), Action: ActSignIn}
			}
			appendAll(t, s, pre)
			actorOf := map[int64]string{}
			for _, e := range pre {
				actorOf[e.Seq] = e.Actor
			}

			var done atomic.Bool
			var wg sync.WaitGroup
			var mu sync.Mutex
			appends := 0
			errs := make(chan error, 2)
			wg.Add(2)
			go func() { // the writer's appends
				defer wg.Done()
				for i := 0; !done.Load(); i++ {
					batch := []Entry{{ActorKind: KindUser, Actor: "during", Action: ActSignIn}, {ActorKind: KindUser, Actor: "during", Action: ActSignOut}}
					if err := s.Append(batch); err != nil {
						errs <- err
						return
					}
					mu.Lock()
					appends++
					mu.Unlock()
					time.Sleep(2 * time.Millisecond)
				}
			}()
			go func() { // the writer's prune passes, each ending with a checkpoint
				defer wg.Done()
				for k := 1; !done.Load(); k++ {
					if _, err := s.Prune(old.Add(time.Duration(k*5)*time.Second), 20); err != nil {
						errs <- err
						return
					}
					if err := s.checkpoint(); err != nil {
						errs <- err
						return
					}
					time.Sleep(5 * time.Millisecond)
				}
			}()

			var b bytes.Buffer
			cw := &checkpointWriter{slowWriter: slowWriter{&b, 2 * time.Millisecond}, s: s, appends: func() int {
				mu.Lock()
				defer mu.Unlock()
				return appends
			}}
			last, err := s.Export(context.Background(), cw, format, Filter{})
			mu.Lock()
			during := appends
			mu.Unlock()
			done.Store(true)
			wg.Wait()
			close(errs)
			for e := range errs {
				t.Fatal(e)
			}
			if err != nil {
				t.Fatal(err)
			}

			var got []int64
			var actors []string
			if format == "jsonl" {
				es, trailer := readJSONL(t, b.String())
				if trailer != last {
					t.Fatalf("trailer %d, Export answered %d", trailer, last)
				}
				for _, e := range es {
					got = append(got, e.Seq)
					actors = append(actors, e.Actor)
				}
			} else {
				for _, rec := range readCSV(t, b.String()) {
					n, err := strconv.ParseInt(rec[0], 10, 64)
					if err != nil {
						t.Fatal(err)
					}
					got = append(got, n)
					actors = append(actors, rec[3])
				}
			}
			if len(got) == 0 || got[len(got)-1] != last {
				t.Fatalf("%d entries, last %d", len(got), last)
			}
			for i := range got {
				if i > 0 && got[i] <= got[i-1] {
					t.Fatalf("seq %d after %d", got[i], got[i-1])
				}
				if a, ok := actorOf[got[i]]; ok && a != actors[i] {
					t.Fatalf("seq %d exported actor %q, appended %q", got[i], actors[i], a)
				}
			}
			t.Logf("%d entries exported; %d appends and %d checkpoints during it", len(got), during, cw.ran)
			if cw.err != nil {
				t.Fatal(cw.err)
			}
			if cw.ran == 0 {
				t.Fatal("no checkpoint ran during the export")
			}
			if len(cw.busy) > 0 {
				t.Fatalf("checkpoints at writes %v found the WAL held: the export keeps a read open across its writes", cw.busy)
			}
			if len(cw.stalled) > 0 {
				t.Fatalf("no append landed between the checkpoints at writes %v: the export holds the writer back", cw.stalled)
			}
		})
	}
}

// cancelWriter cancels its context at its first write.
type cancelWriter struct {
	b      bytes.Buffer
	cancel context.CancelFunc
}

func (c *cancelWriter) Write(p []byte) (int, error) {
	c.cancel()
	return c.b.Write(p)
}

func TestExportStopsWithItsContext(t *testing.T) {
	s, _ := openTemp(t)
	es := appendAll(t, s, fixtures(1200))
	for _, format := range []string{"jsonl", "csv"} {
		ctx, cancel := context.WithCancel(context.Background())
		w := &cancelWriter{cancel: cancel}
		last, err := s.Export(ctx, w, format, Filter{})
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("%s: %v", format, err)
		}
		out := w.b.String()
		var got []int64
		if format == "jsonl" {
			for _, l := range strings.Split(strings.TrimSuffix(out, "\n"), "\n") {
				if strings.HasPrefix(l, `{"last"`) {
					t.Fatalf("a stopped export wrote the trailer %q", l)
				}
				var e jsonEntry
				if err := json.Unmarshal([]byte(l), &e); err != nil {
					t.Fatalf("line %q: %v", l, err)
				}
				got = append(got, e.Seq)
			}
		} else {
			for _, rec := range readCSV(t, out) {
				n, _ := strconv.ParseInt(rec[0], 10, 64)
				got = append(got, n)
			}
		}
		if len(got) == 0 || len(got) >= len(es) {
			t.Fatalf("%s: a stopped export wrote %d of %d entries", format, len(got), len(es))
		}
		if last != got[len(got)-1] {
			t.Fatalf("%s: last %d, the last entry written %d", format, last, got[len(got)-1])
		}
	}
	// A context already done writes nothing.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	var b bytes.Buffer
	if _, err := s.Export(ctx, &b, "csv", Filter{}); !errors.Is(err, context.Canceled) || b.Len() != 0 {
		t.Fatalf("a done context: %v, %d bytes", err, b.Len())
	}
}
