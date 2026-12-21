package api

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"hyperdrop/server/internal/auditlog"
	"hyperdrop/server/internal/metadb"
)

// auditT0 is the first seeded entry's hour.
var auditT0 = time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)

// auditSeedAt is the sixth seeded entry's time, which carries nanoseconds.
var auditSeedAt = auditT0.Add(6*time.Hour + 123456789)

const auditSeedShare = "AbCdEfGhJkMnPqRs"

// seededAudit is six entries, oldest first: seq 1 to 6 in a new file.
func seededAudit() []auditlog.Entry {
	return []auditlog.Entry{
		{At: auditT0.Add(1 * time.Hour), ActorKind: auditlog.KindUser, Actor: "alice", Address: "198.51.100.1",
			Via: auditlog.ViaToken, Action: auditlog.ActSignIn},
		{At: auditT0.Add(2 * time.Hour), ActorKind: auditlog.KindUser, Actor: "admin", Address: "198.51.100.2",
			Action: auditlog.ActUserCreated, Target: "bob"},
		{At: auditT0.Add(3 * time.Hour), ActorKind: auditlog.KindUser, Actor: "alice", Address: "198.51.100.1",
			Action: auditlog.ActShareCreated, ShareID: auditSeedShare, ShareName: "Quarterly Report",
			Detail: auditlog.ShareMade{Kind: "files", Links: true}},
		{At: auditT0.Add(4 * time.Hour), ActorKind: auditlog.KindVisitor, Address: "203.0.113.9", Via: auditlog.ViaLink,
			Action: auditlog.ActShareOpened, ShareID: auditSeedShare, ShareName: "Quarterly Report"},
		{At: auditT0.Add(5 * time.Hour), ActorKind: auditlog.KindUser, Actor: "bob", Address: "198.51.100.3",
			Action: auditlog.ActFileDownloaded, ShareID: auditSeedShare, ShareName: "Quarterly Report", FilePath: "=cmd.csv"},
		{At: auditSeedAt, ActorKind: auditlog.KindUser, Actor: "alice", Address: "198.51.100.1",
			Action: auditlog.ActShareCreated, ShareID: "ZyXwVuTsRqPoNmLk", ShareName: "Private notes",
			Detail: auditlog.ShareMade{Kind: "files"}},
	}
}

// seedAuditFile writes es into dir's audit file, creating it.
func seedAuditFile(t *testing.T, dir string, es []auditlog.Entry) {
	t.Helper()
	s, err := auditlog.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Append(es); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
}

// seededAuditFixture is an audit fixture, log off, over a file holding
// seededAudit.
func seededAuditFixture(t *testing.T) auditFixture {
	t.Helper()
	return newAuditFixtureWith(t, func(dir string, _ *metadb.DB) { seedAuditFile(t, dir, seededAudit()) })
}

type auditListOut struct {
	Entries    []json.RawMessage `json:"entries"`
	NextBefore int64             `json:"nextBefore"`
}

// listAudit is GET /api/audit?query by the seeded admin's device token.
func listAudit(t *testing.T, h http.Handler, query string) *httptest.ResponseRecorder {
	t.Helper()
	return doReq(t, h, "GET", "/api/audit?"+query, testToken, "")
}

// auditSeqs answers the seqs of a list answer, in its order, and its
// nextBefore.
func auditSeqs(t *testing.T, rec *httptest.ResponseRecorder) ([]int64, int64) {
	t.Helper()
	if rec.Code != http.StatusOK {
		t.Fatalf("list = %d %s", rec.Code, rec.Body)
	}
	var out auditListOut
	unmarshal(t, rec, &out)
	seqs := []int64{}
	for _, raw := range out.Entries {
		var e struct {
			Seq int64 `json:"seq"`
		}
		if err := json.Unmarshal(raw, &e); err != nil {
			t.Fatal(err)
		}
		seqs = append(seqs, e.Seq)
	}
	return seqs, out.NextBefore
}

func TestAuditList(t *testing.T) {
	t.Parallel()
	f := seededAuditFixture(t)
	want := func(query string, seqs []int64, next int64) {
		t.Helper()
		rec := listAudit(t, f.h, query)
		got, gotNext := auditSeqs(t, rec)
		if !slices.Equal(got, seqs) || gotNext != next {
			t.Errorf("GET /api/audit?%s = %v next %d, want %v next %d", query, got, gotNext, seqs, next)
		}
	}
	// Newest first; paging by nextBefore.
	want("", []int64{6, 5, 4, 3, 2, 1}, 0)
	want("limit=2", []int64{6, 5}, 5)
	want("limit=2&before=5", []int64{4, 3}, 3)
	want("limit=2&before=3", []int64{2, 1}, 0)
	want("limit=500", []int64{6, 5, 4, 3, 2, 1}, 0)
	want("limit=1", []int64{6}, 6)
	// Each filter, and filters combined with AND.
	want("actor=alice", []int64{6, 3, 1}, 0)
	want("address=203.0.113.9", []int64{4}, 0)
	want("share="+auditSeedShare, []int64{5, 4, 3}, 0)
	want("share=quarterly", []int64{5, 4, 3}, 0)
	want("action=sign-in", []int64{1}, 0)
	want("kind=access", []int64{5, 4}, 0)
	want("kind=admin", []int64{2}, 0)
	want("from="+url.QueryEscape(auditT0.Add(2*time.Hour).Format(time.RFC3339))+"&to="+url.QueryEscape(auditT0.Add(4*time.Hour).Format(time.RFC3339)), []int64{3, 2}, 0)
	want("outside=1", []int64{4, 3}, 0)
	want("outside=0", []int64{6, 5, 4, 3, 2, 1}, 0)
	want("actor=alice&kind=share", []int64{6, 3}, 0)
	want("actor=nobody", []int64{}, 0)

	for _, q := range []string{
		"limit=0", "limit=501", "limit=-1", "limit=x", "limit=",
		"before=-1", "before=x",
		"kind=everything", "from=yesterday", "to=2026-11-01", "outside=maybe",
		"foo=1", "after=1", "format=csv", "t=abc",
		"actor=a&actor=b",
		"actor=" + strings.Repeat("a", auditFilterTextMax+1),
	} {
		rec := listAudit(t, f.h, q)
		if rec.Code != http.StatusBadRequest || errCode(t, rec.Body.String()) != "bad-request" {
			t.Errorf("GET /api/audit?%s = %d %s, want 400 bad-request", q, rec.Code, rec.Body)
		}
	}

	rec := listAudit(t, f.h, "limit=1")
	if cc := rec.Header().Get("Cache-Control"); cc != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store", cc)
	}
	// at is RFC 3339 in UTC with its nanoseconds, a string.
	if want := `"at":"2026-11-01T06:00:00.123456789Z"`; !strings.Contains(rec.Body.String(), want) {
		t.Errorf("the list's at: %s, want %s", rec.Body, want)
	}
	if !strings.Contains(rec.Body.String(), `"nextBefore":6`) {
		t.Errorf("a page with more after it: %s, want nextBefore", rec.Body)
	}
	if rec := listAudit(t, f.h, "actor=nobody"); strings.TrimSpace(rec.Body.String()) != `{"entries":[]}` {
		t.Errorf("an empty answer: %s, want {\"entries\":[]}", rec.Body)
	}
}

// The list, the CSV and the JSON Lines write the same at, to the
// nanosecond.
func TestAuditAtIsOneFormat(t *testing.T) {
	t.Parallel()
	f := seededAuditFixture(t)
	const want = "2026-11-01T06:00:00.123456789Z"
	var list struct {
		Entries []struct {
			At string `json:"at"`
		} `json:"entries"`
	}
	unmarshal(t, listAudit(t, f.h, "limit=1"), &list)
	if len(list.Entries) != 1 || list.Entries[0].At != want {
		t.Fatalf("the list's at = %+v, want %s", list.Entries, want)
	}
	if at, err := time.Parse(time.RFC3339Nano, list.Entries[0].At); err != nil || !at.Equal(auditSeedAt) {
		t.Fatalf("the list's at reads as %v %v, want %v", at, err, auditSeedAt)
	}
	jl := exportAudit(t, f.h, "format=jsonl&after=5")
	lines := strings.Split(strings.TrimSpace(jl.Body.String()), "\n")
	var line struct {
		At string `json:"at"`
	}
	if err := json.Unmarshal([]byte(lines[0]), &line); err != nil || line.At != want {
		t.Fatalf("the JSON Lines at = %q %v, want %s", line.At, err, want)
	}
	rows := csvRows(t, exportAudit(t, f.h, "format=csv&after=5"))
	if rows[1][1] != want {
		t.Fatalf("the CSV at = %q, want %s", rows[1][1], want)
	}
}

// exportAudit is GET /api/audit/export?query by the seeded admin's device
// token, answered 200.
func exportAudit(t *testing.T, h http.Handler, query string) *httptest.ResponseRecorder {
	t.Helper()
	rec := doReq(t, h, "GET", "/api/audit/export?"+query, testToken, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("export ?%s = %d %s", query, rec.Code, rec.Body)
	}
	return rec
}

func csvRows(t *testing.T, rec *httptest.ResponseRecorder) [][]string {
	t.Helper()
	rows, err := csv.NewReader(bytes.NewReader(rec.Body.Bytes())).ReadAll()
	if err != nil {
		t.Fatalf("the CSV export does not read: %v\n%s", err, rec.Body)
	}
	return rows
}

// jsonlSeqs answers the seqs of a JSON Lines export and its trailer's last.
func jsonlSeqs(t *testing.T, body string) ([]int64, int64) {
	t.Helper()
	if !strings.HasSuffix(body, "\n") {
		t.Fatalf("the JSON Lines export does not end in a line: %q", body)
	}
	lines := strings.Split(strings.TrimSuffix(body, "\n"), "\n")
	var trailer struct {
		Last *int64 `json:"last"`
	}
	if err := json.Unmarshal([]byte(lines[len(lines)-1]), &trailer); err != nil || trailer.Last == nil {
		t.Fatalf("the JSON Lines export ends without its trailer: %q", body)
	}
	seqs := []int64{}
	for _, l := range lines[:len(lines)-1] {
		var e struct {
			Seq int64 `json:"seq"`
		}
		if err := json.Unmarshal([]byte(l), &e); err != nil {
			t.Fatal(err)
		}
		seqs = append(seqs, e.Seq)
	}
	return seqs, *trailer.Last
}

// wantExportHeaders checks an export's download headers.
func wantExportHeaders(t *testing.T, rec *httptest.ResponseRecorder, format string) {
	t.Helper()
	ctype := map[string]string{"csv": "text/csv; charset=utf-8", "jsonl": "application/jsonl; charset=utf-8"}[format]
	if got := rec.Header().Get("Content-Type"); got != ctype {
		t.Errorf("Content-Type = %q, want %q", got, ctype)
	}
	if got := rec.Header().Get("Content-Disposition"); !strings.HasPrefix(got, "attachment; filename=") || !strings.HasSuffix(got, "."+format+`"`) {
		t.Errorf("Content-Disposition = %q, want an attachment named .%s", got, format)
	}
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store", got)
	}
}

func TestAuditExport(t *testing.T) {
	t.Parallel()
	f := seededAuditFixture(t)
	auditOn(t, f.hd)

	rec := exportAudit(t, f.h, "format=csv")
	wantExportHeaders(t, rec, "csv")
	rows := csvRows(t, rec)
	if strings.Join(rows[0], ",") != "seq,at,actorKind,actor,address,agent,visitor,via,action,result,shareId,shareName,filePath,fileSlug,target,detail" {
		t.Fatalf("the CSV header = %v", rows[0])
	}
	if len(rows) < 7 || rows[1][0] != "1" || rows[6][0] != "6" || rows[5][12] != "'=cmd.csv" {
		t.Fatalf("the CSV export = %v, want seq 1 to 6 oldest first, the formula cell guarded", rows)
	}

	rec = exportAudit(t, f.h, "format=jsonl&after=3&kind=share")
	wantExportHeaders(t, rec, "jsonl")
	if seqs, last := jsonlSeqs(t, rec.Body.String()); !slices.Equal(seqs, []int64{6}) || last != 6 {
		t.Fatalf("the JSON Lines export = %v last %d, want [6] last 6", seqs, last)
	}
	got := f.waitFor(t, auditlog.ActAuditExported)
	var exported []auditlog.Entry
	for _, e := range got {
		if e.Action == auditlog.ActAuditExported {
			exported = append(exported, e)
		}
	}
	deadline := time.Now().Add(10 * time.Second)
	for len(exported) < 2 && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
		exported = exported[:0]
		for _, e := range f.entries(t) {
			if e.Action == auditlog.ActAuditExported {
				exported = append(exported, e)
			}
		}
	}
	if len(exported) != 2 {
		t.Fatalf("audit-exported entries = %+v, want one per export", exported)
	}
	e := exported[1]
	d, ok := e.Detail.(auditlog.Exported)
	if !ok || !reflect.DeepEqual(d, auditlog.Exported{Format: "jsonl", Filters: []string{"after", "kind"}, After: 3, Kind: auditlog.GroupShare}) ||
		e.Actor != metadb.DefaultAdminName || e.Via != auditlog.ViaToken || e.Result != "ok" {
		t.Fatalf("the audit-exported entry = %+v %+v", e, e.Detail)
	}

	for _, q := range []string{
		"", "format=xml", "format=csv&after=-1", "format=csv&after=x", "format=csv&limit=5",
		"format=csv&before=3", "format=csv&foo=1", "format=csv&format=jsonl", "format=csv&kind=x",
	} {
		rec := doReq(t, f.h, "GET", "/api/audit/export?"+q, testToken, "")
		if rec.Code != http.StatusBadRequest || errCode(t, rec.Body.String()) != "bad-request" {
			t.Errorf("export ?%s = %d %s, want 400 bad-request", q, rec.Code, rec.Body)
		}
	}
}

// An export's entry names the filters it ran with and keeps none of their
// free text: a value pasted into the actor, address or share filter never
// reaches the file, and a share id the file names is kept.
func TestAnExportKeepsNoFilterText(t *testing.T) {
	t.Parallel()
	f := seededAuditFixture(t)
	auditOn(t, f.hd)
	const pasted = "hdsecretPastedValue"
	exportAudit(t, f.h, "format=csv&actor="+pasted+"&address="+pasted+"&share="+pasted+"&action="+pasted+"&outside=1")
	exportAudit(t, f.h, "format=csv&share="+auditSeedShare+"&action="+auditlog.ActFileDownloaded+"&from=2026-11-01T00:00:00Z")
	var exported []auditlog.Exported
	deadline := time.Now().Add(10 * time.Second)
	for len(exported) < 2 && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
		exported = exported[:0]
		for _, e := range f.entries(t) {
			if d, ok := e.Detail.(auditlog.Exported); ok {
				exported = append(exported, d)
			}
		}
	}
	from := time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
	want := []auditlog.Exported{
		{Format: "csv", Filters: []string{"actor", "address", "share", "action", "outside"}},
		{Format: "csv", Filters: []string{"share", "action", "from"}, Share: auditSeedShare, Action: auditlog.ActFileDownloaded, From: from},
	}
	if !reflect.DeepEqual(exported, want) {
		t.Fatalf("the audit-exported details = %+v, want %+v", exported, want)
	}
	all, err := json.Marshal(f.entries(t))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(all), pasted) {
		t.Fatalf("an entry holds the pasted filter value: %s", all)
	}
}

// One export runs at a time; a second is told to come back.
func TestASecondExportWaits(t *testing.T) {
	t.Parallel()
	f := seededAuditFixture(t)
	entered, release := make(chan struct{}), make(chan struct{})
	f.hd.exportAudit = func(ctx context.Context, s *auditlog.Store, w io.Writer, format string, flt auditlog.Filter) (int64, error) {
		close(entered)
		<-release
		return s.Export(ctx, w, format, flt)
	}
	done := make(chan *httptest.ResponseRecorder)
	go func() { done <- doReq(t, f.h, "GET", "/api/audit/export?format=csv", testToken, "") }()
	select {
	case <-entered:
	case rec := <-done:
		t.Fatalf("the first export ended before it began exporting: %d %s", rec.Code, rec.Body)
	case <-time.After(10 * time.Second):
		t.Fatal("the first export did not begin within 10 s")
	}
	rec := doReq(t, f.h, "GET", "/api/audit/export?format=jsonl", testToken, "")
	if rec.Code != http.StatusTooManyRequests || errCode(t, rec.Body.String()) != "audit-export-running" || rec.Header().Get("Retry-After") == "" {
		t.Errorf("a second export while one runs = %d %s Retry-After %q, want 429 audit-export-running with Retry-After",
			rec.Code, rec.Body, rec.Header().Get("Retry-After"))
	}
	close(release)
	if rec := <-done; rec.Code != http.StatusOK {
		t.Fatalf("the first export = %d %s", rec.Code, rec.Body)
	}
	f.hd.exportAudit = nil
	exportAudit(t, f.h, "format=jsonl")
}

// An export that fails after its first byte never ends as a complete
// response, since a CSV cut at a page's end reads as whole; one that fails
// before it answers an error.
func TestAFailingExportIsCut(t *testing.T) {
	t.Parallel()
	f := seededAuditFixture(t)
	broken := errors.New("the file broke")
	// A first page large enough to leave the server, compressed or not.
	page := make([]byte, 256<<10)
	if _, err := rand.Read(page); err != nil {
		t.Fatal(err)
	}
	f.hd.exportAudit = func(_ context.Context, _ *auditlog.Store, w io.Writer, _ string, _ auditlog.Filter) (int64, error) {
		if _, err := w.Write([]byte(hex.EncodeToString(page))); err != nil {
			return 0, err
		}
		return 1, broken
	}
	srv := httptest.NewServer(f.h)
	defer srv.Close()
	for _, format := range []string{"csv", "jsonl"} {
		for _, enc := range []string{"identity", "gzip"} {
			req, err := http.NewRequest("GET", srv.URL+"/api/audit/export?format="+format, nil)
			if err != nil {
				t.Fatal(err)
			}
			req.Host = "example.com"
			req.Header.Set("Authorization", "Bearer "+testToken)
			req.Header.Set("Accept-Encoding", enc)
			resp, err := srv.Client().Do(req)
			if err != nil {
				t.Fatalf("%s export, %s: %v, want the response begun", format, enc, err)
			}
			body, err := io.ReadAll(resp.Body)
			resp.Body.Close()
			if resp.StatusCode != http.StatusOK || len(body) == 0 || err == nil {
				t.Errorf("%s export, %s, that failed after its first byte = %d, %d bytes, %v; want a body cut short",
					format, enc, resp.StatusCode, len(body), err)
			}
		}
	}

	f.hd.exportAudit = func(context.Context, *auditlog.Store, io.Writer, string, auditlog.Filter) (int64, error) {
		return 0, broken
	}
	rec := doReq(t, f.h, "GET", "/api/audit/export?format=csv", testToken, "")
	if rec.Code != http.StatusServiceUnavailable || errCode(t, rec.Body.String()) != "audit-log-unavailable" ||
		rec.Header().Get("Content-Disposition") != "" {
		t.Fatalf("an export that failed before its first byte = %d %v %s, want 503 audit-log-unavailable and no attachment",
			rec.Code, rec.Header(), rec.Body)
	}
	// The slot is free again.
	f.hd.exportAudit = nil
	exportAudit(t, f.h, "format=csv")
}

func TestReadingWithTheLogOff(t *testing.T) {
	t.Parallel()
	f := newAuditFixture(t)
	if rec := listAudit(t, f.h, ""); rec.Code != http.StatusOK || strings.TrimSpace(rec.Body.String()) != `{"entries":[]}` {
		t.Fatalf("the list with no file = %d %s, want 200 and no entries", rec.Code, rec.Body)
	}
	rec := exportAudit(t, f.h, "format=csv")
	wantExportHeaders(t, rec, "csv")
	if rows := csvRows(t, rec); len(rows) != 1 || rows[0][0] != "seq" {
		t.Fatalf("the CSV export with no file = %q, want the header alone", rec.Body)
	}
	if body := exportAudit(t, f.h, "format=jsonl").Body.String(); body != "{\"last\":0}\n" {
		t.Fatalf("the JSON Lines export with no file = %q, want the trailer alone", body)
	}
	if body := exportAudit(t, f.h, "format=jsonl&after=9").Body.String(); body != "{\"last\":9}\n" {
		t.Fatalf("the JSON Lines export after 9 with no file = %q, want last 9", body)
	}
	if f.fileExists(t) {
		t.Fatal("reading with the log off created the file")
	}

	// Off with old entries: they are answered, and reading them records
	// nothing.
	g := seededAuditFixture(t)
	before := len(g.entries(t))
	if seqs, _ := auditSeqs(t, listAudit(t, g.h, "")); len(seqs) != before || seqs[0] != int64(before) {
		t.Fatalf("the list with the log off = %v, want the %d entries", seqs, before)
	}
	if seqs, last := jsonlSeqs(t, exportAudit(t, g.h, "format=jsonl").Body.String()); len(seqs) != before || last != int64(before) {
		t.Fatalf("the export with the log off = %v last %d, want the %d entries", seqs, last, before)
	}
	if after := len(g.entries(t)); after != before {
		t.Fatalf("reading with the log off wrote %d entries", after-before)
	}
}

// mintAuditTicket asks for an export ticket with session and body, and
// answers its URL.
func mintAuditTicket(t *testing.T, f webFixture, session, body string) string {
	t.Helper()
	rec := f.req(t, "POST", "/api/audit/export-ticket", session, body)
	if rec.Code != http.StatusOK {
		t.Fatalf("export ticket = %d %s", rec.Code, rec.Body)
	}
	if cc := rec.Header().Get("Cache-Control"); cc != "no-store" {
		t.Errorf("the ticket's Cache-Control = %q, want no-store", cc)
	}
	var out map[string]string
	unmarshal(t, rec, &out)
	u, ok := out["url"]
	if !ok || len(out) != 1 || !strings.HasPrefix(u, "/api/audit/export?t=") {
		t.Fatalf("export ticket answer = %s", rec.Body)
	}
	return u
}

// ticketOf is the ticket in an export URL.
func ticketOf(t *testing.T, u string) string {
	t.Helper()
	parsed, err := url.Parse(u)
	if err != nil {
		t.Fatal(err)
	}
	return parsed.Query().Get("t")
}

func TestAuditExportTicket(t *testing.T) {
	t.Parallel()
	f := newWebFixture(t, true)
	seedAuditFile(t, f.dir, seededAudit())
	auditOn(t, f.hd)
	session := elevatedAdmin(t, f)
	var tickets []string

	u := mintAuditTicket(t, f, session, `{"format":"jsonl","kind":"share","after":3}`)
	tickets = append(tickets, ticketOf(t, u))
	if raw, _ := base64.RawURLEncoding.DecodeString(ticketOf(t, u)); len(raw) != 32 {
		t.Fatalf("the ticket is %d bytes, want 32", len(raw))
	}
	// The browser's navigation carries the session cookie; the ticket alone
	// is read.
	rec := f.req(t, "GET", u, session, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("spending the ticket = %d %s", rec.Code, rec.Body)
	}
	wantExportHeaders(t, rec, "jsonl")
	if seqs, last := jsonlSeqs(t, rec.Body.String()); !slices.Equal(seqs, []int64{6}) || last != 6 {
		t.Fatalf("the ticket's export = %v last %d, want its own filter: [6] last 6", seqs, last)
	}
	wantRefusal(t, "a second spend", f.req(t, "GET", u, "", ""), http.StatusNotFound, "not-found")

	// A ticket names its own filter: a parameter beside it is refused, and
	// leaves it unspent.
	u = mintAuditTicket(t, f, session, `{"format":"csv","actor":"alice","outside":true,"from":"2026-11-01T00:00:00Z","to":"2026-11-02T00:00:00Z","address":"198.51.100.1","share":"quarterly","action":"share-created"}`)
	tickets = append(tickets, ticketOf(t, u))
	wantRefusal(t, "a parameter beside the ticket", f.req(t, "GET", u+"&format=jsonl", "", ""), http.StatusBadRequest, "bad-request")
	rec = f.req(t, "GET", u, "", "")
	wantExportHeaders(t, rec, "csv")
	if rows := csvRows(t, rec); len(rows) != 2 || rows[1][0] != "3" {
		t.Fatalf("the CSV ticket's export = %v, want seq 3 alone", rows)
	}

	// A ticket past its two minutes.
	u = mintAuditTicket(t, f, session, `{"format":"csv"}`)
	tickets = append(tickets, ticketOf(t, u))
	f.hd.auditTickets.mu.Lock()
	k := f.hd.auditTickets.m[ticketOf(t, u)]
	k.until = time.Now().Add(-time.Second)
	f.hd.auditTickets.m[ticketOf(t, u)] = k
	f.hd.auditTickets.mu.Unlock()
	wantRefusal(t, "an expired ticket", f.req(t, "GET", u, "", ""), http.StatusNotFound, "not-found")
	wantRefusal(t, "no such ticket", f.req(t, "GET", "/api/audit/export?t=AAAA", "", ""), http.StatusNotFound, "not-found")
	wantRefusal(t, "an empty ticket", f.req(t, "GET", "/api/audit/export?t=", "", ""), http.StatusNotFound, "not-found")

	// One whose issuing session signed out.
	other := elevatedAdmin(t, f)
	u = mintAuditTicket(t, f, other, `{"format":"csv"}`)
	tickets = append(tickets, ticketOf(t, u))
	if rec := f.req(t, "DELETE", "/api/web/session", other, ""); rec.Code/100 != 2 {
		t.Fatalf("sign-out = %d %s", rec.Code, rec.Body)
	}
	wantRefusal(t, "a ticket of a signed-out session", f.req(t, "GET", u, "", ""), http.StatusNotFound, "not-found")

	// A body the route does not take.
	for _, body := range []string{
		`{}`, `{"format":"pdf"}`, `{"format":"csv","after":-1}`, `{"format":"csv","kind":"x"}`,
		`{"format":"csv","from":"yesterday"}`, `{"format":"csv","limit":5}`, `{"format":"csv","before":5}`,
		`{"format":"csv","actor":"` + strings.Repeat("a", auditFilterTextMax+1) + `"}`,
	} {
		if rec := f.req(t, "POST", "/api/audit/export-ticket", session, body); rec.Code != http.StatusBadRequest {
			t.Errorf("export ticket %s = %d %s, want 400", body, rec.Code, rec.Body)
		}
	}

	// The tickets of one account are bounded.
	for range auditTicketsPerUser - f.hd.auditTickets.perUser[metadb.DefaultAdminName] {
		tickets = append(tickets, ticketOf(t, mintAuditTicket(t, f, session, `{"format":"csv"}`)))
	}
	rec = f.req(t, "POST", "/api/audit/export-ticket", session, `{"format":"csv"}`)
	if rec.Code != http.StatusTooManyRequests || errCode(t, rec.Body.String()) != "too-many-tickets" || rec.Header().Get("Retry-After") == "" {
		t.Fatalf("a ticket past the account's bound = %d %s, want 429 too-many-tickets", rec.Code, rec.Body)
	}

	// One whose account is no longer an administrator.
	u = "/api/audit/export?t=" + tickets[len(tickets)-1]
	execRaw(t, f.dir, `UPDATE users SET role = 'user' WHERE username = ?`, metadb.DefaultAdminName)
	wantRefusal(t, "a demoted account's ticket", f.req(t, "GET", u, "", ""), http.StatusNotFound, "not-found")

	// No entry holds a ticket, and a ticket's export is recorded as one.
	var byTicket *auditlog.Entry
	deadline := time.Now().Add(10 * time.Second)
	for byTicket == nil && time.Now().Before(deadline) {
		for _, e := range f.hdEntries(t) {
			if e.Action == auditlog.ActAuditExported {
				byTicket = &e
				break
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	if byTicket == nil || byTicket.Via != auditlog.ViaTicket || byTicket.Actor != metadb.DefaultAdminName {
		t.Fatalf("the ticket's audit-exported entry = %+v", byTicket)
	}
	all, err := json.Marshal(f.hdEntries(t))
	if err != nil {
		t.Fatal(err)
	}
	for _, tk := range tickets {
		if strings.Contains(string(all), tk) {
			t.Fatalf("an entry holds the ticket %s", tk)
		}
	}
}

// hdEntries answers every entry in the web fixture's file, oldest first.
func (f webFixture) hdEntries(t *testing.T) []auditlog.Entry {
	t.Helper()
	return auditFixture{log: f.hd.auditLog}.entries(t)
}

func TestAuditReadsNeedElevation(t *testing.T) {
	t.Parallel()
	f := newWebFixture(t, true)
	seedAuditFile(t, f.dir, seededAudit())
	session := f.signInAs(t, metadb.DefaultAdminName, testAdminPassword)
	wantRefusal(t, "the list from an unelevated session", f.req(t, "GET", "/api/audit", session, ""), http.StatusForbidden, "web-elevation-required")
	wantRefusal(t, "a ticket from an unelevated session", f.req(t, "POST", "/api/audit/export-ticket", session, `{"format":"csv"}`), http.StatusForbidden, "web-elevation-required")
	if rec := f.req(t, "POST", "/api/web/session/elevate", session, `{"currentPassword":"`+testAdminPassword+`"`+seededAdminTOTP(t)+`}`); rec.Code != http.StatusOK {
		t.Fatalf("elevate = %d %s", rec.Code, rec.Body)
	}
	if rec := f.req(t, "GET", "/api/audit", session, ""); rec.Code != http.StatusOK {
		t.Fatalf("the list from an elevated session = %d %s", rec.Code, rec.Body)
	}
	mintAuditTicket(t, f, session, `{"format":"csv"}`)
	// The export never takes the web session, elevated or not.
	wantRefusal(t, "the export by the web session", f.req(t, "GET", "/api/audit/export?format=csv", session, ""), http.StatusUnauthorized, "web-session-refused")
	// An elevation that has run out asks again.
	execRaw(t, f.dir, `UPDATE tokens SET elevated_until = ? WHERE kind = 'web'`, time.Now().Add(-time.Second).UnixNano())
	wantRefusal(t, "the list after the elevation ran out", f.req(t, "GET", "/api/audit", session, ""), http.StatusForbidden, "web-elevation-required")

	// A device token reads with the bearer alone.
	if rec := doReq(t, f.h, "GET", "/api/audit", testToken, ""); rec.Code != http.StatusOK {
		t.Fatalf("the list by a device token = %d %s", rec.Code, rec.Body)
	}
	if rec := doReq(t, f.h, "POST", "/api/audit/export-ticket", testToken, `{"format":"csv"}`); rec.Code != http.StatusOK {
		t.Fatalf("a ticket by a device token = %d %s", rec.Code, rec.Body)
	}
	if rec := doReq(t, f.h, "GET", "/api/audit/export?format=csv", testToken, ""); rec.Code != http.StatusOK {
		t.Fatalf("the export by a device token = %d %s", rec.Code, rec.Body)
	}

	// Not an administrator.
	alice := f.signIn(t, false)
	for _, rec := range []*httptest.ResponseRecorder{
		doReq(t, f.h, "GET", "/api/audit", f.aliceDevice, ""),
		doReq(t, f.h, "POST", "/api/audit/export-ticket", f.aliceDevice, `{"format":"csv"}`),
		doReq(t, f.h, "GET", "/api/audit/export?format=csv", f.aliceDevice, ""),
		f.req(t, "GET", "/api/audit", alice, ""),
	} {
		if rec.Code != http.StatusForbidden || errCode(t, rec.Body.String()) != "" {
			t.Errorf("a user on an audit route = %d %s, want 403 admin only", rec.Code, rec.Body)
		}
	}

	// An administrator who owes a second factor.
	h, _ := restrictedAdminAPI(t)
	wantSetupRequired(t, "the list", doReq(t, h, "GET", "/api/audit", testToken, ""))
	wantSetupRequired(t, "a ticket", doReq(t, h, "POST", "/api/audit/export-ticket", testToken, `{"format":"csv"}`))
	wantSetupRequired(t, "the export", doReq(t, h, "GET", "/api/audit/export?format=csv", testToken, ""))
}

// A ticket minted before its account came to owe a second factor is
// refused.
func TestAnAuditTicketOfAnAccountOwingASecondFactor(t *testing.T) {
	t.Parallel()
	f := newWebFixture(t, true)
	u := mintAuditTicket(t, f, elevatedAdmin(t, f), `{"format":"csv"}`)
	clearSeededAdminTOTP(t, f.db)
	wantRefusal(t, "the ticket", f.req(t, "GET", u, "", ""), http.StatusNotFound, "not-found")
}

func FuzzAuditQuery(f *testing.F) {
	for _, s := range []string{
		"", "limit=2&before=5", "actor=alice&kind=share", "format=csv&after=3&outside=1",
		"from=2026-11-01T00:00:00Z&to=2026-11-02T00:00:00.5Z", "limit=-1", "after=99999999999999999999",
		"actor=%00%FF", "kind=access&kind=share",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		q, err := url.ParseQuery(raw)
		if err != nil {
			return
		}
		if flt, err := parseAuditList(q); err == nil {
			if flt.Limit < 1 || flt.Limit > auditlog.QueryMax || flt.Before < 0 || flt.After != 0 {
				t.Fatalf("list %q read as %+v", raw, flt)
			}
		}
		if req, err := parseAuditExport(q); err == nil {
			if (req.Format != auditlog.FormatCSV && req.Format != auditlog.FormatJSONL) || req.Filter.After < 0 ||
				req.Filter.Before != 0 || req.Filter.Limit != 0 {
				t.Fatalf("export %q read as %+v", raw, req)
			}
		}
		var body auditExportBody
		if decodeRequest([]byte(raw), &body) == nil {
			if req, err := body.request(); err == nil && req.Filter.After < 0 {
				t.Fatalf("body %q read as %+v", raw, req)
			}
		}
	})
}

// A HEAD of the export is refused before its ticket is looked up: the
// ticket stays live, nothing streams and no audit-exported is written.
func TestAuditExportRefusesHead(t *testing.T) {
	t.Parallel()
	f := newWebFixture(t, true)
	seedAuditFile(t, f.dir, seededAudit())
	auditOn(t, f.hd)
	session := elevatedAdmin(t, f)
	u := mintAuditTicket(t, f, session, `{"format":"csv"}`)
	for _, q := range []struct {
		what, target, token string
	}{
		{"a ticket's HEAD", u, ""},
		{"a bearer's HEAD", "/api/audit/export?format=csv", testToken},
		{"a HEAD with a ticket that names nothing", "/api/audit/export?t=nothing", ""},
	} {
		rec := doReq(t, f.h, "HEAD", q.target, q.token, "")
		if rec.Code != http.StatusMethodNotAllowed || rec.Header().Get("Allow") != "GET" || rec.Body.Len() != 0 {
			t.Fatalf("%s = %d Allow %q body %d bytes, want 405 Allow GET and no body", q.what, rec.Code, rec.Header().Get("Allow"), rec.Body.Len())
		}
	}
	rec := f.req(t, "GET", u, "", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("the ticket after a HEAD = %d %s, want it still live", rec.Code, rec.Body)
	}
	var exported int
	deadline := time.Now().Add(10 * time.Second)
	for exported == 0 && time.Now().Before(deadline) {
		exported = 0
		for _, e := range f.hdEntries(t) {
			if e.Action == auditlog.ActAuditExported {
				exported++
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	if exported != 1 {
		t.Fatalf("%d audit-exported entries, want only the GET's", exported)
	}
}

func TestAHandoffSessionReadsTheAuditLogButWritesNothingUnelevated(t *testing.T) {
	t.Parallel()
	f := newWebFixture(t, true)
	seedAuditFile(t, f.dir, seededAudit())
	h := mintHandoff(t, f, testToken, `{"path":"/app/admin/audit"}`)
	code, body, session := redeemHandoff(t, f, h.Code, true)
	if code != http.StatusOK || session == "" {
		t.Fatalf("redeem: %d %s", code, body)
	}
	if rec := f.req(t, "GET", "/api/web/session", session, ""); !strings.Contains(rec.Body.String(), `"openedFromApp":true`) {
		t.Fatalf("the session info names no hand-off: %d %s", rec.Code, rec.Body)
	}
	if typed := f.signInAs(t, metadb.DefaultAdminName, testAdminPassword); strings.Contains(f.req(t, "GET", "/api/web/session", typed, "").Body.String(), "openedFromApp") {
		t.Fatal("a typed sign-in's session claims a hand-off")
	}
	// The device token that opened it reads the log with the bearer alone,
	// and so does the session.
	if rec := f.req(t, "GET", "/api/audit", session, ""); rec.Code != http.StatusOK {
		t.Fatalf("the list from a hand-off session = %d %s", rec.Code, rec.Body)
	}
	// An export ticket is an admin POST, which asks the elevation as every
	// admin write from the web does.
	wantRefusal(t, "a ticket from a hand-off session", f.req(t, "POST", "/api/audit/export-ticket", session, `{"format":"csv"}`), http.StatusForbidden, "web-elevation-required")
	// An admin write still asks the elevation.
	wantRefusal(t, "an admin write from a hand-off session",
		f.req(t, "POST", "/api/users", session, `{"username":"bob","password":"a-long-password-1"}`),
		http.StatusForbidden, "web-elevation-required")
	// A typed sign-in's unelevated session still asks it before it reads.
	typed := f.signInAs(t, metadb.DefaultAdminName, testAdminPassword)
	wantRefusal(t, "the list from a typed, unelevated session", f.req(t, "GET", "/api/audit", typed, ""), http.StatusForbidden, "web-elevation-required")
}
