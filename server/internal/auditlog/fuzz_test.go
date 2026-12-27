package auditlog

import (
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"io"
	"strconv"
	"strings"
	"testing"
	"time"
)

// FuzzCSV puts arbitrary text in every text field of two entries, one with a
// detail of a kind this build does not know, and checks that the CSV parses
// back to a header and two records whose cells tell the text with no cell
// beginning as a formula, and that JSON Lines is three lines telling the same
// text.
func FuzzCSV(f *testing.F) {
	for _, n := range hostileNames {
		f.Add(n, "=x", "-1")
	}
	f.Add("@a", "+b", `{"k":" "}`)
	f.Add("\r", "\r\n", "\"\r\n\"")
	f.Fuzz(func(t *testing.T, a, b, c string) {
		at := time.Unix(1_800_000_000, 1).UTC()
		e1 := Entry{Seq: 1, At: at, ActorKind: a, Actor: b, Address: c, Agent: a, Visitor: b, Via: c, Action: a,
			Result: b, ShareID: c, ShareName: a, FilePath: b, FileSlug: c, Target: a,
			Detail: FieldChanged{Field: a, Old: b, New: c}}
		e2 := Entry{Seq: 2, At: at, ActorKind: c, Actor: a, Address: b, Agent: c, Visitor: a, Via: b, Action: c,
			Result: a, ShareID: b, ShareName: c, FilePath: a, FileSlug: b, Target: c}
		if json.Valid([]byte(c)) {
			e2.Detail = Unknown{raw: []byte(c)}
		}
		entries := []Entry{e1, e2}

		var out bytes.Buffer
		enc, err := newEncoder(&out, "csv")
		if err != nil {
			t.Fatal(err)
		}
		for i := range entries {
			if err := enc.entry(&entries[i]); err != nil {
				t.Fatal(err)
			}
		}
		if err := enc.end(2); err != nil {
			t.Fatal(err)
		}
		r := csv.NewReader(bytes.NewReader(out.Bytes()))
		r.FieldsPerRecord = len(exportHeader)
		recs, err := r.ReadAll()
		if err != nil {
			t.Fatalf("the CSV does not parse: %v\n%q", err, out.String())
		}
		if len(recs) != 3 {
			t.Fatalf("two entries made %d records", len(recs)-1)
		}
		for _, rec := range recs {
			for _, cell := range rec {
				if cell != "" && strings.ContainsRune("=+-@\t\r", rune(cell[0])) {
					t.Fatalf("a cell begins as a formula: %q", cell)
				}
			}
		}
		crlf := strings.NewReplacer("\r\n", "\n")
		for i, e := range entries {
			rec := recs[i+1]
			texts := []string{e.ActorKind, e.Actor, e.Address, e.Agent, e.Visitor, e.Via, e.Action, e.Result,
				e.ShareID, e.ShareName, e.FilePath, e.FileSlug, e.Target}
			for j, text := range texts {
				if want := crlf.Replace(guarded(toValid(text))); rec[j+2] != want {
					t.Fatalf("entry %d %s: %q told as %q", i, exportHeader[j+2], text, rec[j+2])
				}
			}
			if rec[0] != strconv.FormatInt(e.Seq, 10) {
				t.Fatalf("seq %q", rec[0])
			}
		}

		out.Reset()
		if enc, err = newEncoder(&out, "jsonl"); err != nil {
			t.Fatal(err)
		}
		for i := range entries {
			if err := enc.entry(&entries[i]); err != nil {
				t.Fatal(err)
			}
		}
		if err := enc.end(2); err != nil {
			t.Fatal(err)
		}
		lines := strings.Split(strings.TrimSuffix(out.String(), "\n"), "\n")
		if len(lines) != 3 || lines[2] != `{"last":2}` {
			t.Fatalf("two entries made %d lines: %q", len(lines), out.String())
		}
		for i, e := range entries {
			var j jsonEntry
			if err := json.Unmarshal([]byte(lines[i]), &j); err != nil {
				t.Fatalf("line %q: %v", lines[i], err)
			}
			if j.ShareName != toValid(e.ShareName) || j.Target != toValid(e.Target) || j.Agent != toValid(e.Agent) {
				t.Fatalf("JSON Lines told %q, %q, %q", j.ShareName, j.Target, j.Agent)
			}
			// The CSV's detail cell and JSON Lines' detail are the same JSON.
			cell := unguard(recs[i+1][15])
			if e.Detail == nil {
				if cell != "" || string(j.Detail) != "null" {
					t.Fatalf("no detail told as %q and %s", cell, j.Detail)
				}
				continue
			}
			if !sameJSON(t, []byte(cell), j.Detail) {
				t.Fatalf("detail %q in the CSV, %s in JSON Lines", cell, j.Detail)
			}
		}
	})
}

// FuzzFilter runs Query and Export with arbitrary filter text, cursors and
// times: neither errors out of SQL or panics.
func FuzzFilter(f *testing.F) {
	f.Add("alice", "192.0.2.1", "Q3", ActSignIn, GroupSecurity, int64(0), int64(0), int64(0), int64(0), false)
	f.Add("%", "_", "\x00", "'; DROP TABLE events; --", "no-such", int64(-1), int64(-5), int64(-1<<62), int64(1<<62), true)
	f.Add("a\x00b", "\xff", "%_\\", "", GroupAccess, int64(1<<62), int64(3), int64(0), int64(-1), false)
	dir := f.TempDir()
	s, err := Open(dir)
	if err != nil {
		f.Fatal(err)
	}
	defer s.Close()
	if err := s.Append(fixtures(20)); err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, actor, address, share, action, group string, before, after, from, to int64, outside bool) {
		flt := Filter{Before: before, After: after, Actor: actor, Address: address, Share: share, Action: action,
			Group: group, Outside: outside}
		if from != 0 {
			flt.From = time.Unix(from, 0)
		}
		if to != 0 {
			flt.To = time.Unix(to, 0)
		}
		if _, _, err := s.Query(flt); err != nil {
			t.Fatalf("query %+v: %v", flt, err)
		}
		for _, format := range []string{"csv", "jsonl"} {
			if _, err := s.Export(context.Background(), io.Discard, format, flt); err != nil {
				t.Fatalf("export %s %+v: %v", format, flt, err)
			}
		}
	})
}
