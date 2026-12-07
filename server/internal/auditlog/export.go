package auditlog

import (
	"bufio"
	"bytes"
	"context"
	"database/sql"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// The export formats Export writes.
const (
	FormatCSV   = "csv"
	FormatJSONL = "jsonl"
)

// exportColumns is the CSV header: the Entry's JSON keys, in their order.
var exportColumns = []string{"seq", "at", "actorKind", "actor", "address", "agent", "visitor", "via", "action",
	"result", "shareId", "shareName", "filePath", "fileSlug", "target", "detail"}

// formulaStarts is the first characters a spreadsheet may read a cell as a
// formula by: =, +, - and @, and a tab or carriage return before one.
const formulaStarts = "=+-@\t\r"

// Export writes the entries f selects to w, oldest first, as format
// (FormatCSV or FormatJSONL), and answers last: the seq of the last entry
// written, or f.After when none was, so a caller resumes with After set to
// last. f.Limit is not read. An unknown format is an error before a byte is
// written.
//
// The export covers the entries up to the highest seq present when it starts
// (and below f.Before when that is set); one appended while it runs is left for
// the next export. It reads QueryMax entries at a time and writes each page to
// w before reading the next, so no read transaction is open while w is
// written and a slow reader holds back no append, prune or checkpoint. An
// entry pruned before its page is read is not written; the seqs written
// strictly increase.
//
// CSV is a header row of the column names, then one record per entry: seq; at,
// in UTC as RFC 3339 with nanoseconds; actorKind, actor, address, agent,
// visitor, via, action, result, shareId, shareName, filePath, fileSlug and
// target; and detail, as compact JSON, empty when there is none. Records end
// in "\n", and a cell holding a comma, a quote or a line break is quoted as
// encoding/csv quotes it. A cell beginning with a character in formulaStarts,
// a detail cell included, is prefixed with ', so a spreadsheet reads it as
// text. An export of no entries is the header alone.
//
// JSON Lines is one object per entry, under the Entry's JSON keys, then the
// trailer {"last":<last>}. An export of no entries is the trailer alone, with
// last equal to f.After.
//
// Each byte of invalid UTF-8 in a text is written as U+FFFD in both formats,
// as JSON encoding writes it, so the two tell the same text.
//
// When ctx is done or a write fails, Export stops with that error and answers
// the last seq of the last page written in full; JSON Lines then has no
// trailer, so a cut file shows it is cut.
func (s *Store) Export(ctx context.Context, w io.Writer, format string, f Filter) (last int64, err error) {
	last = f.After
	enc, err := newEncoder(w, format)
	if err != nil {
		return last, err
	}
	if err := ctx.Err(); err != nil {
		return last, err
	}
	var top sql.NullInt64
	if err := s.r.QueryRowContext(ctx, `SELECT max(seq) FROM events`).Scan(&top); err != nil {
		return last, ctxErr(ctx, err)
	}
	var end int64 // the export reads seqs below end
	if top.Valid {
		end = top.Int64 + 1
	}
	if f.Before > 0 && f.Before < end {
		end = f.Before
	}
	page := f
	page.Before = end
	for end > 0 {
		if err := ctx.Err(); err != nil {
			return last, err
		}
		page.After = last
		es, err := s.read(ctx, page, "ASC", QueryMax)
		if err != nil {
			return last, ctxErr(ctx, err)
		}
		if len(es) == 0 {
			break
		}
		for i := range es {
			if err := enc.entry(&es[i]); err != nil {
				return last, err
			}
		}
		if err := enc.flush(); err != nil {
			return last, err
		}
		last = es[len(es)-1].Seq
		if len(es) < QueryMax {
			break
		}
	}
	return last, enc.end(last)
}

// ExportNone writes an export of no entries as format, exactly as Export
// writes one that selects nothing: the CSV header alone, or the JSON Lines
// trailer {"last":<after>}. It needs no file, so a server whose log has never
// been on answers an export with it. An unknown format is an error before a
// byte is written.
func ExportNone(w io.Writer, format string, after int64) error {
	enc, err := newEncoder(w, format)
	if err != nil {
		return err
	}
	return enc.end(after)
}

// ctxErr answers ctx's error when it is done, since a read stopped by ctx
// may answer the driver's own interruption error instead.
func ctxErr(ctx context.Context, err error) error {
	if cerr := ctx.Err(); cerr != nil {
		return cerr
	}
	return err
}

// encoder writes an export: entry buffers one entry, flush writes what is
// buffered to w, and end writes the format's ending and flushes.
type encoder interface {
	entry(e *Entry) error
	flush() error
	end(last int64) error
}

// newEncoder answers format's encoder over w, the CSV header buffered, or an
// error for an unknown format, having written nothing.
func newEncoder(w io.Writer, format string) (encoder, error) {
	switch format {
	case FormatCSV:
		c := &csvEncoder{w: csv.NewWriter(w)}
		if err := c.w.Write(exportColumns); err != nil {
			return nil, err
		}
		return c, nil
	case FormatJSONL:
		return &jsonlEncoder{w: bufio.NewWriter(w)}, nil
	}
	return nil, fmt.Errorf("audit log export: format %q is not %s or %s", format, FormatCSV, FormatJSONL)
}

type csvEncoder struct{ w *csv.Writer }

func (c *csvEncoder) entry(e *Entry) error {
	detail := ""
	if e.Detail != nil {
		b, err := compactJSON(e.Detail)
		if err != nil {
			return err
		}
		detail = string(b)
	}
	rec := [...]string{strconv.FormatInt(e.Seq, 10), e.At.UTC().Format(time.RFC3339Nano), e.ActorKind, e.Actor,
		e.Address, e.Agent, e.Visitor, e.Via, e.Action, e.Result, e.ShareID, e.ShareName, e.FilePath, e.FileSlug,
		e.Target, detail}
	for i := range rec {
		rec[i] = csvCell(rec[i])
	}
	return c.w.Write(rec[:])
}

func (c *csvEncoder) flush() error {
	c.w.Flush()
	return c.w.Error()
}

func (c *csvEncoder) end(int64) error { return c.flush() }

// csvCell answers s as a CSV cell holds it: invalid UTF-8 as U+FFFD, and a
// leading ' when it begins with a character in formulaStarts.
func csvCell(s string) string {
	s = validText(s)
	if s != "" && strings.IndexByte(formulaStarts, s[0]) >= 0 {
		return "'" + s
	}
	return s
}

type jsonlEncoder struct{ w *bufio.Writer }

func (j *jsonlEncoder) entry(e *Entry) error {
	b, err := compactJSON(e)
	if err != nil {
		return err
	}
	// JSON encoding writes invalid UTF-8 in a string as U+FFFD; an Unknown
	// detail is written as it was stored, so it gets the same here.
	if !utf8.Valid(b) {
		b = []byte(validText(string(b)))
	}
	if _, err := j.w.Write(b); err != nil {
		return err
	}
	return j.w.WriteByte('\n')
}

func (j *jsonlEncoder) flush() error { return j.w.Flush() }

func (j *jsonlEncoder) end(last int64) error {
	if _, err := fmt.Fprintf(j.w, `{"last":%d}`+"\n", last); err != nil {
		return err
	}
	return j.w.Flush()
}

// compactJSON answers v's JSON on one line, with <, > and & written as they
// are.
func compactJSON(v any) ([]byte, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(b.Bytes(), []byte("\n")), nil
}

// validText answers s with each byte of invalid UTF-8 as U+FFFD, as JSON
// encoding writes a string.
func validText(s string) string {
	if utf8.ValidString(s) {
		return s
	}
	var b strings.Builder
	b.Grow(len(s) + 8)
	for _, r := range s { // an invalid byte ranges as one U+FFFD
		b.WriteRune(r)
	}
	return b.String()
}
