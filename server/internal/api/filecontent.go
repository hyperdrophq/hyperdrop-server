package api

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"hyperdrop/server/internal/auditlog"
)

// Reading a share's text files a part at a time, and searching them, for a
// caller that cannot take whole files: an AI app's tools (mcpread.go). Both
// answer JSON, so on the app origin the text is data, never a document a
// browser renders. Both need View, as shareText does.

const (
	contentDefaultBytes int64 = 32 << 10
	// contentMaxBytes keeps an answer whose every byte JSON escapes to six
	// under mcpAnswerMax.
	contentMaxBytes int64 = 512 << 10
	contentMinBytes int64 = 16

	searchQueryMax    = 200 // characters
	searchMaxMatches  = 100
	searchPerFile     = 5
	searchChunk       = 32 << 10 // read, and judged to be text, at a time
	searchContext     = 160      // bytes of excerpt on each side of a match
	searchesPerServer = 2
)

// searchMaxBytes and searchMaxTime bound the disk one search reads; past
// either it answers what it has with a cursor. searchCountBytes bounds, in a
// search of several files, what is read of one past its last place only to
// count its matches. Variables for the tests.
var (
	searchMaxBytes   int64 = 64 << 20
	searchMaxTime          = 8 * time.Second
	searchCountBytes int64 = 8 << 20
)

// runeStart moves i forward to the next byte of b that can begin a
// character, at most past the three continuation bytes one can have.
func runeStart(b []byte, i int) int {
	for n := 0; n < utf8.UTFMax-1 && i < len(b) && !utf8.RuneStart(b[i]); n++ {
		i++
	}
	return i
}

// wholeRunes is the length of b without a character cut off at its end.
func wholeRunes(b []byte) int {
	for i := len(b) - 1; i >= 0 && i >= len(b)-utf8.UTFMax; i-- {
		if utf8.RuneStart(b[i]) {
			if !utf8.FullRune(b[i:]) {
				return i
			}
			break
		}
	}
	return len(b)
}

// filePart is the answer of GET /api/shares/{id}/content/{path...}.
type filePart struct {
	Path   string `json:"path"`
	Size   int64  `json:"size"`
	Mime   string `json:"mime"`
	SHA256 string `json:"sha256,omitempty"`
	// Offset is where Text begins in the file, past a byte order mark, and
	// Next where the following part does, both in bytes; Next is absent at
	// the end of the file.
	Offset int64  `json:"offset"`
	Next   int64  `json:"next,omitempty"`
	Text   string `json:"text"`
	// Encoding is what the file's bytes are in; Text is always UTF-8, and
	// offsets count the file's own bytes.
	Encoding textEncoding `json:"encoding,omitempty"`
	// Binary says the part is not text, and Text is then empty. Lossy says
	// bytes that mean nothing in Encoding were replaced with U+FFFD in Text.
	Binary bool `json:"binary,omitempty"`
	Lossy  bool `json:"lossy,omitempty"`
}

// readPart fills p with up to limit bytes of f, size bytes long, from
// offset; a negative offset counts from the end. The part never cuts a
// character, and ends at a line's end when one falls in its second half.
func (p *filePart) readPart(f io.ReadSeeker, size, offset, limit int64) error {
	enc, mark, err := sniffEncoding(f)
	if err != nil {
		return err
	}
	if offset < 0 {
		offset = max(0, size+offset)
	}
	offset = min(max(offset, mark), size)
	p.Size, p.Offset = size, offset
	if enc == encNone {
		p.Binary = true
		return nil
	}
	if _, err := f.Seek(offset, io.SeekStart); err != nil {
		return err
	}
	raw, err := io.ReadAll(io.LimitReader(f, limit))
	if err != nil {
		return err
	}
	last := offset+int64(len(raw)) >= size
	skip, end := enc.align(raw, offset-mark, last) // a mark is no cut inside a character
	if enc == encUTF8 {
		// The start of the file was UTF-8, or ASCII alone: this part decides
		// for itself.
		if enc = detectEncoding(raw[skip:end]); enc != encUTF8 && enc != enc1251 {
			p.Binary = true
			return nil
		}
		if enc == enc1251 {
			skip, end = 0, len(raw)
		}
	}
	p.Offset, p.Encoding = offset+int64(skip), enc
	b, err := enc.decode(raw[skip:end])
	if err != nil {
		return err
	}
	if !last && len(b) > 0 {
		if i := bytes.LastIndexByte(b, '\n'); i >= len(b)/2 {
			b = b[:i+1]
		}
		p.Next = p.Offset + enc.fileLen(b)
	}
	if enc == encUTF8 {
		p.Lossy = !utf8.Valid(b)
	} else {
		p.Lossy = bytes.ContainsRune(b, utf8.RuneError)
	}
	p.Text = strings.ToValidUTF8(string(b), "\uFFFD")
	return nil
}

// queryInt reads a whole number from the request's query, def when absent.
func queryInt(r *http.Request, name string, def int64) (int64, bool) {
	s := r.URL.Query().Get(name)
	if s == "" {
		return def, true
	}
	n, err := strconv.ParseInt(s, 10, 64)
	return n, err == nil && n != math.MinInt64
}

// fileContent answers GET /api/shares/{id}/content/{path...}: one part of
// one file as filePart, ?offset= (0; negative counts from the end) and
// ?limit= in bytes (32 KiB, at most 512 KiB). A file that is not text
// (textencoding.go) answers "binary":true and none of its bytes.
func (h *handler) fileContent(w http.ResponseWriter, r *http.Request) {
	v, _, ok := h.shareForReq(w, r, rightView, h.viewMeta)
	if !ok {
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	offset, okOffset := queryInt(r, "offset", 0)
	limit, okLimit := queryInt(r, "limit", contentDefaultBytes)
	if !okOffset || !okLimit || limit < 1 {
		writeError(w, http.StatusBadRequest, "offset and limit are whole numbers of bytes, limit at least 1")
		return
	}
	files, err := h.lookupFor(v)
	if err != nil {
		writeRefusal(w, err)
		return
	}
	f, ok := files.byPath(relPathParam(r))
	if !ok {
		writeErrorCode(w, http.StatusNotFound, "not-found", "no such file in this share")
		return
	}
	if f.Pending {
		writeErrorCode(w, http.StatusConflict, "file-pending", "the file is still uploading")
		return
	}
	opener := h.entryOpener(files.v)
	defer opener.Close()
	part, err := h.answerPart(r, opener, f, offset, min(limit, contentMaxBytes))
	if err != nil {
		writeErrorCode(w, http.StatusNotFound, "not-found", "the file is missing or cannot be read")
		return
	}
	writeJSON(w, http.StatusOK, part)
}

// answerPart reads one part of f for r and records the read.
func (h *handler) answerPart(r *http.Request, opener *entryOpener, f fileView, offset, limit int64) (filePart, error) {
	file, fi, f, err := opener.open(f)
	if err != nil {
		return filePart{}, err
	}
	defer file.Close()
	part := filePart{Path: f.Path, Mime: f.MimeOrGuess(), SHA256: f.SHA256}
	if err := part.readPart(file, fi.Size(), offset, max(limit, contentMinBytes)); err != nil {
		return filePart{}, err
	}
	if r.Method != http.MethodHead && part.Text != "" {
		h.auditTransfer(r, auditlog.ActFileViewed, opener.v, &f, h.readerOf(r, opener.v), nil)
	}
	return part, nil
}

// inFolder reports whether path is under folder ("" is the whole share).
// Both are compared in NFC: a linked entry keeps the spelling of its disk.
func inFolder(path, folder string) bool {
	return folder == "" || strings.HasPrefix(relPath(path), folder+"/")
}

// fileStartsAnswer is the answer of GET /api/shares/{id}/content.
type fileStartsAnswer struct {
	Files []filePart `json:"files"`
	// After is set while files remain, Remaining of them: send it back as
	// ?after= to go on.
	After     string `json:"after,omitempty"`
	Remaining int    `json:"remaining,omitempty"`
	// Unread are paths of this page that could not be opened.
	Unread []string `json:"unread,omitempty"`
}

// fileStarts answers GET /api/shares/{id}/content: the first ?bytes= (600,
// at most 4096) of up to ?files= (10, at most 20) of the share's files in
// path order, of one folder with ?prefix=, going on after the path ?after=.
func (h *handler) fileStarts(w http.ResponseWriter, r *http.Request) {
	v, _, ok := h.shareForReq(w, r, rightView, h.view)
	if !ok {
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	size, okSize := queryInt(r, "bytes", peekDefaultBytes)
	count, okCount := queryInt(r, "files", 10)
	if !okSize || !okCount || size < 1 || count < 1 {
		writeError(w, http.StatusBadRequest, "bytes and files are whole numbers, at least 1")
		return
	}
	folder := strings.Trim(relPath(r.URL.Query().Get("prefix")), "/")
	after, err := url.PathUnescape(r.URL.Query().Get("after"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "after is not one this server answered")
		return
	}
	files := slices.DeleteFunc(slices.Clone(v.Files), func(f fileView) bool {
		return f.Pending || f.Path <= after || !inFolder(f.Path, folder)
	})
	slices.SortFunc(files, func(a, b fileView) int { return strings.Compare(a.Path, b.Path) })
	out := fileStartsAnswer{Files: []filePart{}}
	if n := int(min(count, peekMaxFiles)); len(files) > n {
		out.Remaining = len(files) - n
		files = files[:n]
		out.After = cursorPath(files[n-1].Path)
	}
	opener := h.entryOpener(v)
	defer opener.Close()
	for _, f := range files {
		if r.Context().Err() != nil {
			return
		}
		part, err := h.answerPart(r, opener, f, 0, min(size, peekMaxBytes))
		if err != nil {
			out.Unread = append(out.Unread, f.Path)
			continue
		}
		out.Files = append(out.Files, part)
	}
	writeJSON(w, http.StatusOK, out)
}

// textMatch is one place a search found: Offset is the match's first byte
// and Text the words around it.
type textMatch struct {
	Path   string `json:"path"`
	Offset int64  `json:"offset"`
	Line   int    `json:"line"`
	Text   string `json:"text"`
}

// searchPlace is a position in a file, and the line it is on.
type searchPlace struct {
	offset int64
	line   int
}

// cursorPath is path as a cursor carries it through JSON: '%' and each byte
// that is not UTF-8, which a linked file's name may hold, as %XX.
func cursorPath(path string) string {
	var b strings.Builder
	for i := 0; i < len(path); {
		r, n := utf8.DecodeRuneInString(path[i:])
		if r == '%' || (r == utf8.RuneError && n == 1) {
			fmt.Fprintf(&b, "%%%02X", path[i])
		} else {
			b.WriteString(path[i : i+n])
		}
		i += n
	}
	return b.String()
}

// searchCursor is where a search goes on: "<line>:<offset>:<path>".
func searchCursor(path string, at searchPlace) string {
	return strconv.Itoa(at.line) + ":" + strconv.FormatInt(at.offset, 10) + ":" + cursorPath(path)
}

func parseSearchCursor(s string) (string, searchPlace, bool) {
	parts := strings.SplitN(s, ":", 3)
	if len(parts) != 3 {
		return "", searchPlace{}, false
	}
	path, err := url.PathUnescape(parts[2]) // only ever compared with the share's own
	line, err1 := strconv.Atoi(parts[0])
	offset, err2 := strconv.ParseInt(parts[1], 10, 64)
	if err != nil || path == "" || err1 != nil || err2 != nil || line < 1 || offset < 0 {
		return "", searchPlace{}, false
	}
	return path, searchPlace{offset: offset, line: line}, true
}

// textSearch is one search's pattern and what it may still spend.
type textSearch struct {
	ctx     context.Context
	re      *regexp.Regexp
	overlap int // the most bytes one match can take
	budget  int64
	chunk   int // how much is read at a time, several times overlap+searchContext
	raw     []byte
	buf     []byte
	partial bool // stretches of the last file were passed over or may be misread
	// count is how many matches the last file call went past, and tally makes
	// a call only count: it answers no places and has no limit of them.
	count int
	tally bool
}

func (s *textSearch) spent() bool { return s.budget <= 0 || s.ctx.Err() != nil }

// spending counts what is read of a file against the search's budget.
type spending struct {
	io.ReadSeeker
	left *int64
}

func (r spending) Read(p []byte) (int, error) {
	n, err := r.ReadSeeker.Read(p)
	*r.left -= int64(n)
	return n, err
}

// file finds at most limit places in f from at on. done reports that
// nothing is left to find in it; otherwise next is where to go on. It reads
// at least one chunk, so a search that goes on always moves. Matches inside
// one excerpt are one place. errNotText says the file is not text; a stretch
// that is not text in a file that is gets passed over and sets s.partial.
func (s *textSearch) file(file io.ReadSeeker, path string, at searchPlace, limit int) (found []textMatch, next searchPlace, done bool, err error) {
	s.partial, s.count = false, 0
	f := spending{file, &s.budget}
	enc, mark, err := sniffEncoding(f)
	if err != nil {
		return nil, at, false, err
	}
	if enc == encNone {
		return nil, at, true, errNotText
	}
	// A file whose start is UTF-8, or ASCII alone, is judged again by every
	// chunk, as a read of that part judges it (readPart).
	judged := enc == encUTF8
	at.offset = max(at.offset, mark)
	pos, err := f.Seek(at.offset, io.SeekStart)
	if err != nil {
		return nil, at, false, err
	}
	// raw ends at pos in the file and holds what buf, the text in enc, does
	// not hold yet. The search goes on at from, at is the place of counted,
	// ended is the end of the last match and covered of the last excerpt.
	raw, buf := s.raw[:0], s.buf[:0]
	defer func() { s.raw, s.buf = raw, buf }()
	from, counted, ended, covered := 0, 0, 0, 0
	reach := func(i int) {
		at.offset += enc.fileLen(buf[counted:i])
		at.line += bytes.Count(buf[counted:i], []byte{'\n'})
		counted = i
	}
	empty := func() { buf, from, counted, ended, covered = buf[:0], 0, 0, 0, 0 }
	// scan answers the matches that start before until, and false when one
	// more than limit does.
	scan := func(until int) bool {
		for from < until {
			loc := s.re.FindIndex(buf[from:])
			if loc == nil || from+loc[0] >= until {
				from = until
				break
			}
			start, end := from+loc[0], from+loc[1]
			if end > covered && !s.tally {
				reach(start)
				if len(found) >= limit {
					return false
				}
				a := runeStart(buf, max(0, start-searchContext))
				b := min(len(buf), end+searchContext)
				b = a + wholeRunes(buf[a:b])
				found = append(found, textMatch{Path: path, Offset: at.offset, Line: at.line,
					Text: strings.ToValidUTF8(string(buf[a:b]), "\uFFFD")})
				covered = b
			}
			from, ended = end, end
			s.count++
		}
		return true
	}
	for first := true; ; first = false {
		if !first && s.spent() {
			// Go on past every match the last excerpt holds whole, and
			// before any it cuts.
			for loc := s.re.FindIndex(buf[from:]); loc != nil && from+loc[1] <= covered; loc = s.re.FindIndex(buf[from:]) {
				from += loc[1]
				s.count++
			}
			reach(runeStart(buf, max(from, covered-s.overlap)))
			return found, at, false, nil
		}
		held := len(raw)
		raw = slices.Grow(raw, s.chunk)[:held+s.chunk]
		n, err := io.ReadFull(f, raw[held:])
		raw = raw[:held+n]
		pos += int64(n)
		eof := errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF)
		if err != nil && !eof {
			return found, at, false, err
		}
		if judged && slices.ContainsFunc(raw, func(c byte) bool { return c == 0 || c >= utf8.RuneSelf }) {
			_, whole := encUTF8.align(raw, 0, eof)
			is := detectEncoding(raw[:whole])
			if is != enc && !scan(len(buf)) {
				return found, at, false, nil
			}
			switch is {
			case enc:
			case encUTF8, enc1251:
				// A match may lie across the turn: the end of what was read
				// before it is read again in the new encoding.
				reach(runeStart(buf, max(ended, len(buf)-s.overlap)))
				seam := make([]byte, enc.fileLen(buf[counted:]))
				if _, err := f.Seek(at.offset, io.SeekStart); err != nil {
					return found, at, false, err
				}
				if _, err := io.ReadFull(f, seam); err != nil {
					return found, at, false, err
				}
				if _, err := f.Seek(pos, io.SeekStart); err != nil {
					return found, at, false, err
				}
				raw = append(seam, raw...)
				// Where Windows-1251 ends is known to a chunk only, whose
				// other characters may have been read in it.
				s.partial = s.partial || enc == enc1251
				enc = is
				empty()
			default:
				reach(len(buf))
				at.offset = pos
				at.line += bytes.Count(raw, []byte{'\n'})
				raw, s.partial = raw[:0], true
				empty()
				if eof {
					return found, at, true, nil
				}
				continue
			}
		}
		_, end := enc.align(raw, 0, eof)
		text, err := enc.decode(raw[:end])
		if err != nil {
			return found, at, false, err
		}
		buf = append(buf, text...)
		raw = raw[:copy(raw, raw[end:])]
		// A match that starts past until may go on in the next chunk, or
		// want its excerpt from there.
		until := len(buf)
		if !eof {
			until = runeStart(buf, max(0, until-s.overlap-searchContext))
		}
		if !scan(until) {
			return found, at, false, nil
		}
		if eof {
			return found, at, true, nil
		}
		reach(from)
		keep := max(0, from-searchContext)
		buf = buf[:copy(buf, buf[keep:])]
		from -= keep
		ended, covered = max(0, ended-keep), max(0, covered-keep)
		counted = from
	}
}

// rest counts the matches of file from at on, reading at most most bytes and
// within the search's budget, and reports that it reached the end.
func (s *textSearch) rest(file io.ReadSeeker, path string, at searchPlace, most int64) (n int, whole bool) {
	kept := max(0, s.budget-most)
	s.budget -= kept
	s.tally = true
	defer func() { s.budget += kept; s.tally = false }()
	if s.spent() {
		return 0, false
	}
	partial := s.partial
	_, _, done, err := s.file(file, path, at, 0)
	s.partial = s.partial || partial
	return s.count, done && err == nil
}

// matchCount is how many matches one file holds, or with Minimum the least it
// can: its end was not reached within the search's bounds.
type matchCount struct {
	Path    string `json:"path"`
	Count   int    `json:"count"`
	Minimum bool   `json:"minimum,omitempty"`
}

// searchAnswer is the answer of POST /api/shares/{id}/search.
type searchAnswer struct {
	Matches []textMatch `json:"matches"`
	// Searched and Skipped count this answer's files: those read, and those
	// that are not text or could not be read. Partial counts the searched
	// ones with stretches that are not text, which were passed over, or that
	// go back from Windows-1251 to UTF-8, near which a match may be missed.
	Searched int `json:"searched"`
	Skipped  int `json:"skipped"`
	Partial  int `json:"partial,omitempty"`
	// Counts are the matching files this answer read from their start: one a
	// cursor goes on in was counted by the answer before.
	Counts []matchCount `json:"counts,omitempty"`
	// MoreIn are the files that hold more than the places answered.
	MoreIn []string `json:"moreIn,omitempty"`
	// Cursor is set while files remain: send it back to go on.
	Cursor string `json:"cursor,omitempty"`
}

// searchShare answers POST /api/shares/{id}/search {"query","path","prefix",
// "matchCase","limit","cursor"}: where the share's text files hold query,
// taken as literal text. path searches one file, prefix one folder; over
// several files at most searchPerFile places of each are answered. The
// words searched for travel in the body, so no address holds them.
func (h *handler) searchShare(w http.ResponseWriter, r *http.Request) {
	v, a, ok := h.shareForReq(w, r, rightView, h.viewMeta)
	if !ok {
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	var in struct {
		Query     string `json:"query"`
		Path      string `json:"path"`
		Prefix    string `json:"prefix"`
		MatchCase bool   `json:"matchCase"`
		Limit     int    `json:"limit"`
		Cursor    string `json:"cursor"`
	}
	if !decodeJSONBody(w, r, 64<<10, &in) {
		return
	}
	runes := utf8.RuneCountInString(in.Query)
	if strings.TrimSpace(in.Query) == "" || runes > searchQueryMax || !utf8.ValidString(in.Query) {
		writeError(w, http.StatusBadRequest, "query is 1 to "+strconv.Itoa(searchQueryMax)+" characters of text")
		return
	}
	var fromPath string
	from := searchPlace{line: 1}
	if in.Cursor != "" {
		if fromPath, from, ok = parseSearchCursor(in.Cursor); !ok {
			writeError(w, http.StatusBadRequest, "cursor is not one this server answered")
			return
		}
	}
	release, ok := h.searches.take(r.Context(), a.Caller.Username)
	if !ok {
		writeRetry(w, http.StatusServiceUnavailable, "busy", "other searches are still running, try again in a moment", 5)
		return
	}
	defer release()

	// The whole share is read, or a server folder walked, inside the slot.
	v, err := h.view(v.ID)
	if err != nil {
		writeRefusal(w, err)
		return
	}
	limit := clampInt(in.Limit, 30, searchMaxMatches)
	path, folder := relPath(in.Path), strings.Trim(relPath(in.Prefix), "/")
	files := slices.DeleteFunc(slices.Clone(v.Files), func(f fileView) bool {
		return f.Path < fromPath || (path != "" && relPath(f.Path) != path) || !inFolder(f.Path, folder)
	})
	slices.SortFunc(files, func(a, b fileView) int { return strings.Compare(a.Path, b.Path) })
	if path != "" && len(files) == 0 {
		writeErrorCode(w, http.StatusNotFound, "not-found", "no such file in this share")
		return
	}

	pattern := regexp.QuoteMeta(in.Query)
	if !in.MatchCase {
		pattern = "(?i)" + pattern
	}
	ctx, cancel := context.WithTimeout(r.Context(), searchMaxTime)
	defer cancel()
	s := &textSearch{ctx: ctx, re: regexp.MustCompile(pattern), overlap: runes * utf8.UTFMax,
		budget: searchMaxBytes, chunk: searchChunk}
	opener := h.entryOpener(v)
	defer opener.Close()
	who := h.readerOf(r, v)
	out := searchAnswer{Matches: []textMatch{}}
	for i, f := range files {
		at := searchPlace{line: 1}
		if f.Path == fromPath {
			at = from
		}
		if i > 0 && (s.spent() || len(out.Matches) >= limit) {
			out.Cursor = searchCursor(f.Path, at)
			break
		}
		if f.Pending {
			out.Skipped++
			continue
		}
		file, _, row, err := opener.open(f)
		if err != nil {
			out.Skipped++
			continue
		}
		room, capped := limit-len(out.Matches), false
		if path == "" && room > searchPerFile {
			room, capped = searchPerFile, true
		}
		found, next, done, err := s.file(file, f.Path, at, room)
		if count := s.count; at.offset == 0 {
			whole := done && err == nil
			if !done && err == nil {
				most := s.budget
				if path == "" {
					most = searchCountBytes
				}
				var more int
				more, whole = s.rest(file, f.Path, next, most)
				count += more
			}
			if count > 0 {
				out.Counts = append(out.Counts, matchCount{Path: f.Path, Count: count, Minimum: !whole})
			}
		}
		file.Close()
		if err != nil {
			out.Skipped++
		} else {
			out.Searched++
			if s.partial {
				out.Partial++
			}
		}
		out.Matches = append(out.Matches, found...)
		if len(found) > 0 {
			h.auditTransfer(r, auditlog.ActFileViewed, v, &row, who, nil)
		}
		if done || err != nil {
			continue
		}
		if capped && len(found) == room {
			out.MoreIn = append(out.MoreIn, f.Path)
			continue
		}
		out.Cursor = searchCursor(f.Path, next)
		break
	}
	writeJSON(w, http.StatusOK, out)
}
