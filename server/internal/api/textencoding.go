package api

import (
	"bytes"
	"errors"
	"io"
	"unicode/utf8"

	"golang.org/x/text/encoding"
	"golang.org/x/text/encoding/charmap"
	"golang.org/x/text/encoding/unicode"
)

// The encodings a text file is read in (filecontent.go). A file names none,
// so its first bytes decide: a byte order mark says UTF-16, valid UTF-8 is
// UTF-8, and what is left is Windows-1251 when it reads like Russian in it.
// Anything else is not text here.

type textEncoding string

const (
	encUTF8    textEncoding = "utf-8"
	encUTF16LE textEncoding = "utf-16le"
	encUTF16BE textEncoding = "utf-16be"
	enc1251    textEncoding = "windows-1251"
	encNone    textEncoding = "" // not text

	// sniffBytes is how much of a file's start decides its encoding.
	sniffBytes = 64 << 10
)

// codec converts e to UTF-8 and back, nil for UTF-8 itself.
func (e textEncoding) codec() encoding.Encoding {
	switch e {
	case encUTF16LE:
		return unicode.UTF16(unicode.LittleEndian, unicode.IgnoreBOM)
	case encUTF16BE:
		return unicode.UTF16(unicode.BigEndian, unicode.IgnoreBOM)
	case enc1251:
		return charmap.Windows1251
	}
	return nil
}

func (e textEncoding) wide() bool { return e == encUTF16LE || e == encUTF16BE }

// fileLen is how many bytes of the file b, whole characters of it decoded,
// came from. Every unit that does not decode is one U+FFFD, so it counts.
func (e textEncoding) fileLen(b []byte) int64 {
	switch {
	case e == enc1251:
		return int64(utf8.RuneCount(b))
	case e.wide():
		n := int64(0)
		for i := 0; i < len(b); {
			r, size := utf8.DecodeRune(b[i:])
			if n += 2; r > 0xFFFF {
				n += 2
			}
			i += size
		}
		return n
	}
	return int64(len(b))
}

// decode is b, a part of a file in e, as UTF-8.
func (e textEncoding) decode(b []byte) ([]byte, error) {
	if c := e.codec(); c != nil {
		return c.NewDecoder().Bytes(b)
	}
	return b, nil
}

// encode is text in e; an error means e has no such character.
func (e textEncoding) encode(text string) ([]byte, error) {
	if c := e.codec(); c != nil {
		return c.NewEncoder().Bytes([]byte(text))
	}
	return []byte(text), nil
}

// reader is f from its current place, decoded.
func (e textEncoding) reader(f io.Reader) io.Reader {
	if c := e.codec(); c != nil {
		return c.NewDecoder().Reader(f)
	}
	return f
}

// mark is the length of the byte order mark a file in e starts with.
func (e textEncoding) mark(start []byte) int64 {
	for enc, m := range map[textEncoding]string{encUTF8: "\xEF\xBB\xBF", encUTF16LE: "\xFF\xFE", encUTF16BE: "\xFE\xFF"} {
		if e == enc && bytes.HasPrefix(start, []byte(m)) {
			return int64(len(m))
		}
	}
	return 0
}

// align cuts b, read from offset of a file in e, to whole characters: the
// bytes to skip at its start, and its length without a character cut off at
// its end. last says b reaches the end of the file, whose bytes all stay.
func (e textEncoding) align(b []byte, offset int64, last bool) (skip, end int) {
	end = len(b)
	unit := func(i int) uint16 {
		if e == encUTF16BE {
			return uint16(b[i])<<8 | uint16(b[i+1])
		}
		return uint16(b[i+1])<<8 | uint16(b[i])
	}
	switch {
	case e == encUTF8:
		if offset > 0 {
			skip = runeStart(b, 0)
		}
		if !last {
			end = skip + wholeRunes(b[skip:])
		}
	case e.wide():
		skip = min(int(offset&1), len(b))
		if offset > 0 && skip+2 <= len(b) && unit(skip)&0xFC00 == 0xDC00 {
			skip += 2 // the second half of a pair
		}
		if !last {
			end -= (end - skip) & 1
			if end-skip >= 2 && unit(end-2)&0xFC00 == 0xD800 {
				end -= 2 // the first half of one
			}
		}
	}
	return skip, end
}

// detectEncoding judges a file by its first bytes, or by a later part.
func detectEncoding(b []byte) textEncoding {
	switch {
	case bytes.HasPrefix(b, []byte{0xFF, 0xFE}):
		return encUTF16LE
	case bytes.HasPrefix(b, []byte{0xFE, 0xFF}):
		return encUTF16BE
	case bytes.IndexByte(b, 0) >= 0:
		return encNone
	}
	bad, good := 0, 0 // bytes that are not UTF-8, characters beyond ASCII that are
	for i := 0; i < len(b); {
		r, n := utf8.DecodeRune(b[i:])
		switch {
		case r == utf8.RuneError && n == 1:
			bad++
		case n > 1:
			good++
		}
		i += n
	}
	switch {
	case bad > good && readsAs1251(b):
		return enc1251
	case bad*10 > len(b):
		return encNone
	}
	return encUTF8 // a few bad bytes in a long log leave it text
}

// readsAs1251 reports whether b reads like Russian in Windows-1251: no
// control characters, its bytes past ASCII nearly all letters there, mostly
// small ones, and mostly beside one another, as accents in a Western
// encoding are not.
func readsAs1251(b []byte) bool {
	high, letters, small, beside := 0, 0, 0, 0
	was := false
	for i, c := range b {
		if c < ' ' && c != '\t' && c != '\n' && c != '\r' && c != '\f' {
			return false
		}
		letter := c >= 0xC0 || c == 0xA8 || c == 0xB8
		if c >= 0x80 {
			high++
		}
		if letter {
			letters++
			if c >= 0xE0 || c == 0xB8 {
				small++
			}
			if was || (i+1 < len(b) && b[i+1] >= 0xC0) {
				beside++
			}
		}
		was = letter
	}
	return letters > 1 && letters*10 >= high*8 && small*2 > letters && beside*10 >= letters*7
}

var errNotText = errors.New("not a text file")

// sniffEncoding reads the start of f and answers its encoding and the length
// of its byte order mark, which no part of the text includes. f is left
// anywhere: seek before reading on.
func sniffEncoding(f io.ReadSeeker) (textEncoding, int64, error) {
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return encNone, 0, err
	}
	b, err := io.ReadAll(io.LimitReader(f, sniffBytes))
	if err != nil {
		return encNone, 0, err
	}
	if len(b) == sniffBytes {
		_, end := encUTF8.align(b, 0, false)
		b = b[:end]
	}
	enc := detectEncoding(b)
	return enc, enc.mark(b), nil
}

// wholeEncoding judges a whole file held in memory.
func wholeEncoding(b []byte) textEncoding {
	if enc := detectEncoding(b[:min(len(b), sniffBytes)]); enc.wide() {
		return enc
	}
	return detectEncoding(b)
}
