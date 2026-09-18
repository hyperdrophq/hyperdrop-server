// Package hevctag rewrites an MP4's `hev1` HEVC sample entry to `hvc1` as the
// file is served.
//
// The two sample-entry types describe the SAME bitstream: `hvc1` keeps its
// parameter sets in the `hvcC` box, `hev1` also allows them in the stream.
// Apple's decoders and every browser play `hvc1` and refuse `hev1` outright,
// so a camera that writes `hev1` (Hikvision and most NVRs do) reaches a
// viewer as a player with sound and no picture. The names are the same
// length, so every offset in the file, every Range answer's length and the
// file on disk are exactly what they were, and no picture byte is touched.
//
// This is a deliberate second copy of `core/api/hevctag.go`: the server is a
// standalone module that imports no client code. The two are pinned by the
// same fixtures and the same expectations, so a change to one owes the same
// change to the other.
package hevctag

import (
	"encoding/binary"
	"io"
	"strings"
)

const (
	HEV1 = "hev1"
	HVC1 = "hvc1"
)

// A moov past this is a recording longer than anything served inline; the
// tags stay unfound and the file is served as it was.
const maxMoovBytes = 64 << 20

// Enough top-level boxes to pass ftyp, free space and an mdat before the
// moov, and few enough that a file which is not an MP4 stops costing reads.
const maxTopLevelBoxes = 32

// Applies answers whether a name is worth scanning: the tag lives in an ISO
// base media container, so everything else is served without paying a scan.
func Applies(name string) bool {
	n := strings.ToLower(name)
	return strings.HasSuffix(n, ".mp4") || strings.HasSuffix(n, ".m4v") || strings.HasSuffix(n, ".mov")
}

type box struct {
	typ    string
	body   []byte
	typOff int64
}

// boxesIn lists the boxes laid end to end in buf, whose first byte is at
// `base` in the file. A length that does not fit ends the walk: half a box is
// not a box, and bytes that are not boxes read as garbage lengths, which is
// the same answer.
func boxesIn(buf []byte, base int64) []box {
	var out []box
	for off := 0; off+8 <= len(buf); {
		size := int64(binary.BigEndian.Uint32(buf[off:]))
		header := int64(8)
		switch size {
		case 1:
			if off+16 > len(buf) {
				return out
			}
			size = int64(binary.BigEndian.Uint64(buf[off+8:]))
			header = 16
		case 0:
			size = int64(len(buf) - off)
		}
		if size < header || int64(off)+size > int64(len(buf)) {
			return out
		}
		out = append(out, box{
			typ:    string(buf[off+4 : off+8]),
			body:   buf[off+int(header) : off+int(size)],
			typOff: base + int64(off) + 4,
		})
		off += int(size)
	}
	return out
}

func named(boxes []box, typ string) []box {
	var out []box
	for _, b := range boxes {
		if b.typ == typ {
			out = append(out, b)
		}
	}
	return out
}

// hev1Offsets answers where every `hev1` sample-entry type field sits in the
// file. Only the sample description is read: the four letters appear there as
// a type, and anywhere else in the file they are picture bytes that happen to
// spell it.
func hev1Offsets(moov []byte, moovBodyOff int64) []int64 {
	var out []int64
	for _, trak := range named(boxesIn(moov, moovBodyOff), "trak") {
		for _, mdia := range named(boxesIn(trak.body, trak.typOff+4), "mdia") {
			for _, minf := range named(boxesIn(mdia.body, mdia.typOff+4), "minf") {
				for _, stbl := range named(boxesIn(minf.body, minf.typOff+4), "stbl") {
					for _, stsd := range named(boxesIn(stbl.body, stbl.typOff+4), "stsd") {
						// A version byte, three flag bytes and the entry
						// count come before the entries themselves.
						if len(stsd.body) < 8 {
							continue
						}
						for _, e := range boxesIn(stsd.body[8:], stsd.typOff+4+8) {
							if e.typ == HEV1 {
								out = append(out, e.typOff)
							}
						}
					}
				}
			}
		}
	}
	return out
}

// topLevelBox answers whether a type is one an ISO base media file can open
// with. Anything may be named `.mp4`, and a length read out of arbitrary
// bytes would send the walk anywhere.
func topLevelBox(typ string) bool {
	switch typ {
	case "ftyp", "moov", "mdat", "free", "skip", "wide", "pnot", "styp":
		return true
	}
	return false
}

// Offsets scans an open file for `hev1` sample entries and answers where they
// are. The reader is left where it was found. Anything that cannot be read as
// an MP4 answers nothing, which serves the file exactly as before.
func Offsets(rs io.ReadSeeker) []int64 {
	here, err := rs.Seek(0, io.SeekCurrent)
	if err != nil {
		return nil
	}
	defer func() { _, _ = rs.Seek(here, io.SeekStart) }()
	read := func(off, n int64) ([]byte, error) {
		if _, err := rs.Seek(off, io.SeekStart); err != nil {
			return nil, err
		}
		buf := make([]byte, n)
		got, err := io.ReadFull(rs, buf)
		if err == io.ErrUnexpectedEOF || err == io.EOF {
			return buf[:got], nil
		}
		if err != nil {
			return nil, err
		}
		return buf, nil
	}
	var off int64
	for i := 0; i < maxTopLevelBoxes; i++ {
		head, err := read(off, 16)
		if err != nil || len(head) < 8 {
			return nil
		}
		typ := string(head[4:8])
		if i == 0 && !topLevelBox(typ) {
			return nil
		}
		size := int64(binary.BigEndian.Uint32(head))
		header := int64(8)
		switch size {
		case 1:
			if len(head) < 16 {
				return nil
			}
			size = int64(binary.BigEndian.Uint64(head[8:]))
			header = 16
		case 0:
			// To the end of the file: nothing follows, so a moov not found
			// by now is not there.
			size = -1
		}
		if typ == "moov" {
			if size < header {
				return nil
			}
			length := size - header
			if length <= 0 || length > maxMoovBytes {
				return nil
			}
			body, err := read(off+header, length)
			if err != nil || int64(len(body)) != length {
				return nil
			}
			return hev1Offsets(body, off+header)
		}
		if size < header {
			return nil
		}
		off += size
	}
	return nil
}

// Reader serves the file with its `hev1` type fields rewritten. It is a
// ReadSeeker so `http.ServeContent` keeps answering Range exactly as it did:
// the patch happens at the source, in whatever window is actually read.
func Reader(rs io.ReadSeeker, offs []int64) io.ReadSeeker {
	return &retagReader{rs: rs, offs: offs}
}

type retagReader struct {
	rs   io.ReadSeeker
	pos  int64
	offs []int64
}

func (r *retagReader) Read(p []byte) (int, error) {
	n, err := r.rs.Read(p)
	if n > 0 {
		patch(p[:n], r.pos, r.offs)
		r.pos += int64(n)
	}
	return n, err
}

func (r *retagReader) Seek(off int64, whence int) (int64, error) {
	pos, err := r.rs.Seek(off, whence)
	if err == nil {
		r.pos = pos
	}
	return pos, err
}

// patch overwrites any tag the window carries. `start` is the offset in the
// FILE of the window's first byte, so a tag split across two reads is patched
// in both.
func patch(p []byte, start int64, offs []int64) {
	end := start + int64(len(p))
	for _, off := range offs {
		if off+4 <= start || off >= end {
			continue
		}
		for i := int64(0); i < 4; i++ {
			at := off + i - start
			if at >= 0 && at < int64(len(p)) {
				p[at] = HVC1[i]
			}
		}
	}
}
