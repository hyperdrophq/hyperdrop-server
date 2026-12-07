// Package programfile reads the Server Management program out of a download:
// a standalone zip, a .deb or an .rpm. A download's own bytes differ from
// build to build (timestamps, a package signature), so a release is compared
// with its source by the program inside, and this is how anyone takes that
// program out with nothing installed but Go.
package programfile

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"path"
	"strconv"
	"strings"
)

// Name is the program's file name in a Linux download; a Windows zip holds
// Name + ".exe".
const Name = "hyperdrop-server-management"

// packagedPath is where a .deb and an .rpm install the program.
const packagedPath = "usr/bin/" + Name

// MaxProgram bounds the program Extract answers; a real one is about 15 MB.
const MaxProgram = 256 << 20

// maxFiles bounds the entries Files answers; a real download holds under 20.
const maxFiles = 4096

// maxPayload bounds what a package's compressed payload may unpack to: a
// package is read to its end, and a real one unpacks to about 15 MB.
var maxPayload int64 = 4 * MaxProgram

// Extract answers the program inside archive, read by the kind its name
// ends in: .zip (the entry Name or Name.exe at the top), .deb or .rpm (the
// file installed as /usr/bin/hyperdrop-server-management).
func Extract(name string, archive []byte) ([]byte, error) {
	base := path.Base(strings.ReplaceAll(name, `\`, "/"))
	switch {
	case strings.HasSuffix(base, ".zip"):
		return fromZip(base, archive)
	case strings.HasSuffix(base, ".deb"):
		return fromDeb(base, archive)
	case strings.HasSuffix(base, ".rpm"):
		return fromRPM(base, archive)
	}
	return nil, fmt.Errorf("%s is neither a .zip, a .deb nor an .rpm: no program to read", base)
}

// Files answers the path of every regular file archive holds, in the
// archive's order and without a leading "./" or "/": a zip's entries, or the
// files a .deb or an .rpm installs.
func Files(name string, archive []byte) ([]string, error) {
	base := path.Base(strings.ReplaceAll(name, `\`, "/"))
	var files []string
	add := func(entry string, _ io.Reader) error {
		if len(files) == maxFiles {
			return fmt.Errorf("%s holds over %d files", base, maxFiles)
		}
		files = append(files, cleanPath(entry))
		return nil
	}
	var err error
	switch {
	case strings.HasSuffix(base, ".zip"):
		var zr *zip.Reader
		if zr, err = zip.NewReader(bytes.NewReader(archive), int64(len(archive))); err != nil {
			return nil, fmt.Errorf("%s is not a zip: %w", base, err)
		}
		for _, f := range zr.File {
			if !f.Mode().IsRegular() {
				continue
			}
			if err = add(f.Name, nil); err != nil {
				break
			}
		}
	case strings.HasSuffix(base, ".deb"):
		err = debEntries(base, archive, add)
	case strings.HasSuffix(base, ".rpm"):
		err = rpmEntries(base, archive, add)
	default:
		err = fmt.Errorf("%s is neither a .zip, a .deb nor an .rpm: no files to list", base)
	}
	if err != nil {
		return nil, err
	}
	return files, nil
}

// cleanPath is a package entry's name as dpkg and rpm write it ("./usr/…",
// "/usr/…" or "usr/…") without the leading "./" or "/".
func cleanPath(name string) string {
	if rest, ok := strings.CutPrefix(name, "./"); ok {
		return rest
	}
	return strings.TrimPrefix(name, "/")
}

// installsAsProgram reports whether a package entry of this name lands on
// the program's path however the name is spelled ("usr//bin/…", "../usr/…").
func installsAsProgram(name string) bool {
	return path.Clean("/"+name) == "/"+packagedPath
}

func readBounded(base string, r io.Reader) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, MaxProgram+1))
	if err != nil {
		return nil, fmt.Errorf("%s: reading the program: %w", base, err)
	}
	if len(b) > MaxProgram {
		return nil, fmt.Errorf("%s: the program is over %d MB", base, MaxProgram>>20)
	}
	return b, nil
}

// fromZip answers the one entry of archive that unpacks to the program. A
// zip is unpacked by tools that read its central directory or walk its local
// headers, onto file systems that ignore case or drop a name's trailing dots
// and spaces, and on Windows a short 8.3 alias (NAME~1.EXE) or a stream name
// (NAME:STREAM) reaches a file named otherwise. So archive is refused unless
// its local headers name its central directory's entries in the same order,
// no entry's name holds an alias or a stream, and exactly one entry, of any
// kind, unpacks to the program's file under every one of those rules; that
// entry must be a regular file.
func fromZip(base string, archive []byte) ([]byte, error) {
	zr, err := zip.NewReader(bytes.NewReader(archive), int64(len(archive)))
	if err != nil {
		return nil, fmt.Errorf("%s is not a zip: %w", base, err)
	}
	if err := localHeadersMatch(base, archive, zr.File); err != nil {
		return nil, err
	}
	var found *zip.File
	for _, f := range zr.File {
		if windowsAlias(f.Name) {
			return nil, fmt.Errorf("%s holds %q, a name Windows may resolve to another file", base, f.Name)
		}
		target := zipTarget(f.Name)
		if !strings.EqualFold(target, Name) && !strings.EqualFold(target, Name+".exe") {
			continue
		}
		if found != nil {
			return nil, fmt.Errorf("%s holds two programs, %q and %q", base, found.Name, f.Name)
		}
		found = f
	}
	if found == nil {
		return nil, fmt.Errorf("%s holds no %s", base, Name)
	}
	if !found.Mode().IsRegular() {
		return nil, fmt.Errorf("%s: %q is not a regular file", base, found.Name)
	}
	rc, err := found.Open()
	if err != nil {
		return nil, fmt.Errorf("%s: %w", base, err)
	}
	defer rc.Close()
	return readBounded(base, rc)
}

// zipTarget is the top-level path a zip entry of this name unpacks to,
// spelled so that two entries reaching one file compare equal under
// strings.EqualFold (the case folding of macOS and Windows): backslashes
// separate, each segment but "." and ".." loses the trailing dots and spaces
// Windows drops, and the path is cleaned.
func zipTarget(name string) string {
	segments := strings.Split(strings.ReplaceAll(name, `\`, "/"), "/")
	for i, s := range segments {
		if s != "." && s != ".." {
			segments[i] = strings.TrimRight(s, ". ")
		}
	}
	return strings.TrimPrefix(path.Clean("/"+strings.Join(segments, "/")), "/")
}

// windowsAlias reports whether a zip entry's name holds a stream separator
// or a tilde followed by a digit, the shape of an 8.3 short name: Windows
// resolves either to a file of another name.
func windowsAlias(name string) bool {
	if strings.Contains(name, ":") {
		return true
	}
	for i := 0; i+1 < len(name); i++ {
		if name[i] == '~' && name[i+1] >= '0' && name[i+1] <= '9' {
			return true
		}
	}
	return false
}

// localHeadersMatch walks archive's local file headers from its first byte
// and refuses it unless each names the central directory's entry in files,
// in the same order, with nothing between one entry's data (and the data
// descriptor after it, when its header puts its sizes there) and the next
// header, and the central directory right after the last.
func localHeadersMatch(base string, archive []byte, files []*zip.File) error {
	const localHeader, localSig, directorySig = 30, 0x04034b50, 0x02014b50
	off := int64(0)
	size := int64(len(archive))
	for _, f := range files {
		if off+localHeader > size || binary.LittleEndian.Uint32(archive[off:]) != localSig {
			return fmt.Errorf("%s: no local header for %q where the entry before it ends", base, f.Name)
		}
		descriptor := binary.LittleEndian.Uint16(archive[off+6:])&0x8 != 0
		nameEnd := off + localHeader + int64(binary.LittleEndian.Uint16(archive[off+26:]))
		dataStart := nameEnd + int64(binary.LittleEndian.Uint16(archive[off+28:]))
		if nameEnd > size || string(archive[off+localHeader:nameEnd]) != f.Name {
			return fmt.Errorf("%s: the local header of %q names another entry", base, f.Name)
		}
		if at, err := f.DataOffset(); err != nil || at != dataStart {
			return fmt.Errorf("%s: the local header of %q does not lead to its data", base, f.Name)
		}
		off = dataStart + int64(f.CompressedSize64)
		if descriptor {
			var ok bool
			if off, ok = pastDescriptor(archive, off, f); !ok {
				return fmt.Errorf("%s: no data descriptor for %q where its data ends", base, f.Name)
			}
		}
	}
	if off+4 > size || binary.LittleEndian.Uint32(archive[off:]) != directorySig {
		return fmt.Errorf("%s: bytes the central directory does not name follow the last entry", base)
	}
	return nil
}

// pastDescriptor answers where the data descriptor at off ends: an optional
// signature, the CRC-32, then both sizes in 4 or, in a zip64 entry, 8 bytes
// each, which must be f's.
func pastDescriptor(archive []byte, off int64, f *zip.File) (int64, bool) {
	const descriptorSig = 0x08074b50
	size := int64(len(archive))
	if off+4 <= size && binary.LittleEndian.Uint32(archive[off:]) == descriptorSig {
		off += 4
	}
	off += 4
	if off+8 <= size && uint64(binary.LittleEndian.Uint32(archive[off:])) == f.CompressedSize64 &&
		uint64(binary.LittleEndian.Uint32(archive[off+4:])) == f.UncompressedSize64 {
		return off + 8, true
	}
	if off+16 <= size && binary.LittleEndian.Uint64(archive[off:]) == f.CompressedSize64 &&
		binary.LittleEndian.Uint64(archive[off+8:]) == f.UncompressedSize64 {
		return off + 16, true
	}
	return 0, false
}

// visit is called with each regular file of a package, its name as the
// package writes it and its bytes.
type visit func(name string, body io.Reader) error

// programOf walks a whole package with entries and answers the program it
// installs. A package manager installs the last entry of a path, so a package
// that names the program's path twice is refused: the program answered is
// then the only one the package can install there.
func programOf(base string, archive []byte, entries func(string, []byte, visit) error) ([]byte, error) {
	var program []byte
	found := false
	err := entries(base, archive, func(name string, body io.Reader) error {
		if !installsAsProgram(name) {
			return nil
		}
		if found {
			return fmt.Errorf("%s holds two programs at %s", base, packagedPath)
		}
		b, err := readBounded(base, body)
		program, found = b, err == nil
		return err
	})
	if err != nil {
		return nil, err
	}
	if !found {
		return nil, fmt.Errorf("%s holds no %s", base, packagedPath)
	}
	return program, nil
}

func fromDeb(base string, archive []byte) ([]byte, error) {
	return programOf(base, archive, debEntries)
}

func fromRPM(base string, archive []byte) ([]byte, error) {
	return programOf(base, archive, rpmEntries)
}

// gunzip opens a gzip stream, and names any other compression by what
// carried it (a member's name, or the first bytes).
func gunzip(base, what string, data []byte) (io.Reader, error) {
	if len(data) < 2 || data[0] != 0x1f || data[1] != 0x8b {
		return nil, fmt.Errorf("%s: %s is not gzip-compressed, the one compression this reader opens", base, what)
	}
	zr, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, fmt.Errorf("%s: %s: %w", base, what, err)
	}
	return &payload{r: zr, left: maxPayload, base: base, what: what}, nil
}

// payload reads an unpacked stream and fails once it passes maxPayload.
type payload struct {
	r          io.Reader
	left       int64
	base, what string
}

func (p *payload) Read(b []byte) (int, error) {
	n, err := p.r.Read(b)
	if p.left -= int64(n); p.left < 0 {
		return 0, fmt.Errorf("%s: %s unpacks to over %d MB", p.base, p.what, maxPayload>>20)
	}
	return n, err
}

const arMagic = "!<arch>\n"

// debEntries walks a .deb: an ar archive whose data.tar.gz member holds the
// installed files.
func debEntries(base string, archive []byte, fn visit) error {
	if !bytes.HasPrefix(archive, []byte(arMagic)) {
		return fmt.Errorf("%s is not a .deb", base)
	}
	rest := archive[len(arMagic):]
	for len(rest) > 0 {
		if len(rest) < 60 || rest[58] != '`' || rest[59] != '\n' {
			return fmt.Errorf("%s: a damaged .deb member header", base)
		}
		member := strings.TrimRight(strings.TrimSpace(string(rest[:16])), "/")
		size, err := strconv.Atoi(strings.TrimSpace(string(rest[48:58])))
		if err != nil || size < 0 || size > len(rest)-60 {
			return fmt.Errorf("%s: the .deb ends inside its member %s", base, member)
		}
		body := rest[60 : 60+size]
		rest = rest[60+size:]
		if size%2 == 1 && len(rest) > 0 {
			rest = rest[1:]
		}
		if !strings.HasPrefix(member, "data.tar") {
			continue
		}
		zr, err := gunzip(base, member, body)
		if err != nil {
			return err
		}
		tr := tar.NewReader(zr)
		for {
			h, err := tr.Next()
			if errors.Is(err, io.EOF) {
				return nil
			}
			if err != nil {
				return fmt.Errorf("%s: %s: %w", base, member, err)
			}
			if h.Typeflag != tar.TypeReg {
				if h.Typeflag != tar.TypeDir && installsAsProgram(h.Name) {
					return fmt.Errorf("%s holds something other than a file at %s", base, packagedPath)
				}
				continue
			}
			if err := fn(h.Name, tr); err != nil {
				return err
			}
		}
	}
	return fmt.Errorf("%s holds no data archive", base)
}

var rpmLeadMagic = []byte{0xed, 0xab, 0xee, 0xdb}
var rpmHeaderMagic = []byte{0x8e, 0xad, 0xe8, 0x01}

// rpmHeaderLen answers the length of the header structure at the start of
// b: 16 bytes of preamble, 16 per index entry, then the store.
func rpmHeaderLen(b []byte) (int, bool) {
	if len(b) < 16 || !bytes.Equal(b[:4], rpmHeaderMagic) {
		return 0, false
	}
	entries := binary.BigEndian.Uint32(b[8:12])
	store := binary.BigEndian.Uint32(b[12:16])
	n := 16 + 16*uint64(entries) + uint64(store)
	if n > uint64(len(b)) {
		return 0, false
	}
	return int(n), true
}

// rpmEntries walks an .rpm: a 96-byte lead, the signature header (padded to
// eight bytes), the main header, then the installed files as a
// gzip-compressed cpio archive.
func rpmEntries(base string, archive []byte, fn visit) error {
	if len(archive) < 96 || !bytes.Equal(archive[:4], rpmLeadMagic) {
		return fmt.Errorf("%s is not an .rpm", base)
	}
	rest := archive[96:]
	n, ok := rpmHeaderLen(rest)
	if !ok {
		return fmt.Errorf("%s: a damaged .rpm signature header", base)
	}
	n = (n + 7) &^ 7
	if n > len(rest) {
		return fmt.Errorf("%s: the .rpm ends inside its signature header", base)
	}
	rest = rest[n:]
	n, ok = rpmHeaderLen(rest)
	if !ok {
		return fmt.Errorf("%s: a damaged .rpm header", base)
	}
	zr, err := gunzip(base, "the .rpm payload", rest[n:])
	if err != nil {
		return err
	}
	return cpioEntries(base, zr, fn)
}

// cpioEntries walks a cpio archive in the "new ASCII" format rpm writes: a
// 110-byte header of hex fields, the name, then the data, each padded to
// four bytes.
func cpioEntries(base string, r io.Reader, fn visit) error {
	var off int64
	skip := func(n int64) error {
		m, err := io.CopyN(io.Discard, r, n)
		off += m
		return err
	}
	pad := func() error { return skip((4 - off%4) % 4) }
	for {
		var head [110]byte
		if _, err := io.ReadFull(r, head[:]); err != nil {
			return fmt.Errorf("%s: the .rpm payload ends before its last entry: %w", base, err)
		}
		off += int64(len(head))
		if magic := string(head[:6]); magic != "070701" && magic != "070702" {
			return fmt.Errorf("%s: the .rpm payload is not a cpio archive this reader opens", base)
		}
		field := func(i int) (int64, error) {
			return strconv.ParseInt(string(head[6+8*i:14+8*i]), 16, 64)
		}
		mode, err1 := field(1)
		size, err2 := field(6)
		nameLen, err3 := field(11)
		if err1 != nil || err2 != nil || err3 != nil || size < 0 || nameLen < 1 || nameLen > 4096 {
			return fmt.Errorf("%s: a damaged entry in the .rpm payload", base)
		}
		nameBytes := make([]byte, nameLen)
		if _, err := io.ReadFull(r, nameBytes); err != nil {
			return fmt.Errorf("%s: the .rpm payload ends inside an entry's name: %w", base, err)
		}
		off += nameLen
		if err := pad(); err != nil {
			return fmt.Errorf("%s: the .rpm payload ends inside an entry: %w", base, err)
		}
		name := string(bytes.TrimRight(nameBytes, "\x00"))
		if name == "TRAILER!!!" {
			return nil
		}
		const regular = 0o100000
		body := &io.LimitedReader{R: r, N: size}
		const directory = 0o040000
		switch kind := mode & 0o170000; {
		case kind == regular:
			if err := fn(name, body); err != nil {
				return err
			}
		case kind != directory && installsAsProgram(name):
			return fmt.Errorf("%s holds something other than a file at %s", base, packagedPath)
		}
		off += size - body.N
		if err := skip(body.N); err != nil {
			return fmt.Errorf("%s: the .rpm payload ends inside %s: %w", base, name, err)
		}
		if err := pad(); err != nil {
			return fmt.Errorf("%s: the .rpm payload ends inside %s: %w", base, name, err)
		}
	}
}
