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

func fromZip(base string, archive []byte) ([]byte, error) {
	zr, err := zip.NewReader(bytes.NewReader(archive), int64(len(archive)))
	if err != nil {
		return nil, fmt.Errorf("%s is not a zip: %w", base, err)
	}
	var found *zip.File
	for _, f := range zr.File {
		if f.Name != Name && f.Name != Name+".exe" {
			continue
		}
		if found != nil {
			return nil, fmt.Errorf("%s holds two programs, %s and %s", base, found.Name, f.Name)
		}
		found = f
	}
	if found == nil {
		return nil, fmt.Errorf("%s holds no %s", base, Name)
	}
	rc, err := found.Open()
	if err != nil {
		return nil, fmt.Errorf("%s: %w", base, err)
	}
	defer rc.Close()
	return readBounded(base, rc)
}

// isProgramPath reports whether a package entry is the installed program;
// dpkg and rpm write it as "./usr/bin/…", "/usr/bin/…" or "usr/bin/…".
func isProgramPath(name string) bool {
	return strings.TrimPrefix(strings.TrimPrefix(name, "."), "/") == packagedPath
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
	return zr, nil
}

const arMagic = "!<arch>\n"

// fromDeb reads a .deb: an ar archive whose data.tar.gz member holds the
// installed files.
func fromDeb(base string, archive []byte) ([]byte, error) {
	if !bytes.HasPrefix(archive, []byte(arMagic)) {
		return nil, fmt.Errorf("%s is not a .deb", base)
	}
	rest := archive[len(arMagic):]
	for len(rest) > 0 {
		if len(rest) < 60 || rest[58] != '`' || rest[59] != '\n' {
			return nil, fmt.Errorf("%s: a damaged .deb member header", base)
		}
		member := strings.TrimRight(strings.TrimSpace(string(rest[:16])), "/")
		size, err := strconv.Atoi(strings.TrimSpace(string(rest[48:58])))
		if err != nil || size < 0 || size > len(rest)-60 {
			return nil, fmt.Errorf("%s: the .deb ends inside its member %s", base, member)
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
			return nil, err
		}
		tr := tar.NewReader(zr)
		for {
			h, err := tr.Next()
			if errors.Is(err, io.EOF) {
				return nil, fmt.Errorf("%s holds no %s", base, packagedPath)
			}
			if err != nil {
				return nil, fmt.Errorf("%s: %s: %w", base, member, err)
			}
			if h.Typeflag == tar.TypeReg && isProgramPath(h.Name) {
				return readBounded(base, tr)
			}
		}
	}
	return nil, fmt.Errorf("%s holds no data archive", base)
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

// fromRPM reads an .rpm: a 96-byte lead, the signature header (padded to
// eight bytes), the main header, then the installed files as a
// gzip-compressed cpio archive.
func fromRPM(base string, archive []byte) ([]byte, error) {
	if len(archive) < 96 || !bytes.Equal(archive[:4], rpmLeadMagic) {
		return nil, fmt.Errorf("%s is not an .rpm", base)
	}
	rest := archive[96:]
	n, ok := rpmHeaderLen(rest)
	if !ok {
		return nil, fmt.Errorf("%s: a damaged .rpm signature header", base)
	}
	n = (n + 7) &^ 7
	if n > len(rest) {
		return nil, fmt.Errorf("%s: the .rpm ends inside its signature header", base)
	}
	rest = rest[n:]
	n, ok = rpmHeaderLen(rest)
	if !ok {
		return nil, fmt.Errorf("%s: a damaged .rpm header", base)
	}
	zr, err := gunzip(base, "the .rpm payload", rest[n:])
	if err != nil {
		return nil, err
	}
	return fromCpio(base, zr)
}

// fromCpio walks a cpio archive in the "new ASCII" format rpm writes: a
// 110-byte header of hex fields, the name, then the data, each padded to
// four bytes.
func fromCpio(base string, r io.Reader) ([]byte, error) {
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
			return nil, fmt.Errorf("%s: the .rpm payload ends before its last entry: %w", base, err)
		}
		off += int64(len(head))
		if magic := string(head[:6]); magic != "070701" && magic != "070702" {
			return nil, fmt.Errorf("%s: the .rpm payload is not a cpio archive this reader opens", base)
		}
		field := func(i int) (int64, error) {
			return strconv.ParseInt(string(head[6+8*i:14+8*i]), 16, 64)
		}
		mode, err1 := field(1)
		size, err2 := field(6)
		nameLen, err3 := field(11)
		if err1 != nil || err2 != nil || err3 != nil || nameLen < 1 || nameLen > 4096 {
			return nil, fmt.Errorf("%s: a damaged entry in the .rpm payload", base)
		}
		nameBytes := make([]byte, nameLen)
		if _, err := io.ReadFull(r, nameBytes); err != nil {
			return nil, fmt.Errorf("%s: the .rpm payload ends inside an entry's name: %w", base, err)
		}
		off += nameLen
		if err := pad(); err != nil {
			return nil, fmt.Errorf("%s: the .rpm payload ends inside an entry: %w", base, err)
		}
		name := string(bytes.TrimRight(nameBytes, "\x00"))
		if name == "TRAILER!!!" {
			return nil, fmt.Errorf("%s holds no %s", base, packagedPath)
		}
		const regular = 0o100000
		if mode&0o170000 == regular && isProgramPath(name) {
			if size > MaxProgram {
				return nil, fmt.Errorf("%s: the program is over %d MB", base, MaxProgram>>20)
			}
			program := make([]byte, size)
			if _, err := io.ReadFull(r, program); err != nil {
				return nil, fmt.Errorf("%s: the .rpm payload ends inside the program: %w", base, err)
			}
			return program, nil
		}
		if err := skip(size); err != nil {
			return nil, fmt.Errorf("%s: the .rpm payload ends inside %s: %w", base, name, err)
		}
		if err := pad(); err != nil {
			return nil, fmt.Errorf("%s: the .rpm payload ends inside %s: %w", base, name, err)
		}
	}
}
