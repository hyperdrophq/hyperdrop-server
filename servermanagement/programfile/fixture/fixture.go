// Package fixture builds the smallest downloads programfile reads: a zip, a
// .deb and an .rpm holding one program. Tests link it; no program does.
package fixture

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"fmt"
	"io/fs"
)

// Zip is a standalone archive holding files by name.
func Zip(files map[string][]byte) []byte {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, b := range files {
		w, err := zw.Create(name)
		if err != nil {
			panic(err)
		}
		w.Write(b)
	}
	if err := zw.Close(); err != nil {
		panic(err)
	}
	return buf.Bytes()
}

// ZipOf is a standalone archive holding files in the order given; a Link
// is a symbolic link to its Body.
func ZipOf(files ...File) []byte {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, f := range files {
		h := &zip.FileHeader{Name: f.Path, Method: zip.Deflate}
		if f.Link {
			h.SetMode(fs.ModeSymlink | 0o777)
		}
		w, err := zw.CreateHeader(h)
		if err != nil {
			panic(err)
		}
		w.Write(f.Body)
	}
	if err := zw.Close(); err != nil {
		panic(err)
	}
	return buf.Bytes()
}

func gz(b []byte) []byte {
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	zw.Write(b)
	zw.Close()
	return buf.Bytes()
}

func arMember(buf *bytes.Buffer, name string, data []byte) {
	fmt.Fprintf(buf, "%-16s%-12d%-6d%-6d%-8s%-10d`\n", name, 0, 0, 0, "100644", len(data))
	buf.Write(data)
	if len(data)%2 == 1 {
		buf.WriteByte('\n')
	}
}

// File is one entry a package fixture installs: its path as the package
// writes it and its bytes, or, with Link, a symbolic link to the path Body
// names.
type File struct {
	Path string
	Body []byte
	Link bool
}

// Deb is a .deb whose data archive holds program at path (dpkg writes
// "./usr/bin/<name>") beside one other file.
func Deb(path string, program []byte) []byte {
	return DebOf(File{Path: "./usr/share/doc/readme", Body: []byte("readme")}, File{Path: path, Body: program})
}

// DebOf is a .deb whose data archive holds files, in order.
func DebOf(files ...File) []byte {
	var data bytes.Buffer
	tw := tar.NewWriter(&data)
	for _, f := range files {
		if f.Link {
			tw.WriteHeader(&tar.Header{Name: f.Path, Mode: 0o777, Linkname: string(f.Body), Typeflag: tar.TypeSymlink})
			continue
		}
		tw.WriteHeader(&tar.Header{Name: f.Path, Mode: 0o755, Size: int64(len(f.Body)), Typeflag: tar.TypeReg})
		tw.Write(f.Body)
	}
	tw.Close()
	var buf bytes.Buffer
	buf.WriteString("!<arch>\n")
	arMember(&buf, "debian-binary", []byte("2.0\n"))
	arMember(&buf, "control.tar.gz", gz([]byte("control")))
	arMember(&buf, "data.tar.gz", gz(data.Bytes()))
	return buf.Bytes()
}

func rpmHeader(store []byte) []byte {
	var buf bytes.Buffer
	buf.Write([]byte{0x8e, 0xad, 0xe8, 0x01, 0, 0, 0, 0})
	binary.Write(&buf, binary.BigEndian, uint32(1))
	binary.Write(&buf, binary.BigEndian, uint32(len(store)))
	buf.Write(make([]byte, 16))
	buf.Write(store)
	return buf.Bytes()
}

func cpioEntry(buf *bytes.Buffer, name string, data []byte, mode int) {
	fmt.Fprintf(buf, "070701%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x",
		1, mode, 0, 0, 1, 0, len(data), 0, 0, 0, 0, len(name)+1, 0)
	buf.WriteString(name)
	buf.WriteByte(0)
	for buf.Len()%4 != 0 {
		buf.WriteByte(0)
	}
	buf.Write(data)
	for buf.Len()%4 != 0 {
		buf.WriteByte(0)
	}
}

// RPM is an .rpm whose payload holds program at path (rpm writes
// "./usr/bin/<name>") beside one other file. Its signature header's store is
// five bytes, so the padding before the main header is exercised.
func RPM(path string, program []byte) []byte {
	return RPMOf(File{Path: "./usr/share/doc/readme", Body: []byte("readme")}, File{Path: path, Body: program})
}

// RPMOf is an .rpm whose payload holds files, in order, under the same
// headers as RPM.
func RPMOf(files ...File) []byte {
	var cpio bytes.Buffer
	for _, f := range files {
		mode := 0o100755
		if f.Link {
			mode = 0o120777
		}
		cpioEntry(&cpio, f.Path, f.Body, mode)
	}
	cpioEntry(&cpio, "TRAILER!!!", nil, 0)
	var buf bytes.Buffer
	lead := make([]byte, 96)
	copy(lead, []byte{0xed, 0xab, 0xee, 0xdb, 3, 0})
	buf.Write(lead)
	buf.Write(rpmHeader([]byte("store")))
	for buf.Len()%8 != 0 {
		buf.WriteByte(0)
	}
	buf.Write(rpmHeader([]byte("main header store")))
	buf.Write(gz(cpio.Bytes()))
	return buf.Bytes()
}
