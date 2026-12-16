package programfile_test

import (
	"bytes"
	"strings"
	"testing"

	"hyperdrop/servermanagement/programfile"
	"hyperdrop/servermanagement/programfile/fixture"
)

var program = bytes.Repeat([]byte("program bytes "), 1000)

func TestExtractReadsTheProgramOfEveryDownload(t *testing.T) {
	for name, archive := range map[string][]byte{
		"server-management-1.2.3-4-linux-amd64.zip":          fixture.Zip(map[string][]byte{"hyperdrop-server-management": program, "README.txt": []byte("r")}),
		"server-management-1.2.3-4-windows-amd64.zip":        fixture.Zip(map[string][]byte{"hyperdrop-server-management.exe": program, "hyperdrop-server-management.exe.sig": []byte("s"), "README.txt": []byte("r")}),
		"hyperdrop-server-management_1.2.3-4_amd64.deb":      fixture.Deb("./usr/bin/hyperdrop-server-management", program),
		"hyperdrop-server-management_1.2.3-4_arm64.deb":      fixture.Deb("usr/bin/hyperdrop-server-management", program),
		"hyperdrop-server-management-1.2.3-4.x86_64.rpm":     fixture.RPM("./usr/bin/hyperdrop-server-management", program),
		"hyperdrop-server-management-1.2.3-4.aarch64.rpm":    fixture.RPM("/usr/bin/hyperdrop-server-management", program),
		"/some/folder/hyperdrop-server-management_9_all.deb": fixture.Deb("./usr/bin/hyperdrop-server-management", program),
	} {
		got, err := programfile.Extract(name, archive)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if !bytes.Equal(got, program) {
			t.Errorf("%s: %d bytes, not the program's %d", name, len(got), len(program))
		}
	}
}

func TestExtractRefusesWhatHoldsNoProgram(t *testing.T) {
	for name, c := range map[string]struct {
		archive []byte
		want    string
	}{
		"a.zip":         {fixture.Zip(map[string][]byte{"README.txt": []byte("r")}), "holds no"},
		"b.zip":         {fixture.Zip(map[string][]byte{"sub/hyperdrop-server-management": program}), "holds no"},
		"both.zip":      {fixture.Zip(map[string][]byte{"hyperdrop-server-management": program, "hyperdrop-server-management.exe": program}), "two programs"},
		"a.deb":         {fixture.Deb("./usr/bin/another", program), "holds no"},
		"a.rpm":         {fixture.RPM("./usr/bin/another", program), "holds no"},
		"notzip.zip":    {[]byte("archive notzip.zip"), "zip"},
		"notdeb.deb":    {[]byte("archive notdeb.deb"), "not a .deb"},
		"notrpm.rpm":    {[]byte("archive notrpm.rpm"), "not an .rpm"},
		"swapped.rpm":   {fixture.Deb("./usr/bin/hyperdrop-server-management", program), "not an .rpm"},
		"disk.dmg":      {[]byte("image"), "no program to read"},
		"truncated.deb": {fixture.Deb("./usr/bin/hyperdrop-server-management", program)[:400], ""},
		"truncated.rpm": {fixture.RPM("./usr/bin/hyperdrop-server-management", program)[:300], ""},
		"empty.rpm":     {nil, "not an .rpm"},
	} {
		got, err := programfile.Extract(name, c.archive)
		if err == nil {
			t.Errorf("%s: answered %d bytes", name, len(got))
			continue
		}
		if !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q in it", name, err, c.want)
		}
	}
}

// A .deb whose data archive is compressed another way is refused by the
// compression's name, never read as holding no program.
func TestExtractNamesACompressionItCannotOpen(t *testing.T) {
	xz := fixture.Deb("./usr/bin/hyperdrop-server-management", program)
	member := bytes.Index(xz, []byte("data.tar.gz "))
	copy(xz[member:], "data.tar.xz ")
	copy(xz[member+60:], []byte{0xfd, '7', 'z', 'X', 'Z', 0})
	if _, err := programfile.Extract("a.deb", xz); err == nil || !strings.Contains(err.Error(), "data.tar.xz") {
		t.Fatalf("a data.tar.xz member: %v", err)
	}
}

// Files lists what a download holds, by the path each file is installed or
// unpacked at, with no leading "./" or "/".
func TestFilesListsWhatADownloadHolds(t *testing.T) {
	for name, c := range map[string]struct {
		archive []byte
		want    []string
	}{
		"a.zip": {fixture.Zip(map[string][]byte{"hyperdrop-server-management": program}), []string{"hyperdrop-server-management"}},
		"a.deb": {fixture.Deb("./usr/bin/hyperdrop-server-management", program), []string{"usr/share/doc/readme", "usr/bin/hyperdrop-server-management"}},
		"a.rpm": {fixture.RPM("/usr/bin/hyperdrop-server-management", program), []string{"usr/share/doc/readme", "usr/bin/hyperdrop-server-management"}},
	} {
		got, err := programfile.Files(name, c.archive)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if strings.Join(got, "\n") != strings.Join(c.want, "\n") {
			t.Errorf("%s holds %q, want %q", name, got, c.want)
		}
	}
	if _, err := programfile.Files("notdeb.deb", []byte("x")); err == nil {
		t.Error("a file that is no .deb was listed")
	}
	if _, err := programfile.Files("truncated.rpm", fixture.RPM("./usr/bin/hyperdrop-server-management", program)[:300]); err == nil {
		t.Error("a truncated .rpm was listed")
	}
	if _, err := programfile.Files("disk.dmg", []byte("image")); err == nil {
		t.Error("a disk image was listed")
	}
}

// A package manager installs the last entry of a path, and a reader that
// answered the first would vouch for bytes that are not the installed
// program. A package naming the program twice is refused, and an entry is the
// program only by its exact path.
func TestExtractVouchesOnlyForTheProgramAPackageInstalls(t *testing.T) {
	const path = "./usr/bin/hyperdrop-server-management"
	other := []byte("another program")
	for name, archive := range map[string][]byte{
		"twice.deb":       fixture.DebOf(fixture.File{Path: path, Body: other}, fixture.File{Path: path, Body: program}),
		"twice.rpm":       fixture.RPMOf(fixture.File{Path: path, Body: other}, fixture.File{Path: path, Body: program}),
		"twospelling.deb": fixture.DebOf(fixture.File{Path: "usr/bin/hyperdrop-server-management", Body: other}, fixture.File{Path: path, Body: program}),
		"twospelling.rpm": fixture.RPMOf(fixture.File{Path: "/usr/bin/hyperdrop-server-management", Body: other}, fixture.File{Path: path, Body: program}),
		"dotdot.deb":      fixture.DebOf(fixture.File{Path: path, Body: program}, fixture.File{Path: "../usr/bin/hyperdrop-server-management", Body: other}),
		"slashes.rpm":     fixture.RPMOf(fixture.File{Path: path, Body: program}, fixture.File{Path: ".//usr/bin/./hyperdrop-server-management", Body: other}),
	} {
		got, err := programfile.Extract(name, archive)
		if err == nil {
			t.Errorf("%s: answered %d bytes", name, len(got))
			continue
		}
		if !strings.Contains(err.Error(), "two programs") {
			t.Errorf("%s: %v, want it to name two programs", name, err)
		}
	}
	for name, archive := range map[string][]byte{
		"decoy.deb":      fixture.DebOf(fixture.File{Path: ".usr/bin/hyperdrop-server-management", Body: other}, fixture.File{Path: path, Body: program}),
		"decoy.rpm":      fixture.RPMOf(fixture.File{Path: ".usr/bin/hyperdrop-server-management", Body: other}, fixture.File{Path: path, Body: program}),
		"decoyafter.deb": fixture.DebOf(fixture.File{Path: path, Body: program}, fixture.File{Path: "usr/bin/hyperdrop-server-management.bak", Body: other}),
		"decoyafter.rpm": fixture.RPMOf(fixture.File{Path: path, Body: program}, fixture.File{Path: "./opt/usr/bin/hyperdrop-server-management", Body: other}),
	} {
		got, err := programfile.Extract(name, archive)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if !bytes.Equal(got, program) {
			t.Errorf("%s: answered %q, not the installed program", name, got[:min(len(got), 20)])
		}
	}
	link := fixture.File{Path: path, Body: []byte("/opt/another"), Link: true}
	for name, archive := range map[string][]byte{
		"linked.deb": fixture.DebOf(fixture.File{Path: path, Body: program}, link),
		"linked.rpm": fixture.RPMOf(fixture.File{Path: path, Body: program}, link),
	} {
		got, err := programfile.Extract(name, archive)
		if err == nil {
			t.Errorf("%s: answered %d bytes for a path the package makes a link", name, len(got))
		} else if !strings.Contains(err.Error(), "other than a file") {
			t.Errorf("%s: %v", name, err)
		}
	}
	files, err := programfile.Files("decoy.deb", fixture.DebOf(fixture.File{Path: ".usr/bin/x", Body: other}, fixture.File{Path: "./usr/bin/y", Body: other}, fixture.File{Path: "/usr/bin/z", Body: other}))
	if err != nil || strings.Join(files, " ") != ".usr/bin/x usr/bin/y usr/bin/z" {
		t.Errorf("Files answered %q, %v", files, err)
	}
}

// A zip is unpacked by tools that read its central directory or walk its
// local headers, onto file systems that ignore case or drop a name's
// trailing dots and spaces, and on Windows resolve a short 8.3 alias to a
// long name. A zip holding a second entry that any of them unpacks over the
// program is refused, so the program answered is the one any of them leaves.
func TestExtractVouchesOnlyForTheProgramAZipUnpacks(t *testing.T) {
	other := []byte("another program")
	for _, c := range []struct{ name, second string }{
		{"dotslash", "./hyperdrop-server-management"},
		{"upper", "HYPERDROP-SERVER-MANAGEMENT"},
		{"dot", "hyperdrop-server-management."},
		{"space", "hyperdrop-server-management "},
		{"dotdot", "sub/../hyperdrop-server-management"},
		{"fold", "hyperdrop-\u017ferver-management"},
		{"dir", "hyperdrop-server-management/"},
	} {
		for _, first := range []bool{true, false} {
			files := []fixture.File{{Path: programfile.Name, Body: program}, {Path: c.second, Body: other}}
			if !first {
				files[0], files[1] = files[1], files[0]
			}
			got, err := programfile.Extract(c.name+".zip", fixture.ZipOf(files...))
			if err == nil || !strings.Contains(err.Error(), "two programs") {
				t.Errorf("%s (genuine first %v): answered %d bytes, %v", c.name, first, len(got), err)
			}
		}
	}
	exe := programfile.Name + ".exe"
	for _, second := range []string{"Hyperdrop-Server-Management.EXE", exe + ". ", ".//" + exe} {
		got, err := programfile.Extract("w.zip", fixture.ZipOf(fixture.File{Path: exe, Body: program}, fixture.File{Path: second, Body: other}))
		if err == nil || !strings.Contains(err.Error(), "two programs") {
			t.Errorf("%q: answered %d bytes, %v", second, len(got), err)
		}
	}
	for _, c := range []struct{ second, want string }{
		{"HYPERD~1.EXE", "another file"},
		{"hyperd~2", "another file"},
		{exe + "::$DATA", "another file"},
		{"README.txt:x", "another file"},
	} {
		got, err := programfile.Extract("w.zip", fixture.ZipOf(fixture.File{Path: exe, Body: program}, fixture.File{Path: c.second, Body: other}))
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%q: answered %d bytes, %v", c.second, len(got), err)
		}
	}
	link := fixture.ZipOf(fixture.File{Path: programfile.Name, Body: []byte("/opt/another"), Link: true})
	if got, err := programfile.Extract("link.zip", link); err == nil || !strings.Contains(err.Error(), "not a regular file") {
		t.Errorf("a link at the program's name: answered %d bytes, %v", len(got), err)
	}
	for _, decoy := range []string{programfile.Name + ".bak", "sub/" + programfile.Name, exe + ".sig", "~notes.txt"} {
		got, err := programfile.Extract("d.zip", fixture.ZipOf(fixture.File{Path: programfile.Name, Body: program}, fixture.File{Path: decoy, Body: other}))
		if err != nil || !bytes.Equal(got, program) {
			t.Errorf("decoy %q: %v", decoy, err)
		}
	}
}

// A zip whose local headers name other entries than its central directory
// is refused: a tool walking the local headers would unpack other bytes as
// the program than the directory names.
func TestExtractRefusesAZipWhoseLocalHeadersDisagree(t *testing.T) {
	const evil = "hyperdrop-server-managemenX"
	z := fixture.ZipOf(fixture.File{Path: programfile.Name, Body: program}, fixture.File{Path: evil, Body: []byte("another program")})
	first := bytes.Index(z, []byte(programfile.Name))
	second := bytes.Index(z[first+1:], []byte(evil)) + first + 1
	copy(z[first:], evil)
	copy(z[second:], programfile.Name)
	if got, err := programfile.Extract("swapped.zip", z); err == nil || !strings.Contains(err.Error(), "local header") {
		t.Errorf("answered %d bytes, %v", len(got), err)
	}
}
