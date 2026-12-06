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
