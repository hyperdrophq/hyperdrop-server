package programfile_test

import (
	"bytes"
	"testing"

	"hyperdrop/servermanagement/programfile"
	"hyperdrop/servermanagement/programfile/fixture"
)

// A download is read before anything vouches for it. Whatever its bytes are,
// Extract answers a program within MaxProgram or an error, and Files a list
// or an error; neither reads past the archive.
func FuzzExtract(f *testing.F) {
	small := []byte("program")
	for _, kind := range []string{"a.zip", "a.deb", "a.rpm"} {
		f.Add(kind, fixture.Zip(map[string][]byte{programfile.Name: small, "README.txt": []byte("r")}))
		f.Add(kind, fixture.Deb("./usr/bin/"+programfile.Name, small))
		f.Add(kind, fixture.RPM("./usr/bin/"+programfile.Name, small))
		f.Add(kind, []byte{})
	}
	deb := fixture.Deb("./usr/bin/"+programfile.Name, small)
	rpm := fixture.RPM("./usr/bin/"+programfile.Name, small)
	f.Add("a.deb", deb[:len(deb)/2])
	f.Add("a.rpm", rpm[:len(rpm)/2])
	f.Add("a.rpm", rpm[:96+16])
	f.Add("a.txt", small)
	f.Fuzz(func(t *testing.T, name string, archive []byte) {
		before := bytes.Clone(archive)
		program, err := programfile.Extract(name, archive)
		if err != nil && program != nil {
			t.Fatalf("a refused download answered %d bytes", len(program))
		}
		if len(program) > programfile.MaxProgram {
			t.Fatalf("a program of %d bytes", len(program))
		}
		files, err := programfile.Files(name, archive)
		if err != nil && files != nil {
			t.Fatalf("a refused download listed %d files", len(files))
		}
		if !bytes.Equal(before, archive) {
			t.Fatal("the archive was changed")
		}
	})
}
