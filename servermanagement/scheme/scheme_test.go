package scheme

import (
	"errors"
	"reflect"
	"testing"

	servermanagement "hyperdrop/servermanagement"
)

// mapStore is Store over a map, keyed "key|name", counting writes.
type mapStore struct {
	values         map[string]string
	writes         int
	getErr, setErr error
}

func newMapStore() *mapStore { return &mapStore{values: map[string]string{}} }

func (m *mapStore) Get(key, name string) (string, bool, error) {
	if m.getErr != nil {
		return "", false, m.getErr
	}
	v, ok := m.values[key+"|"+name]
	return v, ok, nil
}

func (m *mapStore) Set(key, name, value string) error {
	if m.setErr != nil {
		return m.setErr
	}
	m.writes++
	m.values[key+"|"+name] = value
	return nil
}

const exe = `C:\Users\ann\Downloads\server-management\hyperdrop-server-management.exe`

func TestTheFirstRunRegistersTheScheme(t *testing.T) {
	s := newMapStore()
	wrote, err := Register(s, exe)
	if err != nil || !wrote {
		t.Fatalf("wrote %v, %v", wrote, err)
	}
	want := map[string]string{
		"hyperdrop-server-management|":                    "URL:HyperDrop Server Management",
		"hyperdrop-server-management|URL Protocol":        "",
		`hyperdrop-server-management\DefaultIcon|`:        `"` + exe + `",0`,
		`hyperdrop-server-management\shell\open\command|`: `"` + exe + `" "%1"`,
	}
	if !reflect.DeepEqual(s.values, want) {
		t.Fatalf("registry %v", s.values)
	}
	if Key != servermanagement.Scheme {
		t.Fatalf("key %q is not the scheme %q", Key, servermanagement.Scheme)
	}
}

func TestARunFromTheSamePathWritesNothing(t *testing.T) {
	s := newMapStore()
	Register(s, exe)
	s.writes = 0
	// The registry's case is not the path's: NTFS names one file either way.
	s.values[CommandKey+"|"] = `"C:\USERS\ann\Downloads\server-management\hyperdrop-server-management.exe" "%1"`
	if wrote, err := Register(s, exe); err != nil || wrote || s.writes != 0 {
		t.Fatalf("wrote %v (%d values), %v", wrote, s.writes, err)
	}
}

func TestAMovedProgramRegistersItsNewPath(t *testing.T) {
	s := newMapStore()
	Register(s, exe)
	moved := `D:\Tools\hyperdrop-server-management.exe`
	if wrote, err := Register(s, moved); err != nil || !wrote {
		t.Fatalf("wrote %v, %v", wrote, err)
	}
	if got := s.values[CommandKey+"|"]; got != `"`+moved+`" "%1"` {
		t.Fatalf("command %q", got)
	}
}

func TestAKeyMissingItsURLProtocolMarkIsWrittenAgain(t *testing.T) {
	s := newMapStore()
	s.values[CommandKey+"|"] = Command(exe)
	if wrote, err := Register(s, exe); err != nil || !wrote {
		t.Fatalf("wrote %v, %v", wrote, err)
	}
	if _, ok := s.values[Key+"|URL Protocol"]; !ok {
		t.Fatal("URL Protocol was not written")
	}
}

func TestAnotherProgramsClaimIsTakenBack(t *testing.T) {
	s := newMapStore()
	s.values[Key+"|URL Protocol"] = ""
	s.values[CommandKey+"|"] = `"C:\Other\claim.exe" "%1"`
	if wrote, err := Register(s, exe); err != nil || !wrote || s.values[CommandKey+"|"] != Command(exe) {
		t.Fatalf("wrote %v, %v: %q", wrote, err, s.values[CommandKey+"|"])
	}
}

func TestAnUnreadableRegistryIsWrittenAnyway(t *testing.T) {
	s := newMapStore()
	s.getErr = errors.New("access denied")
	if wrote, err := Register(s, exe); err != nil || !wrote {
		t.Fatalf("wrote %v, %v", wrote, err)
	}
}

func TestAFailedWriteIsReported(t *testing.T) {
	s := newMapStore()
	s.setErr = errors.New("access denied")
	if wrote, err := Register(s, exe); err == nil || wrote {
		t.Fatalf("wrote %v, %v", wrote, err)
	}
}

func TestNoPathOrASetAsideCopyIsNeverRegistered(t *testing.T) {
	for _, p := range []string{"", exe + ".old", exe + ".OLD", `C:\a"b.exe`, "C:\\a\x00.exe"} {
		s := newMapStore()
		if wrote, err := Register(s, p); err == nil || wrote || len(s.values) != 0 {
			t.Fatalf("%q: wrote %v, %v, %v", p, wrote, err, s.values)
		}
	}
}
