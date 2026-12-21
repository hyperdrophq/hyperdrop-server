package forward

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func open(t *testing.T, path string) *Store {
	t.Helper()
	s, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func domains(es []Entry) []string {
	var out []string
	for _, e := range es {
		out = append(out, e.Domain)
	}
	return out
}

func TestRoundTripKeepsAFreeNamesToken(t *testing.T) {
	path := filepath.Join(t.TempDir(), "forwards")
	s := open(t, path)
	free := Entry{Domain: "Old.hyperdrop.link.", Kind: KindFree, Since: 10, Name: "old", Token: "tok",
		LastUpdate: 5, LastIP: "203.0.113.7", LastProbe: "203.0.113.7"}
	if err := s.Put(free); err != nil {
		t.Fatal(err)
	}
	again := open(t, path)
	got, ok := again.Get("old.hyperdrop.link")
	if !ok || got.Token != "tok" || got.Name != "old" || got.State != StateForwarding || got.LastIP != "203.0.113.7" {
		t.Fatalf("reloaded entry = %+v, %v", got, ok)
	}
	fi, err := os.Stat(path)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode = %v, %v; the file holds a token", fi, err)
	}
	if entries, _ := os.ReadDir(filepath.Dir(path)); len(entries) != 1 {
		t.Fatalf("directory holds %v, want the file alone", entries)
	}
}

func TestAnOwnEntryCarriesNoFreeNameFields(t *testing.T) {
	s := open(t, filepath.Join(t.TempDir(), "forwards"))
	if err := s.Put(Entry{Domain: "old.example.com", Kind: KindOwn, Name: "x", Token: "t", LastIP: "203.0.113.1"}); err != nil {
		t.Fatal(err)
	}
	got, _ := s.Get("old.example.com")
	if got.Name != "" || got.Token != "" || got.LastIP != "" || got.Free() {
		t.Fatalf("own entry = %+v", got)
	}
}

func TestTheCurrentDomainNeverForwards(t *testing.T) {
	s := open(t, filepath.Join(t.TempDir(), "forwards"))
	_ = s.Put(Entry{Domain: "a.example.com", Kind: KindOwn})
	if !s.Forwards("A.example.com.", "b.example.com") {
		t.Fatal("an old address does not forward")
	}
	if s.Forwards("a.example.com", "a.example.com") {
		t.Fatal("the current domain forwards to itself")
	}
	if got := s.Forwarding("a.example.com"); len(got) != 0 {
		t.Fatalf("Forwarding(current) = %v", got)
	}
	if s.Forwards("", "b.example.com") || s.Forwards("other.example.com", "b.example.com") {
		t.Fatal("an unlisted host forwards")
	}
}

func TestTrimKeepsTheAddressLastLeft(t *testing.T) {
	path := filepath.Join(t.TempDir(), "forwards")
	s := open(t, path)
	_ = s.Put(Entry{Domain: "a.hyperdrop.link", Kind: KindFree, Name: "a", Token: "ta"})
	_ = s.Put(Entry{Domain: "b.example.com", Kind: KindOwn})
	_ = s.Put(Entry{Domain: "c.example.com", Kind: KindOwn})
	ended, err := s.Trim("d.example.com")
	if err != nil {
		t.Fatal(err)
	}
	if got := domains(ended); !reflect.DeepEqual(got, []string{"a.hyperdrop.link", "b.example.com"}) {
		t.Fatalf("ended = %v", got)
	}
	if got := domains(s.Entries()); !reflect.DeepEqual(got, []string{"c.example.com"}) {
		t.Fatalf("kept = %v", got)
	}
	want := []Release{{Name: "a", Token: "ta"}}
	if got := open(t, path).Releasing(); !reflect.DeepEqual(got, want) {
		t.Fatalf("releasing after a reload = %v, want %v", got, want)
	}
	if ended, _ := s.Trim("d.example.com"); ended != nil {
		t.Fatalf("a second trim ended %v", ended)
	}
	if err := s.Released(want[0]); err != nil || len(open(t, path).Releasing()) != 0 {
		t.Fatalf("released: %v, %v", err, s.Releasing())
	}
}

func TestTrimLeavesTheCurrentDomainsEntryToTheCaller(t *testing.T) {
	s := open(t, filepath.Join(t.TempDir(), "forwards"))
	_ = s.Put(Entry{Domain: "a.example.com", Kind: KindOwn})
	_ = s.Put(Entry{Domain: "b.hyperdrop.link", Kind: KindFree, Name: "b", Token: "tb"})
	ended, _ := s.Trim("b.hyperdrop.link")
	if ended != nil {
		t.Fatalf("ended = %v", ended)
	}
	if got := domains(s.Entries()); !reflect.DeepEqual(got, []string{"a.example.com", "b.hyperdrop.link"}) {
		t.Fatalf("kept = %v", got)
	}
}

func TestPutAgainMovesAnEntryToTheNewestPlace(t *testing.T) {
	s := open(t, filepath.Join(t.TempDir(), "forwards"))
	_ = s.Put(Entry{Domain: "a.example.com", Kind: KindOwn, Since: 1})
	_ = s.Put(Entry{Domain: "b.example.com", Kind: KindOwn, Since: 2})
	_ = s.Put(Entry{Domain: "a.example.com", Kind: KindOwn, Since: 3})
	if got := domains(s.Entries()); !reflect.DeepEqual(got, []string{"b.example.com", "a.example.com"}) {
		t.Fatalf("order = %v", got)
	}
}

func TestRemoveOwesTheNamesServiceNothing(t *testing.T) {
	s := open(t, filepath.Join(t.TempDir(), "forwards"))
	_ = s.Put(Entry{Domain: "a.hyperdrop.link", Kind: KindFree, Name: "a", Token: "ta"})
	e, ok, err := s.Remove("a.hyperdrop.link")
	if err != nil || !ok || e.Token != "ta" {
		t.Fatalf("Remove = %+v, %v, %v", e, ok, err)
	}
	if len(s.Entries()) != 0 || len(s.Releasing()) != 0 {
		t.Fatalf("after a remove: %v, %v", s.Entries(), s.Releasing())
	}
	if _, ok, _ := s.Remove("a.hyperdrop.link"); ok {
		t.Fatal("removed twice")
	}
}

func TestChangeEditsInPlace(t *testing.T) {
	s := open(t, filepath.Join(t.TempDir(), "forwards"))
	_ = s.Put(Entry{Domain: "a.example.com", Kind: KindOwn})
	ok, err := s.Change("a.example.com", func(e *Entry) { e.State = StateWaiting; e.Domain = "x" })
	if err != nil || !ok {
		t.Fatal(ok, err)
	}
	if e, _ := s.Get("a.example.com"); e.State != StateWaiting {
		t.Fatalf("entry = %+v", e)
	}
	if ok, _ := s.Change("missing.example.com", func(*Entry) {}); ok {
		t.Fatal("changed a missing entry")
	}
}

func TestTheReleasingQueueIsBounded(t *testing.T) {
	s := open(t, filepath.Join(t.TempDir(), "forwards"))
	for i := 0; i < releasingKept+3; i++ {
		name := "name" + string(rune('a'+i))
		_ = s.Put(Entry{Domain: name + ".hyperdrop.link", Kind: KindFree, Name: name, Token: "t" + name})
		_ = s.Put(Entry{Domain: "next.example.com", Kind: KindOwn})
		if _, err := s.Trim("current.example.com"); err != nil {
			t.Fatal(err)
		}
		_, _, _ = s.Remove("next.example.com")
	}
	got := s.Releasing()
	if len(got) != releasingKept || got[len(got)-1].Name != "name"+string(rune('a'+releasingKept+2)) {
		t.Fatalf("releasing = %v", got)
	}
}

func TestAFileThatDoesNotParseIsSetAside(t *testing.T) {
	path := filepath.Join(t.TempDir(), "forwards")
	if err := os.WriteFile(path, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	s := open(t, path)
	if len(s.Entries()) != 0 {
		t.Fatalf("entries = %v", s.Entries())
	}
	if b, err := os.ReadFile(path + ".corrupt"); err != nil || string(b) != "{not json" {
		t.Fatalf("set-aside copy = %q, %v", b, err)
	}
	if err := s.Put(Entry{Domain: "a.example.com", Kind: KindOwn}); err != nil {
		t.Fatal(err)
	}
}

func TestLoadDropsEntriesItCannotUse(t *testing.T) {
	path := filepath.Join(t.TempDir(), "forwards")
	body := `{"v":1,"names":[{"domain":"","kind":"own"},{"domain":"a.example.com","kind":"other"},{"domain":"B.example.com","kind":"own","state":"waiting"}]}`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	got := open(t, path).Entries()
	if len(got) != 1 || got[0].Domain != "b.example.com" || got[0].State != StateWaiting {
		t.Fatalf("entries = %+v", got)
	}
}

// A failed write leaves the list in memory as it was: the caller reports
// the failure and the file still says what the server does.
func TestAFailedWriteChangesNothing(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "forwards")
	s := open(t, path)
	_ = s.Put(Entry{Domain: "a.example.com", Kind: KindOwn})
	s.path = filepath.Join(dir, "missing", "forwards")
	if err := s.Put(Entry{Domain: "b.example.com", Kind: KindOwn}); err == nil {
		t.Fatal("a write into a missing directory succeeded")
	}
	if _, err := s.Trim("a.example.com"); err != nil {
		t.Fatalf("a trim with nothing to end wrote: %v", err)
	}
	if got := domains(s.Entries()); !reflect.DeepEqual(got, []string{"a.example.com"}) {
		t.Fatalf("entries = %v", got)
	}
}

func TestANilStoreHoldsNothing(t *testing.T) {
	var s *Store
	if s.Forwards("a.example.com", "b.example.com") || s.Entries() != nil || s.Forwarding("") != nil || s.Releasing() != nil {
		t.Fatal("a nil store answered an entry")
	}
	if err := s.Put(Entry{Domain: "a.example.com"}); err == nil {
		t.Fatal("a nil store took a write")
	}
	if ended, err := s.Trim("a.example.com"); ended != nil || err != nil {
		t.Fatal(ended, err)
	}
}

func TestTheFileNamesItsVersion(t *testing.T) {
	path := filepath.Join(t.TempDir(), "forwards")
	s := open(t, path)
	_, _, _ = s.Remove("a.example.com")
	_ = s.Put(Entry{Domain: "a.example.com", Kind: KindOwn, Since: 7})
	b, _ := os.ReadFile(path)
	want := `{"v":1,"names":[{"domain":"a.example.com","kind":"own","since":7,"state":"forwarding"}]}`
	if strings.TrimSpace(string(b)) != want {
		t.Fatalf("file = %s\nwant   %s", b, want)
	}
}

func TestChangedIsToldAfterEveryWriteAndOnlyThen(t *testing.T) {
	dir := t.TempDir()
	s := open(t, filepath.Join(dir, "forwards"))
	told := 0
	s.Changed = func() {
		told++
		// The lock is released: the hook reads the list it was told about.
		_ = s.Entries()
	}
	_ = s.Put(Entry{Domain: "a.hyperdrop.link", Kind: KindFree, Name: "a", Token: "ta"})
	_ = s.Put(Entry{Domain: "b.example.com", Kind: KindOwn})
	_, _ = s.Change("b.example.com", func(e *Entry) { e.State = StateWaiting })
	_, _ = s.Trim("c.example.com")
	_ = s.Released(Release{Name: "a", Token: "ta"})
	_, _, _ = s.Remove("b.example.com")
	if told != 6 {
		t.Fatalf("told %d times, want once per write", told)
	}
	_, _ = s.Change("missing.example.com", func(*Entry) {})
	_, _ = s.Trim("c.example.com")
	_ = s.Released(Release{Name: "a", Token: "ta"})
	_, _, _ = s.Remove("b.example.com")
	s.path = filepath.Join(dir, "missing", "forwards")
	_ = s.Put(Entry{Domain: "d.example.com", Kind: KindOwn})
	if told != 6 {
		t.Fatalf("told %d times after calls that wrote nothing", told)
	}
}
