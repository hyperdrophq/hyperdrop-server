package ddns

import (
	"context"
	"net"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"hyperdrop/server/internal/domain"
	"hyperdrop/server/internal/forward"
)

// forwardRig is an updater, its stores and a domain manager wired as boot
// wires them, over a names service fake.
type forwardRig struct {
	dir   string
	u     *Updater
	store *Store
	fwd   *forward.Store
	dom   *domain.Manager
	ended []string
}

// wire builds the rig over the files in dir, which a test fills first to
// stand for the state a stop left behind.
func wire(t *testing.T, dir string, srv *httptest.Server) *forwardRig {
	t.Helper()
	store, err := Load(filepath.Join(dir, "ddns"))
	if err != nil {
		t.Fatal(err)
	}
	fwd, err := forward.Load(filepath.Join(dir, "forwards"))
	if err != nil {
		t.Fatal(err)
	}
	dom, err := domain.Load(filepath.Join(dir, "domain"), "203.0.113.7")
	if err != nil {
		t.Fatal(err)
	}
	dom.Lookup = func(context.Context, string) ([]net.IP, error) { return []net.IP{net.ParseIP("203.0.113.7")}, nil }
	base := ""
	if srv != nil {
		base = srv.URL
	}
	r := &forwardRig{dir: dir, store: store, fwd: fwd, dom: dom}
	r.u = NewUpdater(store, &Client{BaseURL: base}, func(context.Context) (string, bool) { return "203.0.113.7", true })
	r.u.Domain = dom.Current
	r.u.Forwards = fwd
	r.u.ForwardEnded = func(d string) { r.ended = append(r.ended, d) }
	r.u.Connected = dom.Adopt
	dom.Leaving = r.u.Leaving
	dom.Moved = func(_, to string) { r.u.Left(to) }
	r.u.Left(dom.Current())
	return r
}

func (r *forwardRig) set(t *testing.T, d string) {
	t.Helper()
	if err := r.u.ChangeDomain(context.Background(), func() error { return r.dom.Set(context.Background(), d) }); err != nil {
		t.Fatal(err)
	}
}

func (r *forwardRig) old() []string {
	var out []string
	for _, e := range r.fwd.Forwarding(r.dom.Current()) {
		out = append(out, e.Domain)
	}
	return out
}

func writeFile(t *testing.T, dir, name, body string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestOnlyTheAddressLastLeftForwards(t *testing.T) {
	r := wire(t, t.TempDir(), nil)
	r.set(t, "a.example.com")
	if got := r.old(); got != nil {
		t.Fatalf("a first domain left %v", got)
	}
	r.set(t, "b.example.com")
	if got := r.old(); !reflect.DeepEqual(got, []string{"a.example.com"}) {
		t.Fatalf("after a to b: %v", got)
	}
	r.set(t, "c.example.com")
	if got := r.old(); !reflect.DeepEqual(got, []string{"b.example.com"}) {
		t.Fatalf("after b to c: %v", got)
	}
	if !reflect.DeepEqual(r.ended, []string{"a.example.com"}) {
		t.Fatalf("ended = %v, want a.example.com alone", r.ended)
	}
	if e, _ := r.fwd.Get("b.example.com"); e.Kind != forward.KindOwn || e.State != forward.StateForwarding || e.Since == 0 {
		t.Fatalf("entry = %+v", e)
	}
}

func TestMovingBackSwapsTheOldAddress(t *testing.T) {
	r := wire(t, t.TempDir(), nil)
	r.set(t, "a.example.com")
	r.set(t, "b.example.com")
	r.set(t, "a.example.com")
	if got := r.old(); !reflect.DeepEqual(got, []string{"b.example.com"}) {
		t.Fatalf("after moving back: %v", got)
	}
	if got := r.fwd.Entries(); len(got) != 1 {
		t.Fatalf("file holds %+v", got)
	}
	if r.ended != nil {
		t.Fatalf("a swap ended %v", r.ended)
	}
}

// A stop after the forwards write and before the domain write leaves the
// current domain listed. It is unlisted at the next start, and the address
// that forwarded before keeps forwarding.
func TestAStopBeforeTheDomainWriteKeepsTheEarlierOldAddress(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "domain", "b.example.com\n")
	writeFile(t, dir, "forwards", `{"v":1,"names":[`+
		`{"domain":"a.example.com","kind":"own","since":1,"state":"forwarding"},`+
		`{"domain":"b.example.com","kind":"own","since":2,"state":"forwarding"}]}`)
	r := wire(t, dir, nil)
	if got := r.old(); !reflect.DeepEqual(got, []string{"a.example.com"}) {
		t.Fatalf("old addresses = %v", got)
	}
	if got := r.fwd.Entries(); len(got) != 1 || r.ended != nil {
		t.Fatalf("file holds %+v, ended %v", got, r.ended)
	}
}

// A stop after both writes and before the list was settled leaves two old
// addresses; the next start keeps the newest.
func TestAStopAfterTheDomainWriteEndsTheOlderAddress(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "domain", "c.example.com\n")
	writeFile(t, dir, "forwards", `{"v":1,"names":[`+
		`{"domain":"a.example.com","kind":"own","since":1,"state":"forwarding"},`+
		`{"domain":"b.example.com","kind":"own","since":2,"state":"forwarding"}]}`)
	r := wire(t, dir, nil)
	if got := r.old(); !reflect.DeepEqual(got, []string{"b.example.com"}) {
		t.Fatalf("old addresses = %v", got)
	}
	if !reflect.DeepEqual(r.ended, []string{"a.example.com"}) {
		t.Fatalf("ended = %v", r.ended)
	}
}

func TestAForwardsFileThatCannotBeWrittenStopsTheMove(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("a read-only directory does not stop root")
	}
	r := wire(t, t.TempDir(), nil)
	r.set(t, "a.example.com")
	if err := os.Chmod(r.dir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(r.dir, 0o700) })
	err := r.u.ChangeDomain(context.Background(), func() error { return r.dom.Set(context.Background(), "b.example.com") })
	if err == nil || r.dom.Current() != "a.example.com" {
		t.Fatalf("Set = %v, current %q", err, r.dom.Current())
	}
}
