package native

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"hyperdrop/core/apibase"
	"hyperdrop/core/compatwindow"
	"hyperdrop/core/provision"
	"hyperdrop/servermanagement/flow"
	"hyperdrop/servermanagement/servers"
)

func TestIdentityAnswersOnlineWhenTheIdentityMatches(t *testing.T) {
	a := New(t.TempDir(), t.TempDir(), 9)
	a.Health = func(_ context.Context, u string) (apibase.HealthInfo, error) {
		if u != "https://203.0.113.9" {
			t.Errorf("probed %q, want the row's IPv4 host", u)
		}
		return apibase.HealthInfo{Version: "4.2.0", ServerID: "sid"}, nil
	}
	got := a.Identity(context.Background(), servers.Row{Host: "203.0.113.9", ServerID: "sid"})
	if got.State != "online" || got.Version != "4.2.0" || got.Latest != "" {
		t.Fatalf("got %+v", got)
	}
}

func TestIdentityAnswersUnreachableWhenNothingAnswers(t *testing.T) {
	a := New(t.TempDir(), t.TempDir(), 9)
	a.ProbeWait = 20 * time.Millisecond
	a.Downloads.Base = "http://127.0.0.1:1/"
	a.Health = func(ctx context.Context, u string) (apibase.HealthInfo, error) {
		<-ctx.Done()
		return apibase.HealthInfo{}, ctx.Err()
	}
	got := a.Identity(context.Background(), servers.Row{Host: "203.0.113.9", ServerID: "sid"})
	if got.State != "unreachable" || got.Version != "" || got.Latest != "" {
		t.Fatalf("got %+v", got)
	}
}

func TestIdentityAnswersChangedWhenTheIdentityDiffers(t *testing.T) {
	a := New(t.TempDir(), t.TempDir(), 9)
	a.Downloads.Base = "http://127.0.0.1:1/"
	a.Health = func(context.Context, string) (apibase.HealthInfo, error) {
		return apibase.HealthInfo{Version: "4.2.0", ServerID: "new-sid"}, nil
	}
	got := a.Identity(context.Background(), servers.Row{Host: "203.0.113.9", ServerID: "old-sid"})
	if got.State != "changed" || got.Version != "4.2.0" || got.ServerID != "new-sid" {
		t.Fatalf("got %+v", got)
	}
}

// A row with no recorded identity yet (AddExisting added it while the box
// was unreachable) is a first sighting, not a change, once the box answers:
// Status never records the identity it just saw, so nothing here would ever
// clear "changed" for a row stuck this way.
func TestIdentityAnswersOnlineWhenTheRowHasNoRecordedIdentityYet(t *testing.T) {
	a := New(t.TempDir(), t.TempDir(), 9)
	a.Downloads.Base = "http://127.0.0.1:1/"
	a.Health = func(context.Context, string) (apibase.HealthInfo, error) {
		return apibase.HealthInfo{Version: "4.2.0", ServerID: "sid"}, nil
	}
	got := a.Identity(context.Background(), servers.Row{Host: "203.0.113.9", ServerID: ""})
	if got.State != "online" || got.Version != "4.2.0" {
		t.Fatalf("got %+v", got)
	}
}

// A row named by a hostname (not an IPv4 literal, as a server added by
// address rather than installed by Server Management might be) is probed on its
// domain instead.
func TestIdentityProbesTheDomainForANamedHost(t *testing.T) {
	a := New(t.TempDir(), t.TempDir(), 9)
	a.Downloads.Base = "http://127.0.0.1:1/"
	var probed string
	a.Health = func(_ context.Context, u string) (apibase.HealthInfo, error) {
		probed = u
		return apibase.HealthInfo{Version: "4.2.0"}, nil
	}
	a.Identity(context.Background(), servers.Row{Host: "box.example.com", Domain: "share.example.com"})
	if probed != "https://share.example.com" {
		t.Fatalf("probed %q, want the domain", probed)
	}
}

// manifestServer serves a server-releases manifest naming one release, at
// the given base path Downloads reads from.
func manifestServer(t *testing.T, body string) *httptest.Server {
	t.Helper()
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/releases.json" {
			w.Write([]byte(body))
			return
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(s.Close)
	return s
}

func TestLatestReleaseNamesTheNewestRelease(t *testing.T) {
	a := New(t.TempDir(), t.TempDir(), 9)
	site := manifestServer(t, `{"releases":[{"version":"`+compatwindow.Contract+`","minServerManagementBuild":9,"linux":{"amd64":{"length":1,"sha256":"x"}}}]}`)
	a.Downloads.Base = site.URL + "/"
	a.Downloads.HTTP = site.Client()
	if got := a.LatestRelease(context.Background()); got != compatwindow.Contract {
		t.Fatalf("got %q", got)
	}
}

// The download check never turns into an error the caller sees: an
// unreachable manifest answers no release.
func TestLatestReleaseIsEmptyWhenTheDownloadCheckFails(t *testing.T) {
	a := New(t.TempDir(), t.TempDir(), 9)
	a.Downloads.Base = "http://127.0.0.1:1/"
	if got := a.LatestRelease(context.Background()); got != "" {
		t.Fatalf("got %q", got)
	}
}

func TestWithLatestNamesOnlyANewerRelease(t *testing.T) {
	for _, tc := range []struct{ running, latest, want string }{
		{"4.2.0", "4.3.0", "4.3.0"},
		{"4.2.0", "4.2.0", ""},
		{"4.3.0", "4.2.0", ""},
		{"", "4.3.0", ""},
		{"4.2.0", "", ""},
	} {
		if got := (Status{Version: tc.running}).WithLatest(tc.latest).Latest; got != tc.want {
			t.Fatalf("running %q, latest %q: Latest = %q, want %q", tc.running, tc.latest, got, tc.want)
		}
	}
}

// countingTransport counts the requests made through it and refuses each.
type countingTransport struct{ n int }

func (c *countingTransport) RoundTrip(*http.Request) (*http.Response, error) {
	c.n++
	return nil, errors.New("refused")
}

// Identity reads the server's health alone: it never asks the downloads
// source for the newest release.
func TestIdentityNeverLooksUpTheLatestRelease(t *testing.T) {
	a := New(t.TempDir(), t.TempDir(), 9)
	rt := &countingTransport{}
	a.Downloads.HTTP = &http.Client{Transport: rt}
	a.Health = func(context.Context, string) (apibase.HealthInfo, error) {
		return apibase.HealthInfo{Version: "4.2.0", ServerID: "sid"}, nil
	}
	got := a.Identity(context.Background(), servers.Row{Host: "203.0.113.9", ServerID: "sid"})
	if got.State != "online" || got.Latest != "" || rt.n != 0 {
		t.Fatalf("got %+v, %d downloads requests", got, rt.n)
	}
}

func TestAddExistingAddsARowWithTheProbedIdentity(t *testing.T) {
	d := &dialer{s: &session{}}
	a := withDialer(t, d)
	a.Downloads.Base = "http://127.0.0.1:1/"
	a.Health = func(_ context.Context, u string) (apibase.HealthInfo, error) {
		if u != "https://203.0.113.9" {
			t.Errorf("probed %q", u)
		}
		return apibase.HealthInfo{Version: "4.2.0", ServerID: "sid", Domain: "share.example.com"}, nil
	}
	row, err := a.AddExisting(context.Background(), flow.ConnectForm{Host: "203.0.113.9", Port: 22, User: "root", Auth: "agent"})
	if err != nil {
		t.Fatal(err)
	}
	if row.State != "added" || row.ServerID != "sid" || row.Version != "4.2.0" || row.Domain != "share.example.com" || row.ID == "" {
		t.Fatalf("row %+v", row)
	}
	rows, err := a.Servers.Load()
	if err != nil || len(rows) != 1 || rows[0].ID != row.ID {
		t.Fatalf("stored rows %+v, %v", rows, err)
	}
}

func TestAddExistingAddsARowEvenWhenUnreachable(t *testing.T) {
	d := &dialer{s: &session{}}
	a := withDialer(t, d)
	a.ProbeWait = 20 * time.Millisecond
	a.Downloads.Base = "http://127.0.0.1:1/"
	a.Health = func(ctx context.Context, u string) (apibase.HealthInfo, error) {
		<-ctx.Done()
		return apibase.HealthInfo{}, ctx.Err()
	}
	row, err := a.AddExisting(context.Background(), flow.ConnectForm{Host: "203.0.113.9", Port: 22, User: "root", Auth: "agent"})
	if err != nil || row.State != "added" || row.ServerID != "" || row.Version != "" {
		t.Fatalf("row %+v, %v", row, err)
	}
}

func TestAddExistingRefusesWhenTheSSHCheckFails(t *testing.T) {
	a := withDialer(t, &dialer{err: provision.ErrAuth})
	_, err := a.AddExisting(context.Background(), flow.ConnectForm{Host: "h", Port: 22, User: "root", Auth: "password", Password: "x"})
	var ce *flow.CodedError
	if !errors.As(err, &ce) || ce.Code != "ssh-auth" {
		t.Fatalf("err %v", err)
	}
}

// No secret from the connection form reaches the file the server list is
// stored in.
func TestAddExistingWritesNoSecret(t *testing.T) {
	d := &dialer{s: &session{}}
	a := withDialer(t, d)
	a.Downloads.Base = "http://127.0.0.1:1/"
	a.Health = func(context.Context, string) (apibase.HealthInfo, error) {
		return apibase.HealthInfo{}, context.DeadlineExceeded
	}
	f := flow.ConnectForm{Host: "203.0.113.9", Port: 22, User: "root", Auth: "password", Password: "s3cr3t-password", KeyPassphrase: "s3cr3t-phrase"}
	if _, err := a.AddExisting(context.Background(), f); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(a.Servers.Path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "s3cr3t") {
		t.Fatal("the server list holds a secret from the connection form")
	}
}

// Adding a host that is already listed keeps its row's identity: its ID,
// admin account, pinned host key and recorded server identity (a server
// that now answers as another stays Different server until Check), what an
// unanswered probe did not learn, and an installed row's state and date
// (an added row's date too), while the login is the one just checked.
func TestAddExistingKeepsAListedRowsIdentity(t *testing.T) {
	d := &dialer{s: &session{}}
	a := withDialer(t, d)
	a.ProbeWait = 20 * time.Millisecond
	a.Downloads.Base = "http://127.0.0.1:1/"
	a.Health = func(ctx context.Context, u string) (apibase.HealthInfo, error) {
		if u == "https://198.51.100.4" {
			return apibase.HealthInfo{Version: "4.2.1", ServerID: "new"}, nil
		}
		<-ctx.Done()
		return apibase.HealthInfo{}, ctx.Err()
	}
	installedOn := time.Date(2026, time.September, 3, 9, 0, 0, 0, time.UTC)
	addedOn := time.Date(2026, time.September, 12, 9, 0, 0, 0, time.UTC)
	if err := a.Servers.Update(func(rows []servers.Row) ([]servers.Row, error) {
		rows = servers.Upsert(rows, servers.Row{Host: "203.0.113.9", Port: 22, User: "root", Auth: "password",
			Domain: "share.example.com", ServerID: "sid", Version: "4.2.0", AdminUser: "carol", HostKey: "SHA256:pinned",
			State: "installed", Since: installedOn})
		return servers.Upsert(rows, servers.Row{Host: "198.51.100.4", Port: 22, User: "root", Auth: "agent",
			ServerID: "other", HostKey: "SHA256:other", State: "added", Since: addedOn}), nil
	}); err != nil {
		t.Fatal(err)
	}
	before, _ := a.Servers.Load()

	row, err := a.AddExisting(context.Background(), flow.ConnectForm{Host: "203.0.113.9", Port: 22, User: "deploy", Auth: "agent"})
	if err != nil {
		t.Fatal(err)
	}
	want := servers.Row{ID: before[0].ID, Host: "203.0.113.9", Port: 22, User: "deploy", Auth: "agent",
		Domain: "share.example.com", ServerID: "sid", Version: "4.2.0", AdminUser: "carol", HostKey: "SHA256:pinned",
		State: "installed", Since: installedOn}
	if !row.Since.Equal(want.Since) {
		t.Fatalf("since %v, want %v", row.Since, want.Since)
	}
	row.Since = want.Since
	if row != want {
		t.Fatalf("row\n got %+v\nwant %+v", row, want)
	}

	added, err := a.AddExisting(context.Background(), flow.ConnectForm{Host: "198.51.100.4", Port: 22, User: "root", Auth: "agent"})
	if err != nil {
		t.Fatal(err)
	}
	if added.ID != before[1].ID || added.State != "added" || !added.Since.Equal(addedOn) || added.HostKey != "SHA256:other" ||
		added.ServerID != "other" || added.Version != "4.2.1" {
		t.Fatalf("added row %+v", added)
	}
	rows, err := a.Servers.Load()
	if err != nil || len(rows) != 2 {
		t.Fatalf("stored rows %+v, %v", rows, err)
	}
}
