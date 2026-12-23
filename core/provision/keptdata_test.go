package provision

import (
	"context"
	"errors"
	"strings"
	"testing"
)

// A box whose server binary is gone but whose data directory still holds
// the database (HyperDrop removed with its shares kept) reports the data,
// so an install can tell that its admin accounts exist though nothing can
// list them.
func TestTheArchProbeReportsKeptDataWithoutAServer(t *testing.T) {
	for _, want := range []string{"test -f /var/lib/hyperdrop/hyperdrop.db", DataMarker} {
		if !strings.Contains(ArchProbeCommand, want) {
			t.Errorf("the arch probe is missing %q: %s", want, ArchProbeCommand)
		}
	}
	v := &fakeVPS{uploads: map[string][]byte{}, archProbeOutput: "x86_64\n" + DataMarker + "\n"}
	_, found, err := newProv(v).serverBinaryFor(context.Background(), &vpsSession{v: v}, "root")
	if err != nil {
		t.Fatal(err)
	}
	if !found.Data || found.Installed || found.HasAdmin() || !found.AdminsUnknown() {
		t.Fatalf("found %+v", found)
	}
	v = &fakeVPS{uploads: map[string][]byte{}, archProbeOutput: "x86_64\nHYPERDROP-VERSION:4.2.0\n" + AdminMarker + "carol\n" + DataMarker + "\n"}
	_, found, err = newProv(v).serverBinaryFor(context.Background(), &vpsSession{v: v}, "root")
	if err != nil {
		t.Fatal(err)
	}
	if !found.Data || !found.Installed || found.AdminsUnknown() {
		t.Fatalf("an installed server's data: found %+v", found)
	}
}

// Kept data with no server binary is asked about like an admin the probe
// listed: nobody to ask refuses admin-exists with nothing staged, and a
// reset targets the account the request names, else the default name, so
// the password the install seeds is the one that account signs in with.
func TestKeptDataWithoutAServerAsksBeforeInstalling(t *testing.T) {
	probe := "x86_64\n" + DataMarker + "\n"
	v := &fakeVPS{uploads: map[string][]byte{}, archProbeOutput: probe}
	err := newProv(v).Provision(Request{Host: "203.0.113.9", User: "root", Auth: Auth{Password: "pw"}, AdminPassword: "pw"}, func(Event) {})
	var se *ScriptError
	if !errors.As(err, &se) || se.Label != "admin-exists" {
		t.Fatalf("err %v", err)
	}
	if len(v.uploadOrder) != 0 {
		t.Fatalf("staged %v", v.uploadOrder)
	}

	cases := []struct {
		name  string
		req   Request
		ask   bool
		wantU string
	}{
		{"answered reset, no name", Request{}, true, "HYPERDROP_ADMIN_USER='admin'"},
		{"answered reset, a named admin", Request{AdminUser: "carol"}, true, "HYPERDROP_ADMIN_USER='carol'"},
		{"reset up front, no name", Request{ResetAdmin: true}, false, "HYPERDROP_ADMIN_USER='admin'"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			v := &fakeVPS{uploads: map[string][]byte{}, archProbeOutput: probe, exitAfter: 1, log: []string{"HYPERDROP-DONE"}}
			req := c.req
			req.Host, req.User, req.Auth, req.AdminPassword = "203.0.113.9", "root", Auth{Password: "pw"}, "pw"
			asked := false
			req.OnExistingAdmin = func(cur ExistingInstall) (ExistingAdminAnswer, error) {
				asked = true
				if len(cur.Admins) != 0 || !cur.AdminsUnknown() {
					t.Errorf("asked about %+v", cur)
				}
				return ExistingAdminAnswer{Reset: true}, nil
			}
			if err := newProv(v).Provision(req, func(Event) {}); err != nil {
				t.Fatal(err)
			}
			if asked != c.ask {
				t.Fatalf("asked %v, want %v", asked, c.ask)
			}
			run := string(v.uploads[RemoteRunPath+".new"])
			if !strings.Contains(run, "HYPERDROP_RESET_ADMIN=1") || !strings.Contains(run, c.wantU) {
				t.Fatalf("run %q", run)
			}
		})
	}
}
