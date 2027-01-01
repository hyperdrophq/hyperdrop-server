package cli

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"hyperdrop/servermanagement"
	"hyperdrop/servermanagement/jobs"
	"hyperdrop/servermanagement/update"
)

// fakeUpdate scripts a SelfUpdate: the manifest Fetch answers, the offer
// Offer makes (plan's release, installable; else unsigned's release, not;
// else none), and what Apply answers; applied records every Apply.
type fakeUpdate struct {
	manifestOK bool
	plan       *update.Plan
	// unsigned, when set, is a newer release with no signed archive here.
	unsigned string
	applyErr error
	applied  []update.Plan
	exes     []string
}

func (f *fakeUpdate) selfUpdate() *SelfUpdate {
	return &SelfUpdate{
		Executable: "/opt/server-management/hyperdrop-server-management",
		Fetch: func(context.Context) (update.Manifest, bool) {
			return update.Manifest{URL: "https://d/releases.json"}, f.manifestOK
		},
		Offer: func(update.Manifest) (update.Offer, bool) {
			switch {
			case f.plan != nil:
				return update.Offer{Release: update.Release{Version: f.plan.Version, Build: f.plan.Build}, Plan: *f.plan, Installable: true}, true
			case f.unsigned != "":
				return update.Offer{Release: update.Release{Version: f.unsigned, Build: 99}}, true
			}
			return update.Offer{}, false
		},
		Apply: func(_ context.Context, p update.Plan, exe string, progress func(string)) error {
			f.applied = append(f.applied, p)
			f.exes = append(f.exes, exe)
			progress("Downloading Server Management " + p.Version)
			return f.applyErr
		},
	}
}

var newerPlan = update.Plan{Version: "0.9.0", Build: 99, Archive: "a.zip", URL: "https://d/a.zip", SHA256: "00", Signature: "s", Length: 1}

// With nothing newer published for this platform, update answers already
// current and applies nothing.
func TestUpdateWithNothingNewerIsAlreadyCurrent(t *testing.T) {
	h := newHarness(t, "")
	f := &fakeUpdate{manifestOK: true}
	h.env.Update = f.selfUpdate()
	if code := h.run("update", "--json"); code != 0 {
		t.Fatalf("exit = %d, stderr %q", code, h.stderr)
	}
	got := oneObject(t, h.stdout)
	if got["updated"] != false || got["reason"] != "already current" || got["version"] != servermanagement.Version || got["build"] != float64(servermanagement.Build) {
		t.Fatalf("answer = %v", got)
	}
	if len(f.applied) != 0 {
		t.Fatal("applied with nothing newer")
	}

	h = newHarness(t, "")
	h.env.Update = f.selfUpdate()
	if code := h.run("update"); code != 0 || !strings.Contains(h.stdout.String(), "already current") {
		t.Fatalf("exit = %d, stdout %q", code, h.stdout)
	}
}

// A newer build installs: progress on stderr with --json, then
// {updated, version, build}; without --json the progress and the result
// are lines on stdout. The executable handed to Apply is the one captured
// before it ran.
func TestUpdateInstallsTheNewerBuild(t *testing.T) {
	h := newHarness(t, "")
	f := &fakeUpdate{manifestOK: true, plan: &newerPlan}
	h.env.Update = f.selfUpdate()
	if code := h.run("update", "--json"); code != 0 {
		t.Fatalf("exit = %d, stderr %q", code, h.stderr)
	}
	got := oneObject(t, h.stdout)
	if got["updated"] != true || got["version"] != "0.9.0" || got["build"] != float64(99) {
		t.Fatalf("answer = %v", got)
	}
	if !strings.Contains(h.stderr.String(), "Downloading Server Management 0.9.0") {
		t.Fatalf("stderr %q", h.stderr)
	}
	if len(f.exes) != 1 || f.exes[0] != "/opt/server-management/hyperdrop-server-management" {
		t.Fatalf("exe %v", f.exes)
	}

	h = newHarness(t, "")
	h.env.Update = f.selfUpdate()
	if code := h.run("update"); code != 0 {
		t.Fatalf("exit = %d", code)
	}
	out := h.stdout.String()
	if !strings.Contains(out, "Downloading Server Management 0.9.0") || !strings.Contains(out, "0.9.0 (99)") || h.stderr.Len() != 0 {
		t.Fatalf("stdout %q stderr %q", out, h.stderr)
	}
}

// While a job holds the busy lock, update is refused busy naming it, and
// nothing is downloaded.
func TestUpdateIsRefusedBusyWhileAJobRuns(t *testing.T) {
	h := newHarness(t, "")
	f := &fakeUpdate{manifestOK: true, plan: &newerPlan}
	h.env.Update = f.selfUpdate()
	held, err := jobs.HoldBusy(h.env.ConfigDir, jobs.Doing(jobs.KindInstall, "203.0.113.7"))
	if err != nil {
		t.Fatal(err)
	}
	defer held()
	if code := h.run("update", "--json"); code != 1 {
		t.Fatalf("exit = %d", code)
	}
	got := oneObject(t, h.stdout)
	if got["code"] != "busy" || !strings.Contains(got["message"].(string), "an install on 203.0.113.7 is running") {
		t.Fatalf("answer = %v", got)
	}
	if len(f.applied) != 0 {
		t.Fatal("downloaded while a job ran")
	}
}

// Apply's coded refusal keeps its code; a manifest that cannot be read is
// manifest-failed; a build with no updater is refused.
func TestUpdateReportsARefusalsCode(t *testing.T) {
	h := newHarness(t, "")
	f := &fakeUpdate{manifestOK: true, plan: &newerPlan,
		applyErr: &update.CodedError{Code: "not-writable", Message: "Server Management cannot replace itself"}}
	h.env.Update = f.selfUpdate()
	if code := h.run("update", "--json"); code != 1 {
		t.Fatalf("exit = %d", code)
	}
	if got := oneObject(t, h.stdout); got["code"] != "not-writable" || got["message"] != "Server Management cannot replace itself" {
		t.Fatalf("answer = %v", got)
	}

	h = newHarness(t, "")
	f = &fakeUpdate{}
	h.env.Update = f.selfUpdate()
	if code := h.run("update", "--json"); code != 1 {
		t.Fatalf("exit = %d", code)
	}
	if got := oneObject(t, h.stdout); got["code"] != "manifest-failed" {
		t.Fatalf("answer = %v", got)
	}

	h = newHarness(t, "")
	if code := h.run("update", "--json"); code != 1 {
		t.Fatalf("exit = %d", code)
	}
	if got := oneObject(t, h.stdout); got["code"] != "update-unavailable" {
		t.Fatalf("answer = %v", got)
	}
	if code := h.run("update", "extra"); code != 2 {
		t.Fatalf("a stray argument: exit = %d", code)
	}
}

// A newer release with no signed build for this computer is not installed
// and no older build is put in its place: the answer says so and names the
// download page, exit 0.
func TestUpdateWithNoSignedBuildHereNamesTheDownloadPage(t *testing.T) {
	h := newHarness(t, "")
	f := &fakeUpdate{manifestOK: true, unsigned: "0.9.0"}
	h.env.Update = f.selfUpdate()
	if code := h.run("update", "--json"); code != 0 {
		t.Fatalf("exit = %d, stdout %q", code, h.stdout)
	}
	got := oneObject(t, h.stdout)
	want := "no signed build of 0.9.0 for this computer: download it from " + servermanagement.DownloadPage
	if got["updated"] != false || got["reason"] != want || got["version"] != servermanagement.Version {
		t.Fatalf("answer = %v", got)
	}
	if len(f.applied) != 0 {
		t.Fatal("applied without a signed build")
	}
	h = newHarness(t, "")
	h.env.Update = f.selfUpdate()
	if code := h.run("update"); code != 0 || !strings.Contains(h.stdout.String(), want) {
		t.Fatalf("exit = %d, stdout %q", code, h.stdout)
	}
}

func TestFlatpakUpdateStaysWithItsRemote(t *testing.T) {
	h := newHarness(t, "")
	f := &fakeUpdate{manifestOK: true, plan: &newerPlan}
	h.env.Update = f.selfUpdate()
	h.env.Update.Package = "flatpak"
	if code := h.run("update", "--json"); code != 0 {
		t.Fatalf("exit = %d, stderr %s", code, h.stderr)
	}
	got := oneObject(t, h.stdout)
	reason, _ := got["reason"].(string)
	if got["updated"] != false || len(f.applied) != 0 ||
		!strings.Contains(reason, "flatpak update "+servermanagement.BundleID) {
		t.Fatalf("answer = %v, applied %d updates", got, len(f.applied))
	}
}

// A copy installed from a .deb or .rpm never replaces itself, even when a
// signed archive for this platform is published: update names the newer
// version, the package repository and the package manager's command, and
// applies nothing.
func TestAPackagedCopyIsPointedAtTheNextPackage(t *testing.T) {
	for _, format := range []string{"deb", "rpm"} {
		h := newHarness(t, "")
		f := &fakeUpdate{manifestOK: true, plan: &newerPlan}
		h.env.Update = f.selfUpdate()
		h.env.Update.Package = format
		if code := h.run("update", "--json"); code != 0 {
			t.Fatalf("%s: exit = %d, stderr %q", format, code, h.stderr)
		}
		got := oneObject(t, h.stdout)
		reason, _ := got["reason"].(string)
		if got["updated"] != false || got["version"] != servermanagement.Version ||
			!strings.Contains(reason, "0.9.0") || !strings.Contains(reason, "."+format+" package") ||
			!strings.Contains(reason, servermanagement.RepositoryPage) || !strings.Contains(reason, servermanagement.UpgradeCommand(format)) {
			t.Fatalf("%s: answer = %v", format, got)
		}
		if len(f.applied) != 0 {
			t.Fatalf("%s: a packaged copy replaced itself", format)
		}
	}
	h := newHarness(t, "")
	f := &fakeUpdate{manifestOK: true}
	h.env.Update = f.selfUpdate()
	h.env.Update.Package = "deb"
	if code := h.run("update", "--json"); code != 0 || oneObject(t, h.stdout)["reason"] != "already current" {
		t.Fatalf("a current packaged copy: exit = %d, stdout %q", code, h.stdout)
	}
}

// The update command reads the manifest update.ManifestURL names, so a
// rehearsal points it at a loopback copy with HYPERDROP_SERVER_MANAGEMENT_MANIFEST.
func TestTheUpdateCommandReadsTheOverriddenManifest(t *testing.T) {
	var hits int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		if r.URL.Path != "/ss/releases.json" {
			http.NotFound(w, r)
			return
		}
		w.Write([]byte(`{"releases":[{"version":"9.9.9","build":999}]}`))
	}))
	defer srv.Close()
	t.Setenv(update.ManifestEnv, srv.URL+"/ss/releases.json")
	su := NewSelfUpdate("/opt/server-management/hyperdrop-server-management")
	m, ok := su.Fetch(context.Background())
	if !ok || hits != 1 || m.URL != srv.URL+"/ss/releases.json" || len(m.Releases) != 1 || m.Releases[0].Build != 999 {
		t.Fatalf("%+v %v after %d requests", m, ok, hits)
	}
	if su.ManifestURL != srv.URL+"/ss/releases.json" {
		t.Fatalf("ManifestURL %q", su.ManifestURL)
	}
}
