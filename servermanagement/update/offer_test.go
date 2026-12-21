package update

import "testing"

func signed(name string) Archive {
	return Archive{Archive: name, Length: 10, SHA256: "ab", Signature: "sig"}
}

// Only the newest release is offered: installable when it carries a signed
// archive for the platform, never an older signed one in its place, and
// nothing at all when it is no newer than the running one.
func TestOfferForOffersOnlyTheNewestRelease(t *testing.T) {
	m := Manifest{URL: "https://gethyperdrop.com/downloads/server-management/releases.json", Releases: []Release{
		{Version: "9.1.0", Build: 101, Notes: []string{"new"}, Archives: map[string]Archive{
			"linux-amd64":   signed("server-management-9.1.0-101-linux-amd64.zip"),
			"windows-amd64": {Archive: "server-management-9.1.0-101-windows-amd64.zip", Length: 10, SHA256: "ab"}}},
		{Version: "9.0.0", Build: 100, Archives: map[string]Archive{
			"linux-amd64":   signed("server-management-9.0.0-100-linux-amd64.zip"),
			"windows-amd64": signed("server-management-9.0.0-100-windows-amd64.zip")}},
	}}
	o, ok := OfferFor(m, "linux", "amd64", "0.3.4", 9)
	if !ok || o.Release.Version != "9.1.0" || !o.Installable || o.Plan.Build != 101 || o.Plan.Archive != "server-management-9.1.0-101-linux-amd64.zip" {
		t.Fatalf("linux: %+v %v", o, ok)
	}
	// The newest Windows archive is unsigned: the older signed one is not
	// offered in its place.
	o, ok = OfferFor(m, "windows", "amd64", "0.3.4", 9)
	if !ok || o.Release.Version != "9.1.0" || o.Installable || o.Plan != (Plan{}) {
		t.Fatalf("windows: %+v %v", o, ok)
	}
	if o, ok := OfferFor(m, "darwin", "arm64", "0.3.4", 9); !ok || o.Installable {
		t.Fatalf("darwin: %+v %v", o, ok)
	}
	if _, ok := OfferFor(m, "linux", "amd64", "9.1.0", 101); ok {
		t.Fatal("offered the running release")
	}
	if _, ok := OfferFor(Manifest{}, "linux", "amd64", "0.3.4", 9); ok {
		t.Fatal("offered from an empty manifest")
	}
}

// A release with the running version and a higher build is offered.
func TestOfferForOffersABuildOnlyRelease(t *testing.T) {
	m := Manifest{URL: "https://gethyperdrop.com/downloads/server-management/releases.json", Releases: []Release{
		{Version: "0.4.0", Build: 11, Archives: map[string]Archive{
			"linux-amd64": signed("server-management-0.4.0-11-linux-amd64.zip")}},
		{Version: "0.4.0", Build: 10},
	}}
	o, ok := OfferFor(m, "linux", "amd64", "0.4.0", 10)
	if !ok || !o.Installable || o.Plan.Build != 11 {
		t.Fatalf("%+v %v", o, ok)
	}
	if _, ok := OfferFor(m, "linux", "amd64", "0.4.0", 11); ok {
		t.Fatal("offered the running build")
	}
}
