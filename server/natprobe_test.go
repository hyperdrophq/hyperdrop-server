package main

import (
	"context"
	"errors"
	"path/filepath"
	"testing"

	"hyperdrop/server/internal/ddns"
	"hyperdrop/server/internal/domain"
)

type fakeNames struct {
	ports    ddns.PortsObservation
	portsErr error
	gotHost  string
}

func (f *fakeNames) PublicIPv4(context.Context) (string, error) { return "203.0.113.9", nil }
func (f *fakeNames) Ports(_ context.Context, host string) (ddns.PortsObservation, error) {
	f.gotHost = host
	return f.ports, f.portsErr
}

func TestProbeNetworkClassifiesPortsAgainstOwnServerID(t *testing.T) {
	dom, err := domain.Load(filepath.Join(t.TempDir(), "domain"), "")
	if err != nil {
		t.Fatal(err)
	}
	router := func(context.Context) (string, error) { return "203.0.113.9", nil }
	names := &fakeNames{ports: ddns.PortsObservation{
		HTTPS: ddns.PortObservation{Answer: "hyperdrop", ServerID: "me"},
		HTTP:  ddns.PortObservation{Answer: "hyperdrop", ServerID: "old-nas"},
	}}
	probeNetwork(context.Background(), router, names, "me", dom)
	if p, ok := dom.Ports(); !ok || p != (domain.Ports{HTTPS: "ok", HTTP: "taken"}) {
		t.Fatalf("Ports = %+v, %v", p, ok)
	}
	if dom.NAT() != "direct" {
		t.Fatalf("NAT = %q", dom.NAT())
	}

	// A failed check (an older registry, a timeout) is no information: the
	// last verdict stands.
	names.portsErr = errors.New("404")
	names.ports = ddns.PortsObservation{}
	probeNetwork(context.Background(), router, names, "me", dom)
	if p, _ := dom.Ports(); p != (domain.Ports{HTTPS: "ok", HTTP: "taken"}) {
		t.Fatalf("a failed check overwrote the verdict: %+v", p)
	}
}
