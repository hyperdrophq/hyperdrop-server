package provision

import (
	"errors"
	"strings"
	"testing"
)

func TestProvisionRefusesAValueThatWouldLeaveTheWrapper(t *testing.T) {
	breakout := "x\nHYPERDROP_ENV\ntouch /tmp/owned\n#"
	for name, req := range map[string]Request{
		"admin user with a line break": {AdminUser: breakout},
		"admin user outside the rule":  {AdminUser: "Bob Smith"},
		"password with a line break":   {AdminPassword: breakout},
		"domain with a line break":     {Domain: "a.example\nHYPERDROP_ENV"},
		"acme ca with a return":        {AcmeCA: "https://ca.example/\rx"},
		"address with a line break":    {PublicAddress: "203.0.113.5\nx"},
	} {
		t.Run(name, func(t *testing.T) {
			p := &Provisioner{}
			err := p.Provision(req, func(Event) { t.Error("an event was sent for a refused request") })
			if !errors.Is(err, ErrUnsafeRequest) {
				t.Fatalf("Provision = %v, want ErrUnsafeRequest", err)
			}
		})
	}
}

func TestTheWrapperHoldsOneHereDocumentEnd(t *testing.T) {
	req := Request{User: "deploy", AdminUser: "carol", AdminPassword: "p'q", Domain: "a.example"}
	if err := checkRequest(req); err != nil {
		t.Fatal(err)
	}
	ends := 0
	for _, line := range strings.Split(runScript(req), "\n") {
		if line == "HYPERDROP_ENV" {
			ends++
		}
	}
	if ends != 1 {
		t.Fatalf("the wrapper ends its here-document %d times, want 1", ends)
	}
}
