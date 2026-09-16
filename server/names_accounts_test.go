package main

import "testing"

func TestPendingAccountApprovalDoesNotStartDomainCertificates(t *testing.T) {
	subjects := initialCertSubjects("alice.hyperdrop.link", "203.0.113.7", true)
	if len(subjects) != 1 || subjects[0] != "203.0.113.7" {
		t.Fatalf("unapproved certificates: %v", subjects)
	}
	if subjects := initialCertSubjects("alice.hyperdrop.link", "", true); len(subjects) != 0 {
		t.Fatal(subjects)
	}
	if subjects := initialCertSubjects("alice.hyperdrop.link", "203.0.113.7", false); len(subjects) != 3 {
		t.Fatal(subjects)
	}
}
