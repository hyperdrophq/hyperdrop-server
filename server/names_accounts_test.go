package main

import "testing"

func TestCertSubjectsCoverTheAppDomainAndTheIPOnly(t *testing.T) {
	subjects := initialCertSubjects("alice.hyperdrop.link", "203.0.113.7", false)
	want := []string{"alice.hyperdrop.link", "203.0.113.7"}
	if len(subjects) != len(want) {
		t.Fatalf("subjects %v, want %v", subjects, want)
	}
	for i := range want {
		if subjects[i] != want[i] {
			t.Fatalf("subjects %v, want %v", subjects, want)
		}
	}
}

// The file origin is served from the app domain's certificate, so managing it
// would order the second certificate this change exists to avoid.
func TestTheFileOriginIsNeverManaged(t *testing.T) {
	for _, s := range initialCertSubjects("alice.hyperdrop.link", "203.0.113.7", false) {
		if s == "files.alice.hyperdrop.link" {
			t.Fatal("files.alice.hyperdrop.link is managed separately")
		}
	}
}

func TestAPendingFreeNameManagesTheIPAlone(t *testing.T) {
	subjects := initialCertSubjects("alice.hyperdrop.link", "203.0.113.7", true)
	if len(subjects) != 1 || subjects[0] != "203.0.113.7" {
		t.Fatalf("subjects %v, want the IP alone", subjects)
	}
	if subjects := initialCertSubjects("alice.hyperdrop.link", "", true); len(subjects) != 0 {
		t.Fatalf("subjects %v, want none", subjects)
	}
}
