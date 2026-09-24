package api

import (
	"strings"
	"testing"
)

// The server validates independently of the client: core/ and server/ are
// separate Go modules, so this is a deliberate second implementation of
// core/sharename.Clean and the two are kept at the same numbers by hand.
func TestCleanShareNameAcceptsAnOrdinaryName(t *testing.T) {
	got, err := cleanShareName("  Q3 Financials  ")
	if err != nil || got != "Q3 Financials" {
		t.Errorf("cleanShareName = %q, %v; want %q, nil", got, err, "Q3 Financials")
	}
}

func TestCleanShareNameRefusesWhatWouldBreakAMountFolderOrAPage(t *testing.T) {
	for _, bad := range []string{
		"", "   ", "a/b", "a\nb", "a\x7fb",
		strings.Repeat("x", maxShareNameLen+1),
	} {
		if _, err := cleanShareName(bad); err == nil {
			t.Errorf("cleanShareName(%q) = nil error, want a refusal", bad)
		}
	}
}

// The client's core/sharename.MaxLen carries the same number. A name the
// panel accepts must never be one the server refuses.
func TestTheLengthCapIsTheOneTheClientsUse(t *testing.T) {
	if maxShareNameLen != 120 {
		t.Errorf("maxShareNameLen = %d, want 120 (core/sharename.MaxLen and ShareName.maxLen)", maxShareNameLen)
	}
}
