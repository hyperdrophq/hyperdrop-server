package api

import (
	"strings"
	"testing"
)

// The server validates independently of the client: core/ and server/ are
// separate Go modules, so this is a deliberate second implementation of
// core/dropname.Clean and the two are kept at the same numbers by hand.
func TestCleanDropNameAcceptsAnOrdinaryName(t *testing.T) {
	got, err := cleanDropName("  Q3 Financials  ")
	if err != nil || got != "Q3 Financials" {
		t.Errorf("cleanDropName = %q, %v; want %q, nil", got, err, "Q3 Financials")
	}
}

func TestCleanDropNameRefusesWhatWouldBreakAMountFolderOrAPage(t *testing.T) {
	for _, bad := range []string{
		"", "   ", "a/b", "a\nb", "a\x7fb",
		strings.Repeat("x", maxDropNameLen+1),
	} {
		if _, err := cleanDropName(bad); err == nil {
			t.Errorf("cleanDropName(%q) = nil error, want a refusal", bad)
		}
	}
}

// The client's core/dropname.MaxLen carries the same number. A name the
// panel accepts must never be one the server refuses.
func TestTheLengthCapIsTheOneTheClientsUse(t *testing.T) {
	if maxDropNameLen != 120 {
		t.Errorf("maxDropNameLen = %d, want 120 (core/dropname.MaxLen and DropName.maxLen)", maxDropNameLen)
	}
}
