package mcpshare

import (
	"testing"

	"golang.org/x/text/unicode/norm"
)

func TestFileNames(t *testing.T) {
	for _, c := range []struct {
		query, path   string
		match, phrase bool
	}{
		{"meeting draft", "Work/draft 2 of meeting.md", true, false},
		{" Meeting Draft ", "a meeting draft.md", true, true},
		{"meeting draft", "meeting.md", false, false},
		{"отчет за", "Отчёт за май.txt", true, true},
		{"отчёт", "отчет.txt", true, true},
		{"за отчет", "Отче\u0308т за май.txt", true, false}, // ё as a Mac's disk spells it
		{"work/draft", "Work/draft.md", true, true},
	} {
		if match, phrase := FileNames(c.query, norm.NFC.String)(c.path); match != c.match || phrase != c.phrase {
			t.Errorf("%q in %q = %v, %v", c.query, c.path, match, phrase)
		}
	}
	if FileNames(" \t", norm.NFC.String) != nil {
		t.Error("a query without words has a rule")
	}
}
