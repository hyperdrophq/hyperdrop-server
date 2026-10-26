package shareid

import "testing"

func TestFoldPathKeysNamesAVolumeFoldsToOneFile(t *testing.T) {
	same := [][2]string{
		{"report.pdf", "Report.PDF"},
		{"Docs/A.txt", "docs/a.txt"},
		{"ÉTÉ.txt", "été.txt"},
		{"été.txt", "ÉTÉ.txt"}, // decomposed against composed
		{"ΣΟΦΟΣ", "σοφος"},
		{"straße", "STRASSE"},
	}
	for _, p := range same {
		if FoldPath(p[0]) != FoldPath(p[1]) {
			t.Errorf("FoldPath(%q) = %q, FoldPath(%q) = %q", p[0], FoldPath(p[0]), p[1], FoldPath(p[1]))
		}
	}
	for _, p := range [][2]string{{"a.txt", "b.txt"}, {"docs/a", "docs a"}, {"e.txt", "é.txt"}} {
		if FoldPath(p[0]) == FoldPath(p[1]) {
			t.Errorf("FoldPath(%q) = FoldPath(%q)", p[0], p[1])
		}
	}
}
