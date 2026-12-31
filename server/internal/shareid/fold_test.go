package shareid

import (
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/cases"
	"golang.org/x/text/unicode/norm"
)

// The key is broad: every pair some folding volume merges shares it, the
// full folds APFS and casefold ext4 make and the upcase pairs exFAT makes.
func TestFoldPathKeysEveryPairAFoldingVolumeMerges(t *testing.T) {
	same := [][2]string{
		{"report.pdf", "Report.PDF"},
		{"Docs/A.txt", "docs/a.txt"},
		{"ÉTÉ.txt", "été.txt"},
		{"été.txt", "ÉTÉ.txt"}, // decomposed against composed
		{"ΣΟΦΟΣ", "σοφος"},
		{"ς", "σ"},
		{"straße", "STRASSE"}, // APFS, ext4: full folding
		{"ß", "ẞ"},
		{"ﬁle", "file"},
		{"İ", "i̇"},
		{"ı", "i"}, // exFAT: ı upcases to I
		{"ǅ", "ǆ"},
		{"K", "k"}, // Kelvin sign
		{"ſ", "s"},
		{"J\u030c", "\u01f0"}, // composed only once folded
		{"H\u0331", "\u1e96"},
		{"\u0391\u0345\u0323", "\u03b1\u0323\u0399"}, // the iota subscript sorts after the dot, then folds to a letter
	}
	for _, p := range same {
		if FoldPath(p[0]) != FoldPath(p[1]) {
			t.Errorf("FoldPath(%q) = %q, FoldPath(%q) = %q", p[0], FoldPath(p[0]), p[1], FoldPath(p[1]))
		}
	}
	for _, p := range [][2]string{{"a.txt", "b.txt"}, {"docs/a", "docs a"}, {"e.txt", "é.txt"}, {"İ", "i"}} {
		if FoldPath(p[0]) == FoldPath(p[1]) {
			t.Errorf("FoldPath(%q) = FoldPath(%q)", p[0], p[1])
		}
	}
}

// Names a volume compares by their canonical decomposition, folded, share a
// key for every letter, with a mark after it or not.
func TestFoldPathFollowsTheCanonicalCaselessMatch(t *testing.T) {
	c := cases.Fold()
	match := func(s string) string { return norm.NFD.String(c.String(norm.NFD.String(s))) }
	for r := rune(0x80); r <= unicode.MaxRune; r++ {
		if r >= 0xD800 && r <= 0xDFFF || !unicode.IsLetter(r) && !unicode.IsMark(r) {
			continue
		}
		for _, mark := range []string{"", "\u030c", "\u0323", "\u0345"} {
			s := "a" + string(r) + mark
			if m := match(s); FoldPath(s) != FoldPath(m) {
				t.Fatalf("%+q and %+q match, and key to %+q and %+q", s, m, FoldPath(s), FoldPath(m))
			}
		}
	}
}

// A key keeps its path's segments: only "/" keys to a "/", and no rune keys
// to nothing, so a key's first n segments are the key of the path's first n
// segments, which is how the store reads a folder's spelling off a row
// beneath it.
func TestAKeyKeepsItsPathsSegments(t *testing.T) {
	foldOnce.Do(buildFold)
	for r, k := range foldKeys {
		if strings.Contains(k, "/") || k == "" || !utf8.ValidString(k) {
			t.Fatalf("%q keys to %q", r, k)
		}
	}
}
