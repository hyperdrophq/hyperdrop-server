package shareid

import (
	"testing"
	"unicode/utf8"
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

// FoldSteps answers every rune that can spell the start of a key, so a walk
// over stored names misses no spelling of it.
func TestFoldStepsSpellEveryRuneOfAKey(t *testing.T) {
	foldOnce.Do(buildFold)
	for r, k := range foldKeys {
		if n := utf8.RuneCountInString(k); n > maxKeyRunes {
			t.Fatalf("%q folds to %d runes, more than maxKeyRunes", r, n)
		}
	}
	for _, word := range []string{"straße", "ﬁle", "İstanbul", "Kelvin", "ǅemal", "plain"} {
		key := []rune(FoldPath(word))
		for _, r := range []rune(word) {
			found := false
			for _, s := range FoldSteps(key) {
				if s.R == r {
					found = true
					key = key[s.N:]
					break
				}
			}
			if !found {
				t.Fatalf("%q: no step spells %q", word, r)
			}
		}
		if len(key) != 0 {
			t.Fatalf("%q: %d key runes left", word, len(key))
		}
	}
}
