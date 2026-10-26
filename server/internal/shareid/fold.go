package shareid

import (
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/cases"
	"golang.org/x/text/unicode/norm"
)

// FoldPath is the key under which a data volume that matches names
// case-insensitively may take two relpaths for one file. Volumes do not fold
// alike: APFS and a casefold ext4 directory fold fully (straße is strasse,
// ﬁ is fi), exFAT compares through a one-to-one upcase table (ı is I), and
// each keeps apart pairs another merges. The key is therefore BROAD, a
// superset of what any of them merges: each rune of the NFC spelling is
// upper-cased (unicode.ToUpper, which catches exFAT's upcase pairs) and then
// fully case-folded (golang.org/x/text/cases.Fold, CaseFolding.txt's C and F
// mappings), and the keys are concatenated. Two names with different keys
// are two files on every such volume. Two names with one key may still be
// two files on a given volume, so the key only finds candidates: what writes
// a path under another name's spelling asks the volume itself first
// (sharefs.FS.SameName), and only a decision where holding names apart costs
// nothing but a number or a shared lock (an inbox's numbering, the path
// locks) uses the key alone.
func FoldPath(rel string) string {
	rel = norm.NFC.String(rel)
	var b strings.Builder
	b.Grow(len(rel))
	for _, r := range rel {
		b.WriteString(runeKey(r))
	}
	return b.String()
}

// FoldStep is one way a stored name can spell the next runes of a key: the
// rune R, whose own key is the next N runes of it.
type FoldStep struct {
	R rune
	N int
}

// FoldSteps answers every rune whose key begins key, with how many of key's
// runes that key covers: the alphabet a search for the stored spellings of
// a key walks.
func FoldSteps(key []rune) []FoldStep {
	foldOnce.Do(buildFold)
	var out []FoldStep
	for n := 1; n <= maxKeyRunes && n <= len(key); n++ {
		k := string(key[:n])
		if n == 1 && runeKey(key[0]) == k {
			out = append(out, FoldStep{R: key[0], N: 1})
		}
		for _, r := range foldSpellers[k] {
			out = append(out, FoldStep{R: r, N: n})
		}
	}
	return out
}

// PrepareFold builds the rune tables FoldPath and FoldSteps read (about
// 80 ms), so a server on a folding volume pays it at startup rather than in
// the first request that folds, which may hold a lock.
func PrepareFold() { foldOnce.Do(buildFold) }

// maxKeyRunes is the most runes one rune's key holds (ΐ folds to three).
const maxKeyRunes = 3

var (
	foldOnce sync.Once
	// foldKeys is every rune whose key is not the rune itself.
	foldKeys map[rune]string
	// foldSpellers is, for each such key, the runes that fold to it.
	foldSpellers map[string][]rune
)

func buildFold() {
	foldKeys = map[rune]string{}
	foldSpellers = map[string][]rune{}
	c := cases.Fold()
	for r := rune(0); r <= unicode.MaxRune; r++ {
		if r >= 0xD800 && r <= 0xDFFF {
			continue
		}
		k := norm.NFC.String(c.String(string(unicode.ToUpper(r))))
		if k == string(r) || !utf8.ValidString(k) {
			continue
		}
		foldKeys[r] = k
		foldSpellers[k] = append(foldSpellers[k], r)
	}
}

// runeKey is one rune's part of FoldPath.
func runeKey(r rune) string {
	if r < utf8.RuneSelf {
		if 'A' <= r && r <= 'Z' {
			r += 'a' - 'A'
		}
		return string(r)
	}
	foldOnce.Do(buildFold)
	if k, ok := foldKeys[r]; ok {
		return k
	}
	return string(r)
}
