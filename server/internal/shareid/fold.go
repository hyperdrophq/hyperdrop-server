package shareid

import (
	"golang.org/x/text/cases"
	"golang.org/x/text/unicode/norm"
)

// FoldPath is the key under which two relpaths name one file on a data
// volume that matches names case-insensitively (exFAT, vfat, a casefold
// ext4 directory, a default macOS volume): Unicode full case folding
// (golang.org/x/text/cases.Fold, CaseFolding.txt's C and F mappings) of the
// NFC spelling, put back into NFC. Full folding takes in every pair simple
// folding does and some more (ß with ss), so it can hold two names apart
// that a given volume would keep apart, which costs a numbered name or a
// shared lock and nothing else, and never treats two names as distinct
// that such a volume makes one file. A relpath is NFC already (the API's
// relPath); the NFC on the way in makes the key the same for any spelling.
func FoldPath(rel string) string {
	return norm.NFC.String(cases.Fold().String(norm.NFC.String(rel)))
}
