package mcpshare

import "strings"

// FileNames answers find_file's rule for query, nil for one without words: a
// path matches when it holds every word of the query, in any order, and
// phrase reports that it holds the query as it was typed. Letter case is
// ignored, and ё is the е it is often typed as. nfc is the caller's Unicode
// Normalization Form C, which gives an accented letter one spelling.
func FileNames(query string, nfc func(string) string) func(path string) (match, phrase bool) {
	fold := func(name string) string { return strings.ReplaceAll(strings.ToLower(nfc(name)), "ё", "е") }
	typed := fold(strings.TrimSpace(query))
	words := strings.Fields(typed)
	if len(words) == 0 {
		return nil
	}
	return func(path string) (bool, bool) {
		path = fold(path)
		if strings.Contains(path, typed) {
			return true, true
		}
		for _, w := range words {
			if !strings.Contains(path, w) {
				return false, false
			}
		}
		return true, false
	}
}
