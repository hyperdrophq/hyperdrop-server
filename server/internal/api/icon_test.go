package api

import (
	"os"
	"strings"
	"testing"
)

func TestTheIconCarriesNoScriptAndMatchesTheSiteCopy(t *testing.T) {
	if strings.Contains(strings.ToLower(string(iconSVG)), "<script") {
		t.Fatal("the icon carries a script")
	}
	// The public site publishes the same two files, and so does the names
	// registry. A viewer who has cached one must not be handed a different
	// mark by another.
	for _, pair := range []struct {
		embedded []byte
		site     string
	}{
		{iconSVG, "../../../website/favicon.svg"},
		{iconICO, "../../../website/favicon.ico"},
	} {
		published, err := os.ReadFile(pair.site)
		if err != nil {
			t.Fatal(err)
		}
		if string(published) != string(pair.embedded) {
			t.Errorf("%s has drifted from the server's copy; re-copy it", pair.site)
		}
	}
}
