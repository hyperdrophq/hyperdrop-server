package shareid

import (
	"encoding/json"
	"os"
	"testing"
)

// The fixture is shared with core/wirenames, the client's copy of these
// rules: both packages must give every row its verdict.
func TestShareidMatchesTheWireNamesFixture(t *testing.T) {
	b, err := os.ReadFile("../../../core/wirenames/testdata/names.json")
	if err != nil {
		t.Fatal(err)
	}
	var rows []struct {
		Kind  string `json:"kind"`
		Value string `json:"value"`
		Valid bool   `json:"valid"`
	}
	if err := json.Unmarshal(b, &rows); err != nil {
		t.Fatal(err)
	}
	if len(rows) == 0 {
		t.Fatal("empty fixture")
	}
	for _, r := range rows {
		var got bool
		switch r.Kind {
		case "token":
			// The client's own looser rule for ids, slugs and keys; the server has no such check.
			continue
		case "id":
			got = ValidID(r.Value)
		case "slug":
			got = ValidSlug(r.Value)
		case "fileKey":
			got = ValidFileKey(r.Value)
		case "relPath":
			got = ValidRelPath(r.Value)
		default:
			t.Fatalf("unknown kind %q", r.Kind)
		}
		if got != r.Valid {
			t.Errorf("%s %q: server says %v, fixture says %v", r.Kind, r.Value, got, r.Valid)
		}
	}
}
