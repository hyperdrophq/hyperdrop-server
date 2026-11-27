package wirenames

import (
	"encoding/json"
	"os"
	"path"
	"strings"
	"testing"
)

type row struct {
	Kind   string `json:"kind"`
	Value  string `json:"value"`
	Valid  bool   `json:"valid"`
	Honest bool   `json:"honest"`
}

func rows(t *testing.T) []row {
	t.Helper()
	b, err := os.ReadFile("testdata/names.json")
	if err != nil {
		t.Fatal(err)
	}
	var r []row
	if err := json.Unmarshal(b, &r); err != nil {
		t.Fatal(err)
	}
	if len(r) == 0 {
		t.Fatal("empty fixture")
	}
	return r
}

func judge(kind, v string) (bool, bool) {
	switch kind {
	case "id":
		return ValidID(v), true
	case "slug":
		return ValidSlug(v), true
	case "fileKey":
		return ValidFileKey(v), true
	case "relPath":
		return ValidRelPath(v), true
	case "token":
		return ValidToken(v), true
	}
	return false, false
}

func TestWireNamesMatchTheFixture(t *testing.T) {
	for _, r := range rows(t) {
		got, ok := judge(r.Kind, r.Value)
		if !ok {
			t.Fatalf("unknown kind %q", r.Kind)
		}
		if got != r.Valid {
			t.Errorf("%s %q: got %v, fixture says %v", r.Kind, r.Value, got, r.Valid)
		}
	}
}

func TestNoHonestAnswerIsRefused(t *testing.T) {
	n := 0
	for _, r := range rows(t) {
		if !r.Honest {
			continue
		}
		n++
		if !r.Valid {
			t.Errorf("honest row %s %q is marked invalid", r.Kind, r.Value)
		}
		if got, _ := judge(r.Kind, r.Value); !got {
			t.Errorf("honest %s %q refused", r.Kind, r.Value)
		}
	}
	if n == 0 {
		t.Fatal("no honest rows")
	}
}

func FuzzValidRelPath(f *testing.F) {
	for _, r := range rowsForSeeds() {
		f.Add(r)
	}
	f.Fuzz(func(t *testing.T, p string) {
		if !ValidRelPath(p) {
			return
		}
		if p == "" || p == "." || p[0] == '/' || strings.ContainsAny(p, "\\\x00") || path.Clean(p) != p {
			t.Fatalf("accepted %q", p)
		}
		for _, seg := range strings.Split(p, "/") {
			if seg == "" || seg == "." || seg == ".." || len(seg) > MaxNameBytes {
				t.Fatalf("accepted %q with segment %q", p, seg)
			}
		}
	})
}

func rowsForSeeds() []string {
	b, err := os.ReadFile("testdata/names.json")
	if err != nil {
		return nil
	}
	var r []row
	if json.Unmarshal(b, &r) != nil {
		return nil
	}
	var out []string
	for _, x := range r {
		if x.Kind == "relPath" {
			out = append(out, x.Value)
		}
	}
	return out
}

func TestATokenNeverStartsWithADash(t *testing.T) {
	for _, v := range []string{"--account", "-x", "-"} {
		if ValidToken(v) {
			t.Errorf("ValidToken(%q) = true: an app would pass it to the CLI as a flag", v)
		}
	}
	if !ValidToken("a-b_c") {
		t.Error("a dash inside a token is refused")
	}
}
