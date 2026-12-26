package accountrule

import (
	"encoding/json"
	"os/exec"
	"testing"
)

// The package decides and formats; it reads no file, dials nothing and asks
// no clock, so the import list is the contract.
func TestThePackageImportsOnlyPure(t *testing.T) {
	allowed := map[string]bool{"fmt": true, "regexp": true, "strings": true, "unicode": true, "unicode/utf8": true,
		"hyperdrop/core/signinannounce": true}
	out, err := exec.Command("go", "list", "-json", ".").Output()
	if err != nil {
		t.Fatal(err)
	}
	var p struct{ Imports []string }
	if err := json.Unmarshal(out, &p); err != nil {
		t.Fatal(err)
	}
	for _, imp := range p.Imports {
		if !allowed[imp] {
			t.Errorf("%s is not on the pure list", imp)
		}
	}
}
