package metadb

import "testing"

// A name spelled composed and the same name spelled decomposed are one
// group name.
func TestAGroupNameIsOneSpelling(t *testing.T) {
	composed, foldC, err := groupName("Café")
	if err != nil {
		t.Fatal(err)
	}
	decomposed, foldD, err := groupName("Café")
	if err != nil {
		t.Fatal(err)
	}
	if composed != decomposed || foldC != foldD || composed != "Café" {
		t.Fatalf("composed %q fold %q, decomposed %q fold %q", composed, foldC, decomposed, foldD)
	}
}
