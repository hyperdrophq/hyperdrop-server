package agents

import (
	"errors"
	"strings"
	"testing"
)

func TestPiInstalledViaLookPath(t *testing.T) {
	e, _ := testEnv(t)
	e.LookPath = func(file string) (string, error) {
		if file == "pi" {
			return "/usr/local/bin/pi", nil
		}
		return "", errors.New("not found")
	}
	for _, st := range List(e) {
		if st.ID == "pi" {
			if !st.Installed {
				t.Fatal("pi should be detected via PATH lookup")
			}
			return
		}
	}
	t.Fatal("pi missing from List")
}

func TestPiHintMentionsAdapter(t *testing.T) {
	e, _ := testEnv(t)
	st, err := Connect(e, "pi")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(st.Hint, "pi install npm:pi-mcp-adapter") {
		t.Fatalf("hint should carry the adapter install command: %q", st.Hint)
	}
}
