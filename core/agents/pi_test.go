package agents

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
)

func TestPiRowCarriesTheAdapterSnippet(t *testing.T) {
	e, _ := testEnv(t)
	onPath(&e, "pi")
	for _, st := range List(context.Background(), e, setupServer) {
		if st.ID != "pi" {
			continue
		}
		if !st.Installed || st.How != HowManual || st.State != "manual" {
			t.Fatalf("pi row %+v", st)
		}
		for _, want := range []string{"pi install npm:pi-mcp-adapter",
			filepath.Join(e.Home, ".pi", "agent", "mcp.json"), GenericSnippet(setupServer)} {
			if !strings.Contains(st.Snippet, want) {
				t.Fatalf("snippet lacks %q:\n%s", want, st.Snippet)
			}
		}
		return
	}
	t.Fatal("pi missing from List")
}

// Without Pi on this computer its row is any missing agent's: not detected,
// with no steps to show.
func TestPiRowWithoutPiHasNoSteps(t *testing.T) {
	e, _ := testEnv(t)
	for _, st := range List(context.Background(), e, setupServer) {
		if st.ID == "pi" && (st.Installed || st.State != "not-connected" || st.Snippet != "" || st.How != HowManual) {
			t.Fatalf("pi row %+v", st)
		}
	}
}

func TestPiDetectedByHomeDir(t *testing.T) {
	e, _ := testEnv(t)
	mkdir(t, filepath.Join(e.Home, ".pi"))
	if _, ok := (pi{}).detect(e); !ok {
		t.Fatal("~/.pi should mark Pi installed")
	}
}
