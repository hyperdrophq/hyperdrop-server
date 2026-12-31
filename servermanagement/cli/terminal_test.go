package cli

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"hyperdrop/servermanagement/servers"
)

const hostile = "a\x1b[2J\x1b]0;title\a\u009b\u202eb"

func (h *harness) listed(t *testing.T, row servers.Row) {
	t.Helper()
	if err := h.list.Update(func([]servers.Row) ([]servers.Row, error) { return []servers.Row{row}, nil }); err != nil {
		t.Fatal(err)
	}
}

// What a box says (its version and domain in the list, its log, an error's
// words) reaches a terminal with nothing the terminal acts on.
func TestABoxsWordsReachTheTerminalAsText(t *testing.T) {
	for name, run := range map[string]func(h *harness) string{
		"servers": func(h *harness) string {
			h.listed(t, servers.Row{ID: "x", Host: "203.0.113.9", Port: 22, State: "added", Domain: hostile + "\nforged row", Version: hostile})
			h.run("servers", "list")
			if n := strings.Count(h.stdout.String(), "\n"); n != 2 {
				t.Errorf("a listing of one server has %d lines: %q", n, h.stdout.String())
			}
			return h.stdout.String()
		},
		"the log of a check": func(h *harness) string {
			h.jobs.checkRes.Log = "one\t" + hostile + "\ntwo"
			h.run("check", "--host", "203.0.113.9", "--ssh-agent")
			if !strings.Contains(h.stdout.String(), "one\ta[2J") || !strings.Contains(h.stdout.String(), "\ntwo") {
				t.Errorf("the log lost its lines: %q", h.stdout.String())
			}
			return h.stdout.String()
		},
		"an error": func(h *harness) string {
			h.jobs.checkErr = errors.New(hostile)
			h.run("check", "--host", "203.0.113.9", "--ssh-agent")
			return h.stderr.String()
		},
	} {
		t.Run(name, func(t *testing.T) {
			got := run(newHarness(t, ""))
			if !strings.Contains(got, "a[2J]0;titleb") {
				t.Fatalf("the words are missing: %q", got)
			}
			if strings.ContainsAny(got, "\x1b\a\u009b\u202e") {
				t.Fatalf("a terminal would act on %q", got)
			}
		})
	}
}

// The JSON answer keeps the words whole: its encoding escapes them.
func TestAJSONAnswerKeepsABoxsWords(t *testing.T) {
	h := newHarness(t, "")
	h.jobs.checkErr = errors.New(hostile)
	h.run("check", "--host", "203.0.113.9", "--ssh-agent", "--json")
	var got failure
	if err := json.Unmarshal(h.stdout.Bytes(), &got); err != nil || got.Message != hostile {
		t.Fatalf("%q %v", got.Message, err)
	}
}
