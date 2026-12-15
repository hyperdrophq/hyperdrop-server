package auditlog

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

const outsideFixture = "testdata/outside.json"

type outsideCase struct {
	Action    string          `json:"action"`
	ActorKind string          `json:"actorKind"`
	Detail    json.RawMessage `json:"detail,omitempty"`
	Outside   bool            `json:"outside"`
}

type outsideDoc struct {
	AccessActions []string      `json:"accessActions"`
	Cases         []outsideCase `json:"cases"`
}

// buildOutsideDoc is the web's fixture: the access group and the Outside
// verdict of every action under each actor kind, plus a share's creation with
// its links on, off and with no detail.
func buildOutsideDoc(t *testing.T) []byte {
	t.Helper()
	doc := outsideDoc{AccessActions: groupActions[GroupAccess]}
	kinds := []string{KindUser, KindVisitor, KindOperator, KindSystem, KindDirectory}
	add := func(action, kind string, detail Detail) {
		e := &Entry{Action: action, ActorKind: kind, Detail: detail}
		c := outsideCase{Action: action, ActorKind: kind, Outside: outside(e)}
		if detail != nil {
			raw, err := json.Marshal(detail)
			if err != nil {
				t.Fatal(err)
			}
			c.Detail = raw
		}
		doc.Cases = append(doc.Cases, c)
	}
	for _, g := range []string{GroupSecurity, GroupAdmin, GroupDirectory, GroupShare, GroupAccess} {
		for _, a := range groupActions[g] {
			for _, k := range kinds {
				add(a, k, nil)
			}
		}
	}
	for _, k := range kinds {
		add(ActShareCreated, k, ShareMade{Kind: "files", Links: true})
		add(ActShareCreated, k, ShareMade{Kind: "files", Links: false})
	}
	add("an-unknown-action", KindVisitor, nil)
	out, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	return append(out, '\n')
}

// TestOutsideFixture pins the file the web's Outside filter is checked
// against. HYPERDROP_UPDATE_AUDIT_OUTSIDE=1 rewrites it.
func TestOutsideFixture(t *testing.T) {
	got := buildOutsideDoc(t)
	if os.Getenv("HYPERDROP_UPDATE_AUDIT_OUTSIDE") == "1" {
		if err := os.MkdirAll(filepath.Dir(outsideFixture), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(outsideFixture, got, 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(outsideFixture)
	if err != nil {
		t.Fatalf("%v (run with HYPERDROP_UPDATE_AUDIT_OUTSIDE=1 to create it)", err)
	}
	if !bytes.Equal(want, got) {
		t.Fatalf("%s is stale: the web's Outside filter reads it. Regenerate with HYPERDROP_UPDATE_AUDIT_OUTSIDE=1, then run the web's words spec.", outsideFixture)
	}
}
