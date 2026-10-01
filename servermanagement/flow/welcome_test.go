package flow

import (
	"context"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

// The chooser is the welcome: the agent card, the two ways to do it by
// hand and the link that adds a server installed elsewhere, with no button
// of its own and no reset or removal offered.
func TestTheChooserIsTheWelcome(t *testing.T) {
	rec := &recorder{}
	f := New(Choose, &fake{}, rec.emit, nil)
	f.Connectors = connFake()
	f.Start(context.Background())
	s := rec.last()
	if s.Screen != "choose" || s.Title != "How would you like to set up?" || s.Welcome == nil {
		t.Fatalf("%+v", s)
	}
	if len(s.Actions) != 0 || len(s.Fields) != 0 {
		t.Fatalf("the welcome draws its own choices: actions %+v fields %+v", s.Actions, s.Fields)
	}
	w := *s.Welcome
	want := Welcome{
		AgentTitle:  "Ask your AI agent",
		AgentText:   "It can do all of it: VPS, Synology, two-factor reset, removal.",
		AgentSafe:   "Passwords stay in this window. The AI never sees them.",
		AgentAction: &Action{ID: "choose-agents", Label: "Connect my agent", Primary: true},
		ManualTitle: "Do it myself",
		Manual: []WelcomeChoice{
			{Action: "choose-setup", Label: "On a VPS", Sub: "Linux over SSH"},
			{Action: "choose-synology", Label: "On a Synology NAS", Sub: "Package Center guide"},
		},
		AddText:   "Already have a server?",
		AddAction: Action{ID: "choose-add", Label: "Add it here"},
	}
	if !reflect.DeepEqual(w, want) {
		t.Fatalf("welcome\n got %+v\nwant %+v", w, want)
	}
	b, _ := json.Marshal(s)
	for _, gone := range []string{"choose-recover", "choose-remove", "pick-"} {
		if strings.Contains(string(b), gone) {
			t.Fatalf("the welcome still offers %q", gone)
		}
	}
}

// With no Connectors the agent card keeps its text, offers no button and
// says where to find the command that connects an agent by hand.
func TestTheWelcomeWithNoConnectorsPointsAtTheWebsite(t *testing.T) {
	rec := &recorder{}
	f := New(Choose, &fake{}, rec.emit, nil)
	f.Start(context.Background())
	w := rec.last().Welcome
	if w == nil || w.AgentAction != nil || w.AgentText == "" {
		t.Fatalf("%+v", w)
	}
	if !strings.Contains(w.AgentHelp, "gethyperdrop.com") {
		t.Fatalf("agent help %q", w.AgentHelp)
	}
	f.Act(context.Background(), Input{Action: "choose-agents"})
	if rec.last().Screen != "choose" {
		t.Fatal("choose-agents moved a flow with no connectors")
	}
	rec = &recorder{}
	f = New(Choose, &fake{}, rec.emit, nil)
	f.Connectors = connFake()
	f.Start(context.Background())
	if w := rec.last().Welcome; w.AgentHelp != "" {
		t.Fatalf("agent help beside a button: %q", w.AgentHelp)
	}
}

// Each of the welcome's actions starts its flow, and a stale page posting
// the reset or removal, which the welcome does not offer, moves nothing.
func TestEachWelcomeActionStartsItsFlow(t *testing.T) {
	for _, c := range []struct{ action, screen, flow string }{
		{"choose-agents", "agents", "agents"},
		{"choose-setup", "connect", "fresh"},
		{"choose-synology", "nas-domain", "synology"},
		{"choose-add", "add-connect", "add"},
		{"choose-recover", "choose", "choose"},
		{"choose-remove", "choose", "choose"},
	} {
		rec := &recorder{}
		f := New(Choose, &fake{}, rec.emit, nil)
		f.Connectors = connFake()
		f.Start(context.Background())
		f.Act(context.Background(), Input{Action: c.action})
		if s := rec.last(); s.Screen != c.screen || s.Flow != c.flow || s.Title == "" {
			t.Fatalf("%s: screen %q flow %q title %q", c.action, s.Screen, s.Flow, s.Title)
		}
	}
}

// Remove's connect screen says how a Synology NAS removes HyperDrop, which
// is Package Center's job rather than an SSH run's.
func TestRemoveSaysHowASynologyNASRemovesIt(t *testing.T) {
	rec := &recorder{}
	f := New(Remove, &fake{}, rec.emit, nil)
	f.Start(context.Background())
	n := field(rec.last(), "remove-nas")
	if n.Kind != KindNote || !strings.Contains(n.Value, "Package Center") {
		t.Fatalf("%+v", n)
	}
}
