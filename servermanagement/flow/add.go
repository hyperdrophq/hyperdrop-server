package flow

import (
	"context"
	"errors"
)

// Add existing adds a server installed elsewhere (by the website's
// installer, another computer's Server Management, or by hand) to Server Management's
// list, so its second factor can be reset or HyperDrop removed from it here.
// Its one form is the SSH connection; Check runs AddExisting, which checks
// the connection, probes the server's identity and saves the row.

// addPanel is Add existing's panel.
var addPanel = Panel{Title: "Add a server", Text: []string{
	"Checks a server you installed elsewhere over SSH and remembers it here, so you can reset two-factor or remove HyperDrop from it later."}}

// addAct handles the add-connect screen: back returns to the list, or the
// welcome with no list, and check validates the form, then adds the server
// under the busy line. A refused credential lands on the credential's field,
// a changed host key asks the person to trust the key the box presented
// (trust-host-key adds it adopting exactly that key), and any other refusal
// is the form's error notice; once the server is added the list (or with no
// list the welcome) returns with a notice naming it, and the typed secrets
// are gone with the flow.
func (f *Flow) addAct(ctx context.Context, in Input) {
	var c ConnectForm
	switch in.Action {
	case "back":
		f.goHome(ctx, "", "")
		return
	case "check":
		f.mu.Lock()
		f.errs = map[string]string{}
		f.hostKeyAsk = nil
		c = f.readConnect(in.Values)
		if len(f.errs) > 0 {
			f.mu.Unlock()
			f.show()
			return
		}
	case "trust-host-key":
		f.mu.Lock()
		var ok bool
		if c, ok = f.trusting(); !ok {
			f.mu.Unlock()
			return
		}
	default:
		return
	}
	f.say("", "")
	f.mu.Unlock()

	f.busy("Checking " + c.Host + "…")
	row, err := f.a.AddExisting(ctx, c)
	f.mu.Lock()
	f.busyText = ""
	if err != nil {
		var hk *HostKeyChanged
		switch {
		case errors.As(err, &hk) && hk.Presented != "":
			f.placeDialError(err)
		case sshAuthError(err) != nil:
			f.placeConnectError(err)
		default:
			f.say(err.Error(), ToneError)
		}
		f.mu.Unlock()
		f.show()
		return
	}
	f.mu.Unlock()
	f.goHome(ctx, "Added "+rowTitle(row)+" to your servers.", ToneSuccess)
}

// renderAdd draws the add-connect screen, and under it, once a check found
// a changed host key, both keys and Trust the new key.
func (f *Flow) renderAdd(s *Screen) {
	s.Title = "Add a server you already have"
	s.Fields = append([]Field{{ID: "add-about", Kind: KindNote, Label: "",
		Value: "Server Management signs in over SSH to check the server, then saves its address and how you sign in. It never saves a password or a passphrase."}},
		f.connectFields()...)
	s.Actions = []Action{{ID: "back", Label: "Back"}, {ID: "check", Label: "Check and add", Primary: f.hostKeyAsk == nil, Enter: true}}
	f.renderHostKeyAsk(s)
}
