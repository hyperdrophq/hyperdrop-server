package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"log"
	"slices"
	"time"

	"hyperdrop/core/pushseal"
	"hyperdrop/core/signinannounce"
	"hyperdrop/server/internal/metadb"
)

// A computer a phone signed in is announced to every other registered
// device of the account at once, by the request that minted its token: the
// owner of a phone that approved a stranger's code learns of it on every
// device, and any of them signs the computer out. Unlike the pusher's
// passes it never asks quiet: a computer's console activity, the new
// computer's own included, must not silence the alarm about a computer.
// No device can mute it (metadb.PushKinds does not list the kind).
//
// The owner's push_state row (kind signIn, signInMemory) records each
// sign-in as owed before anything is sent, and as announced once the relay
// answered for every device. A send that never finished (the pusher was
// stopped before or during it) stays owed, and the next pusher sends it
// when it starts (resumeSignIns), within signinannounce.Window.

// signInMemory is what the pusher remembers of an owner's phone sign-ins.
type signInMemory struct {
	// Announced are the token ids the relay answered for, newest last, at
	// most metadb.SignInEventsKept.
	Announced []string `json:"announced"`
	// Owed are the sign-ins recorded whose send has not finished.
	Owed []signinannounce.SignIn `json:"owed,omitempty"`
}

// known is every token id the memory holds, announced or owed: a sign-in
// among them is never recorded again.
func (m signInMemory) known() []string {
	out := slices.Clone(m.Announced)
	for _, s := range m.Owed {
		out = append(out, s.TokenID)
	}
	return out
}

// announceDeviceSignedIn announces s, the sign-in that minted newTokenID
// for u, when push is on. It records the sign-in as owed and then sends it
// on its own goroutine, so the computer's sign-in never waits on the relay
// and no push failure fails it. A stopped pusher sends nothing and leaves
// it owed for the next one.
func (h *handler) announceDeviceSignedIn(u metadb.User, newTokenID string, s signinannounce.SignIn) {
	if h.push == nil || newTokenID == "" {
		return
	}
	s.TokenID, s.Username = newTokenID, u.Username
	if h.push.oweSignIn(u.Username, s) {
		h.push.sendSignIn(u.Username, s)
	}
}

// loadSignIns reads the owner's memory; ok is false when it cannot be read.
// A value that does not parse reads as empty.
func (p *pusher) loadSignIns(owner string) (m signInMemory, ok bool) {
	raw, found, err := p.db.PushState(owner, pushStateSignIn)
	if err != nil {
		log.Printf("push: announced sign-ins of %s: %v", owner, err)
		return m, false
	}
	if found && json.Unmarshal([]byte(raw), &m) != nil {
		m = signInMemory{}
	}
	return m, true
}

// oweSignIn records s as owed and reports whether it is due and durably
// recorded: signinannounce.Due decides, so a sign-in already announced or
// owed, or older than signinannounce.Window, is never recorded again.
// Nothing is sent unless the record is durable, as for every kind
// (saveState).
func (p *pusher) oweSignIn(owner string, s signinannounce.SignIn) bool {
	p.signInMu.Lock()
	defer p.signInMu.Unlock()
	m, ok := p.loadSignIns(owner)
	if !ok || len(signinannounce.Due([]signinannounce.SignIn{s}, "", m.known(), p.now())) == 0 {
		return false
	}
	m.Owed = append(signinannounce.Due(m.Owed, "", nil, p.now()), s)
	return p.saveState(owner, pushStateSignIn, m)
}

// announcedSignIn moves tokenID from owed to announced.
func (p *pusher) announcedSignIn(owner, tokenID string) {
	p.signInMu.Lock()
	defer p.signInMu.Unlock()
	m, ok := p.loadSignIns(owner)
	if !ok {
		return
	}
	m.Owed = slices.DeleteFunc(m.Owed, func(s signinannounce.SignIn) bool { return s.TokenID == tokenID })
	m.Announced = append(m.Announced, tokenID)
	if over := len(m.Announced) - metadb.SignInEventsKept; over > 0 {
		m.Announced = m.Announced[over:]
	}
	p.saveState(owner, pushStateSignIn, m)
}

// sendSignIn sends s to every registration of the owner but the computer's
// own, and records it announced once the relay answered for each (a
// failure answer included). A send the pusher's stop cut short stays owed.
func (p *pusher) sendSignIn(owner string, s signinannounce.SignIn) {
	m, collapse := signInMessage(s), signInCollapse(s.TokenID)
	p.sendSoon(func(ctx context.Context) {
		if p.deliverExcept(ctx, owner, s.TokenID, pushKindDeviceSignedIn, collapse, m) {
			p.announcedSignIn(owner, s.TokenID)
		}
	})
}

// resumeSignIns sends every sign-in a previous process recorded as owed
// and is still due, whatever the heartbeat says (resume): an owed sign-in
// is an alarm interrupted, never a replay. It runs when the pusher starts,
// before the server takes a request (NewServer), so nothing it sends is
// also in flight.
func (p *pusher) resumeSignIns() {
	owners, err := p.db.PushUsers()
	if err != nil {
		log.Printf("push: owed sign-ins: %v", err)
		return
	}
	for _, owner := range owners {
		p.signInMu.Lock()
		m, ok := p.loadSignIns(owner)
		p.signInMu.Unlock()
		if !ok {
			continue
		}
		for _, s := range signinannounce.Due(m.Owed, "", m.Announced, p.now()) {
			p.sendSignIn(owner, s)
		}
	}
}

// signInMessage is s worded by signinannounce, with the facts the phone
// needs to word it again and to offer Sign Out on the computer's token.
func signInMessage(s signinannounce.SignIn) pushseal.Message {
	title, body := signinannounce.Words(s)
	return pushseal.Message{Title: title, Body: body, Thread: "device-signed-in",
		TokenID: s.TokenID, Label: s.Label, Platform: s.Platform, ApprovedBy: s.ApprovedBy,
		Username: s.Username, At: s.At.UTC().Format(time.RFC3339)}
}

// signInCollapse is the push's collapse id, si-<24 hex>: a SHA-256 of the
// token id, so the relay never learns which token the computer holds.
func signInCollapse(tokenID string) string {
	sum := sha256.Sum256([]byte("deviceSignedIn\x00" + tokenID))
	return "si-" + hex.EncodeToString(sum[:12])
}
