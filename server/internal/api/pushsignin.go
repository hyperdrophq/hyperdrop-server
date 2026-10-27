package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"log"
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

// announceDeviceSignedIn announces s, the sign-in that minted newTokenID
// for u, when push is on. It records the announcement and then sends it
// on its own goroutine, so the computer's sign-in never waits on the
// relay and no push failure fails it.
func (h *handler) announceDeviceSignedIn(u metadb.User, newTokenID string, s signinannounce.SignIn) {
	if h.push == nil || newTokenID == "" {
		return
	}
	s.TokenID, s.Username = newTokenID, u.Username
	if !h.push.recordSignIn(u.Username, s) {
		return
	}
	m := signInMessage(s)
	collapse := signInCollapse(newTokenID)
	h.push.sendSoon(func(ctx context.Context) {
		h.push.deliverExcept(ctx, u.Username, newTokenID, pushKindDeviceSignedIn, collapse, m)
	})
}

// recordSignIn adds s to the owner's announced sign-ins (push_state kind
// signIn, the newest metadb.SignInEventsKept token ids) and reports whether
// it is due and durably recorded: signinannounce.Due decides, so a
// sign-in already announced, or older than signinannounce.Window, is never
// sent. Nothing is sent unless the record is durable, as for every kind
// (saveState).
func (p *pusher) recordSignIn(owner string, s signinannounce.SignIn) bool {
	p.signInMu.Lock()
	defer p.signInMu.Unlock()
	var announced []string
	if raw, ok, err := p.db.PushState(owner, pushStateSignIn); err != nil {
		log.Printf("push: announced sign-ins of %s: %v", owner, err)
		return false
	} else if ok && json.Unmarshal([]byte(raw), &announced) != nil {
		announced = nil
	}
	if len(signinannounce.Due([]signinannounce.SignIn{s}, "", announced, p.now())) == 0 {
		return false
	}
	announced = append(announced, s.TokenID)
	if over := len(announced) - metadb.SignInEventsKept; over > 0 {
		announced = announced[over:]
	}
	return p.saveState(owner, pushStateSignIn, announced)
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
