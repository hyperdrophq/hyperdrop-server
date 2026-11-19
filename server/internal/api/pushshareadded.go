package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"log"
	"time"

	"hyperdrop/core/pushseal"
	"hyperdrop/core/sharenotice"
	"hyperdrop/server/internal/metadb"
)

// The shareAdded push tells a person a share was given to them: shared with
// them by a grant made with Notify on, or made theirs by a change of owner.
// The grant or the change records the notice it owes in share_notices in its
// own transaction (metadb.OwedNotices), which is the record kept before
// anything is sent; the pass sends each and drops it.
//
// A notice is sent only to a person who still views the share when the pass
// runs (granteeAccessIn), or for an owner notice still owns it, and who can
// still sign in; otherwise it is dropped unsent, so a share's name goes only
// to someone who can open it. The words name the person who acted only when
// the one told sees them (granterNamed); anyone else is told without a name
// (core/sharenotice).
//
// A share given while a computer of the account was in use is announced by
// that computer, from the notify mark its Shared with me feed carries, and
// is dropped here unpushed: who announces is decided at the notice's own
// time (PresenceAt). Being made the owner carries no such mark, so an owner
// notice is pushed whatever the account's computers do.
//
// A notice is dropped once the relay answered about every device of the
// account that takes the kind (none registered, or every one muted,
// included). A device the relay did not answer about keeps the notice owed
// for the next sweep, which sends it to the devices not yet answered about
// alone (answered, this process's memory). A notice older than
// shareNoticeMaxAge is dropped unsent.

const (
	// shareNoticesPerPass bounds one pass.
	shareNoticesPerPass = 50
	// shareNoticeMaxAge is how long a notice may wait for its push.
	shareNoticeMaxAge = 24 * time.Hour
	// shareAddedThread groups the shareAdded notifications on a phone.
	shareAddedThread = "shared"
)

// startShareAdded runs shareAddedPass on its own goroutine (sendSoon) unless
// one is still running, so a slow relay never holds the pusher's other
// passes and two passes never send one notice at once.
func (p *pusher) startShareAdded() {
	if !p.shareAdding.CompareAndSwap(false, true) {
		return
	}
	if !p.sendSoon(func(ctx context.Context) {
		defer p.shareAdding.Store(false)
		p.shareAddedPass(ctx)
	}) {
		p.shareAdding.Store(false)
	}
}

// shareAddedPass sends, or drops, up to shareNoticesPerPass owed notices,
// oldest first.
func (p *pusher) shareAddedPass(ctx context.Context) {
	owed, err := p.db.OwedNotices(shareNoticesPerPass)
	if err != nil {
		p.logEvery("share-notices", "push: owed share notices: %v", err)
		return
	}
	if len(owed) < shareNoticesPerPass {
		p.forgetAnsweredBut(owed)
	}
	now := p.now()
	for _, n := range owed {
		if ctx.Err() != nil {
			return
		}
		key := noticeKey(n)
		msg, send, err := p.shareAddedMessage(n, now)
		if err != nil {
			p.logEvery("share-notice-"+n.Username, "push: share notice for %s: %v", n.Username, err)
			continue
		}
		if send {
			answered, finished := p.deliverTo(ctx, n.Username, p.noticeAnswered[key], pushKindShareAdded,
				shareAddedCollapse(n.ShareID, n.Kind), msg)
			if !finished {
				if p.noticeAnswered == nil {
					p.noticeAnswered = map[string][]string{}
				}
				p.noticeAnswered[key] = append(p.noticeAnswered[key], answered...)
				continue
			}
		}
		delete(p.noticeAnswered, key)
		if err := p.db.DropNotice(n.ShareID, n.Username, n.Kind); err != nil {
			p.logEvery("share-notice-drop", "push: drop a share notice for %s: %v", n.Username, err)
		}
	}
}

// shareAddedMessage answers n's message and whether to send it at now; send
// false drops the notice unsent. An error leaves it owed.
func (p *pusher) shareAddedMessage(n metadb.Notice, now time.Time) (m pushseal.Message, send bool, err error) {
	if now.Sub(n.At) > shareNoticeMaxAge {
		return m, false, nil
	}
	u, err := p.db.User(n.Username)
	switch {
	case errors.Is(err, metadb.ErrUserNotFound):
		return m, false, nil
	case err != nil:
		return m, false, err
	case !u.CanSignIn(now):
		return m, false, nil
	}
	d, err := p.db.ShareCapped(n.ShareID, 1)
	switch {
	case errors.Is(err, metadb.ErrNotFound):
		return m, false, nil
	case err != nil:
		return m, false, err
	}
	v := viewOf(d)
	if n.Kind == metadb.NoticeOwner {
		if v.Owner != n.Username {
			return m, false, nil
		}
	} else {
		_, _, err := granteeAccessIn(p.db, v, n.Username)
		switch {
		case errors.Is(err, metadb.ErrNotFound):
			return m, false, nil
		case err != nil:
			return m, false, err
		}
		presence, err := p.db.PresenceAt(n.Username, "", n.At)
		switch {
		case err != nil:
			return m, false, err
		case presence != metadb.PresenceNone:
			return m, false, nil
		}
	}
	actor, err := p.actorFor(u, n, v.Owner)
	if err != nil {
		return m, false, err
	}
	return pushseal.Message{Title: d.Name, Body: sharenotice.Body(n.Kind, actor, d.Name), Ref: n.ShareID,
		Thread: shareAddedThread}, true, nil
}

// actorFor is how n names the person who acted, as recipient may be told:
// their display name, else their username, when recipient sees them (an
// administrator sees anyone; the owner of the share is always named to a
// grantee), and "" otherwise.
func (p *pusher) actorFor(recipient metadb.User, n metadb.Notice, owner string) (string, error) {
	seen, _, err := p.db.SeenAmong(recipient, []string{n.Actor}, nil)
	if err != nil {
		return "", err
	}
	named := seen[n.Actor]
	if n.Kind != metadb.NoticeOwner {
		named = granterNamed(n.Actor, recipient.Username, owner, seen)
	}
	if !named {
		return "", nil
	}
	id, err := p.db.IdentityOf(n.Actor)
	switch {
	case err == nil && id.DisplayName != "":
		return id.DisplayName, nil
	case err != nil && !errors.Is(err, metadb.ErrNoSuchIdentity):
		log.Printf("push: reading %s's display name: %v", n.Actor, err)
	}
	return n.Actor, nil
}

// forgetAnsweredBut drops the devices remembered for every notice but those
// in owed, which is then every notice still owed: one a grant's removal, a
// change of owner or a deleted share took away is forgotten with it.
func (p *pusher) forgetAnsweredBut(owed []metadb.Notice) {
	if len(p.noticeAnswered) == 0 {
		return
	}
	keep := make(map[string]bool, len(owed))
	for _, n := range owed {
		keep[noticeKey(n)] = true
	}
	for k := range p.noticeAnswered {
		if !keep[k] {
			delete(p.noticeAnswered, k)
		}
	}
}

// noticeKey names one owed notice in this process's memory of the devices
// already answered about; a notice owed again later is a new one.
func noticeKey(n metadb.Notice) string {
	return n.ShareID + "\x00" + n.Username + "\x00" + n.Kind + "\x00" + n.At.UTC().Format(time.RFC3339Nano)
}

// shareAddedCollapse is the push's collapse id, sa-<24 hex>: a SHA-256 of
// the share's id and the notice's kind, so the share's id (its public link)
// never travels in the clear.
func shareAddedCollapse(shareID, kind string) string {
	sum := sha256.Sum256([]byte("shareAdded\x00" + shareID + "\x00" + kind))
	return "sa-" + hex.EncodeToString(sum[:12])
}
