package api

import (
	"context"
	"crypto/hmac"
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
// time (PresenceAtFrom). Only a computer whose app speaks shareFeedContract
// or newer counts, since an older app reads no such mark. Being made the
// owner carries no mark, so an owner notice is pushed whatever the
// account's computers do.
//
// A notice is dropped once the relay answered about every device of the
// account that takes the kind (none registered, or every one muted,
// included). A device the relay did not answer about keeps the notice owed
// for the next sweep, which sends it to the devices not yet answered about
// alone (answered, this process's memory). The memory is forgotten only once
// the drop is written: a drop that fails keeps every device answered about,
// so the passes that try the drop again send nothing. A notice older than
// shareNoticeMaxAge is dropped unsent.

const (
	// shareNoticesPerPass is how many notices one pass sends, within the
	// relay's rate of a burst and then one a second.
	shareNoticesPerPass = 50
	// shareAddedReads bounds the batches one pass reads.
	shareAddedReads = 20
	// shareNoticeMaxAge is how long a notice may wait for its push.
	shareNoticeMaxAge = 24 * time.Hour
	// shareAddedThread groups the shareAdded notifications on a phone.
	shareAddedThread = "shared"
	// shareFeedContract is the first contract whose desktop apps follow the
	// Shared with me feed and announce a share given from its mark.
	shareFeedContract = "1.9"
	// shareAddedKeyInfo names the volume secret's subkey that keys the
	// collapse id (volsecret.Subkey).
	shareAddedKeyInfo = "share-added-collapse"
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

// shareAddedPass sends up to shareNoticesPerPass owed notices, in the order
// OwedNotices answers, and drops the ones it must not send or that reach no
// device, which take no place among them (the relay's rate is what the
// places keep to). It reads at most shareAddedReads batches.
func (p *pusher) shareAddedPass(ctx context.Context) {
	sent := 0
	seen := map[string]bool{}
	for range shareAddedReads {
		owed, err := p.db.OwedNotices(shareNoticesPerPass)
		if err != nil {
			p.logEvery("share-notices", "push: owed share notices: %v", err)
			return
		}
		if len(owed) < shareNoticesPerPass && len(seen) == 0 {
			p.forgetAnsweredBut(owed)
		}
		fresh := 0
		for _, n := range owed {
			if !seen[noticeKey(n)] {
				fresh++
			}
		}
		if fresh == 0 {
			return
		}
		now := p.now()
		for _, n := range owed {
			if ctx.Err() != nil || sent == shareNoticesPerPass {
				return
			}
			key := noticeKey(n)
			if seen[key] {
				continue
			}
			seen[key] = true
			msg, send, err := p.shareAddedMessage(n, now)
			if err != nil {
				p.logEvery("share-notice-"+n.Username, "push: share notice for %s: %v", n.Username, err)
				continue
			}
			if send {
				answered, finished, sends := p.deliverEach(ctx, n.Username, p.noticeAnswered[key], pushKindShareAdded,
					p.shareAddedCollapse(n), msg, nil)
				if sends > 0 {
					sent++
				}
				if len(answered) > 0 {
					if p.noticeAnswered == nil {
						p.noticeAnswered = map[string][]string{}
					}
					p.noticeAnswered[key] = append(p.noticeAnswered[key], answered...)
				}
				if !finished {
					continue
				}
			}
			if err := p.dropNotice(n.ShareID, n.Username, n.Kind); err != nil {
				p.logEvery("share-notice-drop", "push: drop a share notice for %s: %v", n.Username, err)
				continue
			}
			delete(p.noticeAnswered, key)
		}
		if len(owed) < shareNoticesPerPass || sent == shareNoticesPerPass {
			return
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
		_, err := granteeAccessIn(p.db, v, n.Username, now)
		switch {
		case errors.Is(err, metadb.ErrNotFound):
			return m, false, nil
		case err != nil:
			return m, false, err
		}
		presence, err := p.db.PresenceAtFrom(n.Username, "", n.At, shareFeedContract)
		switch {
		case err != nil:
			return m, false, err
		case presence != metadb.PresenceNone:
			return m, false, nil
		}
	}
	actor, err := noticeActor(p.db, u, n, v.Owner)
	if err != nil {
		return m, false, err
	}
	return pushseal.Message{Title: d.Name, Body: sharenotice.Body(n.Kind, actor, d.Name), Ref: n.ShareID,
		Thread: shareAddedThread}, true, nil
}

// noticeActor is how n names the person who acted, as recipient may be
// told: their display name, else their username, when recipient sees them
// (an administrator sees anyone; the owner of the share is always named to
// a grantee), and "" otherwise. The push and the Shared with me feed's
// notify entries both name the person through it.
func noticeActor(db *metadb.DB, recipient metadb.User, n metadb.Notice, owner string) (string, error) {
	if n.Actor == "" {
		return "", nil
	}
	seen, _, err := db.SeenAmong(recipient, []string{n.Actor}, nil)
	if err != nil {
		return "", err
	}
	if !actorNamed(recipient, n, owner, seen) {
		return "", nil
	}
	id, err := db.IdentityOf(n.Actor)
	switch {
	case err == nil && id.DisplayName != "":
		return id.DisplayName, nil
	case err != nil && !errors.Is(err, metadb.ErrNoSuchIdentity):
		log.Printf("push: reading %s's display name: %v", n.Actor, err)
	}
	return n.Actor, nil
}

// actorNamed reports whether n names the person who acted to recipient, as
// noticeActor decides it from seen, what recipient sees among the actors
// (SeenAmong).
func actorNamed(recipient metadb.User, n metadb.Notice, owner string, seen map[string]bool) bool {
	if n.Actor == "" {
		return false
	}
	if n.Kind != metadb.NoticeOwner {
		return granterNamed(n.Actor, recipient.Username, owner, seen)
	}
	return seen[n.Actor]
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

// shareAddedCollapse is n's collapse id, sa-<24 hex>: an HMAC under the
// volume secret's subkey of the share's id, the recipient and the notice's kind. It
// is stable for one person told one thing about one share, so a repeat
// replaces the first on the phone, while the relay can neither link two
// people told about the same share nor check a share id against it.
func (p *pusher) shareAddedCollapse(n metadb.Notice) string {
	mac := hmac.New(sha256.New, p.secret)
	mac.Write([]byte("shareAdded\x00" + n.ShareID + "\x00" + n.Username + "\x00" + n.Kind))
	return "sa-" + hex.EncodeToString(mac.Sum(nil)[:12])
}
