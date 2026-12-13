package metadb

import (
	"database/sql"
	"sync"
)

// Who a commit wakes. A held watch (the share watch's long-poll) subscribes
// for its account and reads its account's journals when woken, so a wake is
// owed to every account a commit wrote a journal row for, and to nobody
// else: on a server holding thousands of watches, waking each on every
// commit would cost a journal read per watch per upload.
//
// After a commit, notify reads the journal rows written since the last time
// it looked, once, and names the accounts they concern:
//
//   - a share journal row (changes): its owner;
//   - a grantee journal row (grant_changes) for a person: that person;
//   - a content row (grantee "*"): everyone a grant of the share reaches now,
//     directly or through a group's members, a superset of who views it
//     (grantViews);
//   - a reset marker (grantee "", written when the open restarts the feed):
//     every account.
//
// A woken watch answers only when its own read of the journals finds a row
// for its account, so naming the accounts the rows concern answers exactly
// what waking every watch would, a group's new members, a suspended owner's
// grantees and a deleted share's viewers included: each of those writes a
// row naming them. A prune wakes nobody: a held watch's cursor is one the
// journal answered moments ago, and a cursor the prune passed is told Reset
// the next time it is sent. More than wakeRowsLimit rows since the last look
// wakes every account instead of naming them, and so does a read that
// fails: a wake too many costs one journal read, a wake missed holds a
// change until the watch's timeout.
//
// The pusher subscribes for the OWNERS the share journal rows name
// (SubscribeOwners): what it announces of an account is read from that
// account's own shares, and every write to one writes the owner's row.
//
// The position is taken only while an account or an owners subscriber is
// subscribed: with none, notify reads nothing, and the first subscription after reads the
// journals' heads, so a row written before it is one the subscriber's own
// first read sees.
type wakeHub struct {
	mu sync.Mutex
	// every holds the subscribers of every commit.
	every map[chan struct{}]struct{}
	// accounts holds each account's subscribers, and subscribed their count.
	accounts   map[string]map[chan struct{}]struct{}
	subscribed int
	// owners holds the owners subscribers (SubscribeOwners).
	owners map[*ownersSub]struct{}
	// at is the journals' position notify read through, valid while known.
	at    wakePosition
	known bool
}

// wakePosition is where notify has read the two journals through. Their
// seqs are never reused, so a coalesced row is always past it.
type wakePosition struct{ changes, grants int64 }

// ownersSub is one SubscribeOwners subscriber: the owners named since its
// last take, or all when they could not be named.
type ownersSub struct {
	ch    chan struct{}
	names map[string]struct{}
	all   bool
}

// wakeRowsLimit is the most journal rows one notify names accounts for.
const wakeRowsLimit = 10000

// signal leaves one pending wake on ch without blocking.
func signal(ch chan struct{}) {
	select {
	case ch <- struct{}{}:
	default:
	}
}

// Subscribe returns a channel that receives one value after any commit that
// changed shares, and a cancel func. Wakes coalesce: a subscriber that has not
// drained its channel gets one pending wake, and the writer never blocks.
func (db *DB) Subscribe() (<-chan struct{}, func()) {
	ch := make(chan struct{}, 1)
	h := &db.wake
	h.mu.Lock()
	if h.every == nil {
		h.every = map[chan struct{}]struct{}{}
	}
	h.every[ch] = struct{}{}
	h.mu.Unlock()
	return ch, func() {
		h.mu.Lock()
		delete(h.every, ch)
		h.mu.Unlock()
	}
}

// SubscribeAccount returns a channel that receives one value after any
// commit that wrote a journal row concerning the account (wakeHub), and a
// cancel func. Wakes coalesce as Subscribe's do. The account is a username
// from stored data, never request input.
func (db *DB) SubscribeAccount(username string) (<-chan struct{}, func()) {
	ch := make(chan struct{}, 1)
	h := &db.wake
	h.mu.Lock()
	if !h.known {
		if at, err := db.wakeHead(); err == nil {
			h.at, h.known = at, true
		}
	}
	if h.accounts == nil {
		h.accounts = map[string]map[chan struct{}]struct{}{}
	}
	if h.accounts[username] == nil {
		h.accounts[username] = map[chan struct{}]struct{}{}
	}
	h.accounts[username][ch] = struct{}{}
	h.subscribed++
	h.mu.Unlock()
	return ch, func() {
		h.mu.Lock()
		defer h.mu.Unlock()
		if _, ok := h.accounts[username][ch]; !ok {
			return
		}
		delete(h.accounts[username], ch)
		if len(h.accounts[username]) == 0 {
			delete(h.accounts, username)
		}
		h.subscribed--
	}
}

// SubscribeOwners returns a channel that receives one value after any
// commit, take, which answers the owners the share journal rows written
// since the last take name (all when notify could not name them, and on the
// first take), and a cancel func. Wakes coalesce as Subscribe's do; take
// empties what it answers.
func (db *DB) SubscribeOwners() (wake <-chan struct{}, take func() (owners map[string]struct{}, all bool), cancel func()) {
	sub := &ownersSub{ch: make(chan struct{}, 1), names: map[string]struct{}{}, all: true}
	h := &db.wake
	h.mu.Lock()
	if !h.known {
		if at, err := db.wakeHead(); err == nil {
			h.at, h.known = at, true
		}
	}
	if h.owners == nil {
		h.owners = map[*ownersSub]struct{}{}
	}
	h.owners[sub] = struct{}{}
	h.mu.Unlock()
	take = func() (map[string]struct{}, bool) {
		h.mu.Lock()
		defer h.mu.Unlock()
		names, all := sub.names, sub.all
		sub.names, sub.all = map[string]struct{}{}, false
		return names, all
	}
	return sub.ch, take, func() {
		h.mu.Lock()
		delete(h.owners, sub)
		h.mu.Unlock()
	}
}

// notify wakes every subscriber of every commit and the subscribers of the
// accounts the rows written since the last look concern.
func (db *DB) notify() {
	h := &db.wake
	h.mu.Lock()
	defer h.mu.Unlock()
	for ch := range h.every {
		signal(ch)
	}
	if h.subscribed == 0 && len(h.owners) == 0 {
		h.known = false
		return
	}
	names, owners, all := db.concerned(h)
	for sub := range h.owners {
		sub.all = sub.all || all
		for n := range owners {
			sub.names[n] = struct{}{}
		}
		signal(sub.ch)
	}
	if all {
		h.wakeAccountsLocked(nil)
		return
	}
	h.wakeAccountsLocked(names)
}

// wakeAccountsLocked wakes the subscribers of the accounts named, or of
// every account when names is nil.
func (h *wakeHub) wakeAccountsLocked(names map[string]struct{}) {
	if names == nil {
		for _, subs := range h.accounts {
			for ch := range subs {
				signal(ch)
			}
		}
		return
	}
	for n := range names {
		for ch := range h.accounts[n] {
			signal(ch)
		}
	}
}

// concerned reads the journal rows past h.at, moves h.at to them, and
// answers the accounts they concern and the owners the share journal rows
// name, or all when every account is.
func (db *DB) concerned(h *wakeHub) (names, owners map[string]struct{}, all bool) {
	if !h.known {
		at, err := db.wakeHead()
		if err != nil {
			return nil, nil, true
		}
		h.at, h.known = at, true
		return nil, nil, true
	}
	names, owners = map[string]struct{}{}, map[string]struct{}{}
	next := h.at
	err := db.read(func(tx *sql.Tx) error {
		rows, err := tx.Query(`SELECT seq, owner FROM changes WHERE seq > ? ORDER BY seq LIMIT ?`, h.at.changes, wakeRowsLimit+1)
		if err != nil {
			return err
		}
		n := 0
		err = eachRow(rows, func() error {
			var owner string
			if err := rows.Scan(&next.changes, &owner); err != nil {
				return err
			}
			names[owner] = struct{}{}
			owners[owner] = struct{}{}
			n++
			return nil
		})
		if err != nil {
			return err
		}
		var content []string
		rows, err = tx.Query(`SELECT seq, grantee, share_id FROM grant_changes WHERE seq > ? ORDER BY seq LIMIT ?`, h.at.grants, wakeRowsLimit+1)
		if err != nil {
			return err
		}
		err = eachRow(rows, func() error {
			var grantee, share string
			if err := rows.Scan(&next.grants, &grantee, &share); err != nil {
				return err
			}
			switch grantee {
			case "":
				all = true
			case grantAnyone:
				content = append(content, share)
			default:
				names[grantee] = struct{}{}
			}
			n++
			return nil
		})
		if err != nil {
			return err
		}
		if n > wakeRowsLimit {
			all = true
		}
		if all || len(content) == 0 {
			return nil
		}
		rows, err = tx.Query(`SELECT ug.username FROM share_user_grants ug WHERE ug.share_id IN (SELECT value FROM json_each(?1))
			UNION SELECT m.username FROM share_group_grants gg JOIN group_members m ON m.group_id = gg.group_id
			WHERE gg.share_id IN (SELECT value FROM json_each(?1))`, idSet(content))
		if err != nil {
			return err
		}
		viewers, err := scanStrings(rows)
		for _, v := range viewers {
			names[v] = struct{}{}
		}
		return err
	})
	if err != nil || all {
		// Every account is woken and the position taken again.
		if at, herr := db.wakeHead(); herr == nil {
			h.at = at
		} else {
			h.known = false
		}
		return nil, nil, true
	}
	h.at = next
	return names, owners, false
}

// wakeHead reads the journals' heads.
func (db *DB) wakeHead() (at wakePosition, err error) {
	err = db.read(func(tx *sql.Tx) error {
		var err error
		if at.changes, err = headSeq(tx, "changes", prunedKey); err != nil {
			return err
		}
		at.grants, err = headSeq(tx, "grant_changes", grantPrunedKey)
		return err
	})
	return at, err
}
