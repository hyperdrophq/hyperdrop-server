package store

import (
	"os"
	"sync"
)

// sourceIndex maps "what this was encoded FROM" to the blob that came out, so
// a client about to re-encode can ask whether the answer already exists and
// skip both the encode and the upload.
//
// **Keyed per OWNER, and that is a security boundary rather than tidiness.**
//
// A content hash identifies the stored encoded result, but source metadata is
// only a client assertion and therefore remains owner-scoped.
// `SourceSHA256` is different. It is an ASSERTION by the uploading client and
// nothing can verify it: the server has no encoder, never sees the source, and
// so cannot check that blob B really is an encode of source X.
//
// Server-wide reuse would therefore hand any account a way to publish content
// under another user's name: a guest uploads anything, claims its source hash
// is that of a video the owner has, the owner later drops that video, the
// probe hits, and their drop serves the guest's file. Silent by construction,
// since the owner skipped both the encode and the upload. Scoping to the owner
// closes it and costs nothing anyone asked for: a second Mac reuses its own
// encodes because it signs in as the same account.
type sourceIndex struct {
	mu sync.RWMutex
	// owner -> sourceSHA+"\x00"+profile -> content sha256
	byOwner map[string]map[string]string
	// Reverse lookup so dropDrop can retract a drop's claims without a scan.
	// dropID -> the keys it contributed, per owner.
	byDrop map[string][]sourceKey
}

type sourceKey struct {
	owner string
	key   string
}

func newSourceIndex() *sourceIndex {
	return &sourceIndex{
		byOwner: map[string]map[string]string{},
		byDrop:  map[string][]sourceKey{},
	}
}

// indexKey joins the two fields. The profile is part of the key so an app
// update that changes the caps or the quality target cannot silently serve an
// encode made under the old settings.
func indexKey(sourceSHA, profile string) string {
	return sourceSHA + "\x00" + profile
}

// note records that `drop` (owned by `owner`) holds a file encoded from
// sourceSHA under profile, whose content hash is contentSHA. Later claims win,
// which matches the entries log: the newest record for a path supersedes.
func (x *sourceIndex) note(owner, drop, sourceSHA, profile, contentSHA string) {
	if owner == "" || sourceSHA == "" || profile == "" || contentSHA == "" {
		return
	}
	k := indexKey(sourceSHA, profile)
	x.mu.Lock()
	defer x.mu.Unlock()
	m := x.byOwner[owner]
	if m == nil {
		m = map[string]string{}
		x.byOwner[owner] = m
	}
	m[k] = contentSHA
	sk := sourceKey{owner: owner, key: k}
	for _, existing := range x.byDrop[drop] {
		if existing == sk {
			return
		}
	}
	x.byDrop[drop] = append(x.byDrop[drop], sk)
}

// lookup returns the content hash a previous encode produced, for THIS owner.
func (x *sourceIndex) lookup(owner, sourceSHA, profile string) (string, bool) {
	if owner == "" || sourceSHA == "" || profile == "" {
		return "", false
	}
	x.mu.RLock()
	defer x.mu.RUnlock()
	sha, ok := x.byOwner[owner][indexKey(sourceSHA, profile)]
	return sha, ok
}

// forget drops everything a drop claimed. Called from dropDrop, so a deleted
// drop stops offering its encode: the blob may be gone with it, and a hit
// that cannot be linked is worse than a miss (the client would skip the encode
// and then have nothing to upload).
func (x *sourceIndex) forget(drop string) {
	x.mu.Lock()
	defer x.mu.Unlock()
	for _, sk := range x.byDrop[drop] {
		if m := x.byOwner[sk.owner]; m != nil {
			delete(m, sk.key)
			if len(m) == 0 {
				delete(x.byOwner, sk.owner)
			}
		}
	}
	delete(x.byDrop, drop)
}

// noteDrop records every source claim in one drop, used by the boot pass and
// by a commit. Replaces the drop's previous claims wholesale.
func (x *sourceIndex) noteDrop(sh Drop) {
	x.forget(sh.ID)
	for _, f := range sh.Files {
		if f.Pending || f.SHA256 == "" {
			continue
		}
		x.note(sh.Owner, sh.ID, f.SourceSHA256, f.EncodeProfile, f.SHA256)
	}
}

// size reports how many claims are held, for tests and for the memory budget:
// unlike the drop index this grows only with re-encoded files, so a server
// whose users never re-encode pays nothing at all.
func (x *sourceIndex) size() int {
	x.mu.RLock()
	defer x.mu.RUnlock()
	n := 0
	for _, m := range x.byOwner {
		n += len(m)
	}
	return n
}

// EncodeFor reports the content hash a previous encode of `sourceSHA` under
// `profile` produced FOR THIS OWNER, and whether the blob is still there.
//
// The blob check is the point: a drop can be deleted while the index row is
// still being retracted, and a hit the client cannot then link is worse than a
// miss, because it skipped the encode and has nothing to upload.
func (s *Store) EncodeFor(owner, sourceSHA, profile string) (string, bool) {
	if s.sources == nil {
		return "", false
	}
	sha, ok := s.sources.lookup(owner, sourceSHA, profile)
	if !ok {
		return "", false
	}
	if _, err := os.Stat(s.blobPath(sha)); err != nil {
		return "", false
	}
	return sha, true
}

// BlobSize is the stored size of a content hash, or 0. Needed by the
// source-hash link path: a client asking "do you already have an encode of
// this?" has not encoded anything and cannot know how big the answer is.
func (s *Store) BlobSize(hash string) int64 {
	fi, err := os.Stat(s.blobPath(hash))
	if err != nil {
		return 0
	}
	return fi.Size()
}
