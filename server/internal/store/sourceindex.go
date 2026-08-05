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
// Content-addressed dedup is safe because a content hash IS the content:
// `/link` by sha256 cannot lie, and knowing the hash is proof of possession.
// `SourceSHA256` is different. It is an ASSERTION by the uploading client and
// nothing can verify it: the server has no encoder, never sees the source, and
// so cannot check that blob B really is an encode of source X.
//
// Server-wide reuse would therefore hand any account a way to publish content
// under another user's name: a guest uploads anything, claims its source hash
// is that of a video the owner has, the owner later shares that video, the
// probe hits, and their share serves the guest's file. Silent by construction,
// since the owner skipped both the encode and the upload. Scoping to the owner
// closes it and costs nothing anyone asked for: a second Mac reuses its own
// encodes because it signs in as the same account.
type sourceIndex struct {
	mu sync.RWMutex
	// owner -> sourceSHA+"\x00"+profile -> content sha256
	byOwner map[string]map[string]string
	// Reverse lookup so dropShare can retract a share's claims without a scan.
	// shareID -> the keys it contributed, per owner.
	byShare map[string][]sourceKey
}

type sourceKey struct {
	owner string
	key   string
}

func newSourceIndex() *sourceIndex {
	return &sourceIndex{
		byOwner: map[string]map[string]string{},
		byShare: map[string][]sourceKey{},
	}
}

// indexKey joins the two fields. The profile is part of the key so an app
// update that changes the caps or the quality target cannot silently serve an
// encode made under the old settings.
func indexKey(sourceSHA, profile string) string {
	return sourceSHA + "\x00" + profile
}

// note records that `share` (owned by `owner`) holds a file encoded from
// sourceSHA under profile, whose content hash is contentSHA. Later claims win,
// which matches the entries log: the newest record for a path supersedes.
func (x *sourceIndex) note(owner, share, sourceSHA, profile, contentSHA string) {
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
	for _, existing := range x.byShare[share] {
		if existing == sk {
			return
		}
	}
	x.byShare[share] = append(x.byShare[share], sk)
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

// forget drops everything a share claimed. Called from dropShare, so a deleted
// share stops offering its encode: the blob may be gone with it, and a hit
// that cannot be linked is worse than a miss (the client would skip the encode
// and then have nothing to upload).
func (x *sourceIndex) forget(share string) {
	x.mu.Lock()
	defer x.mu.Unlock()
	for _, sk := range x.byShare[share] {
		if m := x.byOwner[sk.owner]; m != nil {
			delete(m, sk.key)
			if len(m) == 0 {
				delete(x.byOwner, sk.owner)
			}
		}
	}
	delete(x.byShare, share)
}

// noteShare records every source claim in one share, used by the boot pass and
// by a commit. Replaces the share's previous claims wholesale.
func (x *sourceIndex) noteShare(sh Share) {
	x.forget(sh.ID)
	for _, f := range sh.Files {
		if f.Pending || f.SHA256 == "" {
			continue
		}
		x.note(sh.Owner, sh.ID, f.SourceSHA256, f.EncodeProfile, f.SHA256)
	}
}

// size reports how many claims are held, for tests and for the memory budget:
// unlike the share index this grows only with re-encoded files, so a server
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
// The blob check is the point: a share can be deleted while the index row is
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
