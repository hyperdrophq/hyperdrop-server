package migrate

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"sync"
	"time"
)

// ErrSessionBusy: a different source already has an import session open.
var ErrSessionBusy = errors.New("another server is already migrating into this one")

// Session authorises one source server to import into this one.
//
// Its token deliberately does NOT live in users/: the import overwrites that
// directory with the source's accounts, so a device token would be destroyed by
// the very call that needs it and every request after it would 401
// mid-migration. Keeping it here also makes it least-privilege — it grants
// /api/migrate/* and nothing else — and short-lived, since Close ends it.
type Session struct {
	Token          string    `json:"token"`
	SourceServerID string    `json:"sourceServerID"`
	OpenedAt       time.Time `json:"openedAt"`
	BytesExpected  int64     `json:"bytesExpected"`
	SharesExpected int64     `json:"sharesExpected"`
}

// SessionStore persists the single open session to disk so it survives a
// destination restart mid-migration.
type SessionStore struct {
	mu   sync.Mutex
	path string
}

func NewSessionStore(path string) *SessionStore { return &SessionStore{path: path} }

func (ss *SessionStore) read() (Session, bool) {
	data, err := os.ReadFile(ss.path)
	if err != nil {
		return Session{}, false
	}
	var s Session
	if err := json.Unmarshal(data, &s); err != nil || s.Token == "" {
		return Session{}, false
	}
	return s, true
}

// Current returns the open session, if any.
func (ss *SessionStore) Current() (Session, bool) {
	ss.mu.Lock()
	defer ss.mu.Unlock()
	return ss.read()
}

// Open starts an import session, or resumes the existing one when the same
// source comes back — which is what lets a source that restarted mid-migration
// finish its own work. A DIFFERENT source is refused with ErrSessionBusy.
func (ss *SessionStore) Open(sourceServerID string, bytesExpected, sharesExpected int64) (Session, error) {
	ss.mu.Lock()
	defer ss.mu.Unlock()
	s, ok := ss.read()
	switch {
	case ok && s.SourceServerID != sourceServerID:
		return Session{}, ErrSessionBusy
	case ok:
		// Same source, refreshed totals — keep the token it is already using.
	default:
		buf := make([]byte, 32)
		if _, err := rand.Read(buf); err != nil {
			return Session{}, err
		}
		s = Session{Token: "hd_m_" + hex.EncodeToString(buf),
			SourceServerID: sourceServerID, OpenedAt: time.Now()}
	}
	s.BytesExpected, s.SharesExpected = bytesExpected, sharesExpected
	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return Session{}, err
	}
	if err := writeSync(ss.path, data); err != nil {
		return Session{}, err
	}
	return s, nil
}

// Valid reports whether token authorises the open session. Constant-time, so a
// wrong guess leaks nothing through timing.
func (ss *SessionStore) Valid(token string) bool {
	if token == "" {
		return false
	}
	ss.mu.Lock()
	defer ss.mu.Unlock()
	s, ok := ss.read()
	if !ok {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(s.Token), []byte(token)) == 1
}

// Close ends the session and revokes its token.
func (ss *SessionStore) Close() error {
	ss.mu.Lock()
	defer ss.mu.Unlock()
	err := os.Remove(ss.path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

// writeSync is tmp + fsync + rename at 0600 — both files it serves hold bearer
// tokens, and without the fsync a power loss just after the rename can leave an
// empty file behind.
func writeSync(path string, data []byte) error {
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, path)
}
