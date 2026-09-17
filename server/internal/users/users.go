// Package users manages the server's accounts: one JSON file per user under
// <dataDir>/users, bcrypt passwords, per-user limits, and login-minted API
// tokens (raw token returned once; only its SHA-256 is stored). File-based on
// purpose — user state lives on the same volume as the drops it governs, so
// any backup/replication of the volume carries both consistently.
//
//	<dataDir>/users/<username>.json
package users

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"

	"hyperdrop/server/internal/fsatomic"
	"sync"
	"time"

	"golang.org/x/crypto/bcrypt"
)

var (
	ErrUserNotFound = errors.New("user not found")
	ErrExists       = errors.New("user already exists")
	ErrBadName      = errors.New("invalid username: use 3-32 of a-z, 0-9, dot, dash, underscore")
	// ErrBadCredentials covers wrong password AND unknown user — callers must
	// not be able to probe which usernames exist.
	ErrBadCredentials = errors.New("invalid username or password")
	ErrInactive       = errors.New("account is disabled or expired")
)

const (
	RoleAdmin = "admin"
	RoleUser  = "user"
	// DefaultAdminName names the first administrator when the installer
	// gives no name (HYPERDROP_ADMIN_USER empty, see EnsureAdmin).
	DefaultAdminName = "admin"
)

// ValidRole reports whether role is one of the two roles an account can hold.
func ValidRole(role string) bool { return role == RoleAdmin || role == RoleUser }

// Token is one login-minted device token. The raw value is shown once at
// login; only its SHA-256 lands on disk.
type Token struct {
	ID         string    `json:"id"`
	SHA256     string    `json:"sha256"`
	Label      string    `json:"label,omitempty"`
	CreatedAt  time.Time `json:"createdAt"`
	LastUsedAt time.Time `json:"lastUsedAt,omitempty"`
}

type User struct {
	Username     string    `json:"username"`
	PasswordHash string    `json:"passwordHash"`
	Role         string    `json:"role"`
	CreatedAt    time.Time `json:"createdAt"`
	// Disabled suspends the account: login and tokens are refused and the
	// user's public drop links 404 (reversible — content stays on disk).
	Disabled bool `json:"disabled,omitempty"`
	// AccountExpiresAt: past this instant the account behaves as disabled.
	AccountExpiresAt *time.Time `json:"accountExpiresAt,omitempty"`
	// Limits; zero = unlimited/off.
	QuotaBytes        int64 `json:"quotaBytes,omitempty"`
	MaxDropBytes      int64 `json:"maxDropBytes,omitempty"`
	MaxDropTTLSeconds int64 `json:"maxDropTTLSeconds,omitempty"`
	// NoEmbed blocks third-party sites from embedding this user's files
	// (CORP header + cross-site fetch redirect on /view and /download).
	NoEmbed bool `json:"noEmbed,omitempty"`
	// SourceRoots is the admin-set allowlist of server folders (root-relative
	// paths, see internal/linked) this account may create linked drops from.
	// Empty means none. Admins carry no list: every root is theirs.
	SourceRoots []string `json:"sourceRoots,omitempty"`
	Tokens      []Token  `json:"tokens,omitempty"`
	// TwoFactor is the optional TOTP second factor; nil means off. A pointer
	// with omitempty so every user file written before it existed stays
	// byte-valid, and so "off" needs no sentinel value.
	TwoFactor *TwoFactor `json:"twoFactor,omitempty"`
}

func (u User) IsAdmin() bool { return u.Role == RoleAdmin }

// Active reports whether the account may authenticate and its drops may be
// served.
func (u User) Active(now time.Time) bool {
	return !u.Disabled && (u.AccountExpiresAt == nil || now.Before(*u.AccountExpiresAt))
}

// Settings are the editable per-user knobs. Pointer fields: nil = leave
// unchanged (PATCH semantics); ClearAccountExpiry removes the account expiry.
type Settings struct {
	QuotaBytes         *int64
	MaxDropBytes       *int64
	MaxDropTTLSeconds  *int64
	NoEmbed            *bool
	Disabled           *bool
	AccountExpiresAt   *time.Time
	ClearAccountExpiry bool
	SourceRoots        *[]string
	// Role moves the account between the two roles; the caller validates it
	// with ValidRole and enforces who may change whose.
	Role *string
}

func (s Settings) apply(u *User) {
	if s.Role != nil {
		u.Role = *s.Role
	}
	if s.QuotaBytes != nil {
		u.QuotaBytes = *s.QuotaBytes
	}
	if s.MaxDropBytes != nil {
		u.MaxDropBytes = *s.MaxDropBytes
	}
	if s.MaxDropTTLSeconds != nil {
		u.MaxDropTTLSeconds = *s.MaxDropTTLSeconds
	}
	if s.NoEmbed != nil {
		u.NoEmbed = *s.NoEmbed
	}
	if s.Disabled != nil {
		u.Disabled = *s.Disabled
	}
	if s.AccountExpiresAt != nil {
		t := s.AccountExpiresAt.UTC().Truncate(time.Second)
		u.AccountExpiresAt = &t
	}
	if s.ClearAccountExpiry {
		u.AccountExpiresAt = nil
	}
	if s.SourceRoots != nil {
		u.SourceRoots = append([]string(nil), *s.SourceRoots...)
	}
}

var nameRe = regexp.MustCompile(`^[a-z0-9._-]{3,32}$`)

// ValidUsername enforces the lowercase 3-32 char [a-z0-9._-] rule (the name
// is also the on-disk filename).
func ValidUsername(name string) bool { return nameRe.MatchString(name) }

// Manager owns the users directory. All mutations serialize on mu; every
// write is atomic (tmp + fsync + rename).
type Manager struct {
	dir string
	mu  sync.Mutex
	// byTokenHash maps a token's SHA-256 hex to its username — the O(1)
	// per-request auth lookup. Rebuilt on Load, maintained on every token
	// mutation.
	byTokenHash map[string]string
	// cache holds the parsed user files.
	//
	// Get was an os.ReadFile plus a json.Unmarshal with m.mu held across the
	// syscall, and it is on the public read path (visibleDrop resolves the
	// owner for every /view and /download) as well as the per-file limit
	// checks a batch upload runs thousands of times. One mutex around a
	// syscall was the throughput ceiling, and two clients uploading into
	// unrelated drops serialized on each other's owner-file reads.
	//
	// Safe because this process owns the directory: every write goes through
	// write/Delete/ReplaceAll below, and the only other Load is resetadmin,
	// which is a subcommand that exits.
	cache map[string]User
}

// clone returns a copy safe to hand out. A User's slices and pointers are
// otherwise shared with the cached copy, and callers mutate them in place: a
// token's LastUsedAt is stamped on use, and a revoke filters Tokens through
// Tokens[:0].
func (u User) clone() User {
	u.Tokens = slices.Clone(u.Tokens)
	if u.AccountExpiresAt != nil {
		t := *u.AccountExpiresAt
		u.AccountExpiresAt = &t
	}
	if u.TwoFactor != nil {
		tf := *u.TwoFactor
		tf.RecoveryCodes = slices.Clone(tf.RecoveryCodes)
		u.TwoFactor = &tf
	}
	return u
}

// Load opens (creating if needed) the users directory and indexes all tokens.
func Load(dir string) (*Manager, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	m := &Manager{dir: dir, byTokenHash: map[string]string{}, cache: map[string]User{}}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		u, err := m.read(strings.TrimSuffix(e.Name(), ".json"))
		if err != nil {
			return nil, fmt.Errorf("reading user file %s: %w", e.Name(), err)
		}
		for _, tok := range u.Tokens {
			m.byTokenHash[tok.SHA256] = u.Username
		}
	}
	return m, nil
}

// ReplaceAll swaps the entire account set for another server's — the users half
// of a migration import.
//
// Every existing file is removed first, so the destination ends up with exactly
// the source's accounts and no leftovers: in particular not the throwaway admin
// it was provisioned with, whose password nobody will ever use again. The token
// index is rebuilt from the incoming set, which is why this cannot be done by
// looping over Create.
func (m *Manager) ReplaceAll(list []User) error {
	if len(list) == 0 {
		return errors.New("refusing to replace the account set with an empty one")
	}
	for _, u := range list {
		if !ValidUsername(u.Username) {
			return fmt.Errorf("%w: %q", ErrBadName, u.Username)
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	entries, err := os.ReadDir(m.dir)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".json") {
			if err := os.Remove(filepath.Join(m.dir, e.Name())); err != nil {
				return err
			}
		}
	}
	// The whole account set is being swapped, so every cached parse is about
	// a user that no longer exists. write() repopulates it below.
	clear(m.cache)
	index := make(map[string]string)
	for _, u := range list {
		if err := m.write(u); err != nil {
			return err
		}
		for _, tok := range u.Tokens {
			index[tok.SHA256] = u.Username
		}
	}
	m.byTokenHash = index
	return nil
}

// EnsureAdmin creates the first administrator from the boot seed when the
// volume holds no admin account yet. An existing admin, under any name,
// always wins: the env values are a first-boot seed only, and later renames
// and password changes live in the user files. An empty name means
// DefaultAdminName.
func (m *Manager) EnsureAdmin(name, password string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	admins, err := m.adminsLocked()
	if err != nil {
		return err
	}
	if len(admins) > 0 {
		return nil
	}
	if name == "" {
		name = DefaultAdminName
	}
	if !ValidUsername(name) {
		return fmt.Errorf("HYPERDROP_ADMIN_USER: %w (got %q)", ErrBadName, name)
	}
	if password == "" {
		return errors.New("no admin account exists and HYPERDROP_ADMIN_PASSWORD is not set")
	}
	_, err = m.createLocked(name, password, RoleAdmin, Settings{})
	return err
}

// ResetAdmin puts an administrator with the given password on the volume and
// answers its name: the account is created when missing and otherwise gets
// the password, every device token revoked with it. A name that belongs to a
// non-admin account is refused rather than promoted. With no name it targets
// the sole admin, creates DefaultAdminName when there is none, and refuses to
// guess between several.
func (m *Manager) ResetAdmin(name, password string) (string, error) {
	if password == "" {
		return "", errors.New("HYPERDROP_ADMIN_PASSWORD is not set")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	admins, err := m.adminsLocked()
	if err != nil {
		return "", err
	}
	if name == "" {
		switch len(admins) {
		case 0:
			name = DefaultAdminName
		case 1:
			name = admins[0]
		default:
			return "", fmt.Errorf("several admin accounts exist (%s); set HYPERDROP_ADMIN_USER to the one to reset",
				strings.Join(admins, ", "))
		}
	}
	if !ValidUsername(name) {
		return "", fmt.Errorf("HYPERDROP_ADMIN_USER: %w (got %q)", ErrBadName, name)
	}
	u, err := m.read(name)
	if errors.Is(err, ErrUserNotFound) {
		_, err = m.createLocked(name, password, RoleAdmin, Settings{})
		return name, err
	}
	if err != nil {
		return "", err
	}
	if !u.IsAdmin() {
		return "", fmt.Errorf("%s is not an admin account; set HYPERDROP_ADMIN_USER to an admin or a new name", name)
	}
	return name, m.setPasswordLocked(name, password, true)
}

// AdminNames lists the accounts holding the admin role, sorted.
func (m *Manager) AdminNames() ([]string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.adminsLocked()
}

// adminsLocked walks the directory for admin accounts. Callers hold m.mu.
func (m *Manager) adminsLocked() ([]string, error) {
	entries, err := os.ReadDir(m.dir)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		u, err := m.read(strings.TrimSuffix(e.Name(), ".json"))
		if err != nil {
			continue
		}
		if u.IsAdmin() {
			out = append(out, u.Username)
		}
	}
	sort.Strings(out)
	return out, nil
}

func (m *Manager) Create(name, password, role string, s Settings) (User, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.createLocked(name, password, role, s)
}

func (m *Manager) createLocked(name, password, role string, s Settings) (User, error) {
	if !ValidUsername(name) {
		return User{}, fmt.Errorf("%w (got %q)", ErrBadName, name)
	}
	if _, err := m.read(name); err == nil {
		return User{}, fmt.Errorf("%w: %s", ErrExists, name)
	} else if !errors.Is(err, ErrUserNotFound) {
		return User{}, err
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return User{}, err
	}
	u := User{Username: name, PasswordHash: string(hash), Role: role,
		CreatedAt: time.Now().UTC().Truncate(time.Second)}
	s.apply(&u)
	if err := m.write(u); err != nil {
		return User{}, err
	}
	return u, nil
}

func (m *Manager) Get(name string) (User, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.read(name)
}

func (m *Manager) List() ([]User, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	entries, err := os.ReadDir(m.dir)
	if err != nil {
		return nil, err
	}
	var out []User
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		u, err := m.read(strings.TrimSuffix(e.Name(), ".json"))
		if err != nil {
			continue // skip corrupt entries rather than failing the list
		}
		out = append(out, u)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Username < out[j].Username })
	return out, nil
}

func (m *Manager) Update(name string, s Settings) (User, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	u, err := m.read(name)
	if err != nil {
		return User{}, err
	}
	s.apply(&u)
	if err := m.write(u); err != nil {
		return User{}, err
	}
	return u, nil
}

// Delete removes the account and forgets its tokens. The caller is
// responsible for deleting the user's drops first.
func (m *Manager) Delete(name string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	u, err := m.read(name)
	if err != nil {
		return err
	}
	if err := os.Remove(m.path(name)); err != nil {
		return err
	}
	delete(m.cache, name)
	for _, tok := range u.Tokens {
		delete(m.byTokenHash, tok.SHA256)
	}
	return nil
}

// dummyHash burns a real bcrypt compare for unknown usernames so login
// timing can't reveal which accounts exist.
var dummyHash, _ = bcrypt.GenerateFromPassword([]byte("hyperdrop-timing-dummy"), bcrypt.DefaultCost)

// Authenticate verifies a password login. Unknown user and wrong password
// return the same ErrBadCredentials; inactive accounts ErrInactive.
func (m *Manager) Authenticate(name, password string) (User, error) {
	m.mu.Lock()
	u, err := m.read(name)
	m.mu.Unlock()
	if err != nil {
		bcrypt.CompareHashAndPassword(dummyHash, []byte(password))
		return User{}, ErrBadCredentials
	}
	if bcrypt.CompareHashAndPassword([]byte(u.PasswordHash), []byte(password)) != nil {
		return User{}, ErrBadCredentials
	}
	if !u.Active(time.Now()) {
		return User{}, ErrInactive
	}
	return u, nil
}

// SetPassword replaces the password and revokes ALL of the user's tokens
// (every device must log in again — mirrors the drop-cookie PasswordGen
// revocation pattern).
func (m *Manager) SetPassword(name, password string) error {
	return m.setPassword(name, password, true)
}

// SetPasswordKeepingTokens replaces the password and leaves every device signed
// in, including the caller's.
//
// The choice exists because mass revocation used to be a SIDE EFFECT of
// changing a password, with no way to have one without the other. Revoking is
// still the default everywhere a caller does not say otherwise: the usual reason
// to change a password is that it may have leaked, and an intruder who already
// logged in holds a token that would outlive the change.
func (m *Manager) SetPasswordKeepingTokens(name, password string) error {
	return m.setPassword(name, password, false)
}

func (m *Manager) setPassword(name, password string, revokeTokens bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.setPasswordLocked(name, password, revokeTokens)
}

// setPasswordLocked is setPassword for a caller already holding m.mu.
func (m *Manager) setPasswordLocked(name, password string, revokeTokens bool) error {
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return err
	}
	u, err := m.read(name)
	if err != nil {
		return err
	}
	if revokeTokens {
		for _, tok := range u.Tokens {
			delete(m.byTokenHash, tok.SHA256)
		}
		u.Tokens = nil
	}
	u.PasswordHash = string(hash)
	return m.write(u)
}

// lastUsedGranularity bounds LastUsedAt disk writes to one per hour per token.
const lastUsedGranularity = time.Hour

// UserByToken resolves a raw bearer token to its user. ErrBadCredentials for
// unknown tokens, ErrInactive for suspended/expired accounts.
func (m *Manager) UserByToken(raw string) (User, error) {
	h := TokenHash(raw)
	m.mu.Lock()
	defer m.mu.Unlock()
	name, ok := m.byTokenHash[h]
	if !ok {
		return User{}, ErrBadCredentials
	}
	u, err := m.read(name)
	if err != nil {
		return User{}, ErrBadCredentials
	}
	idx := -1
	for i, tok := range u.Tokens {
		if tok.SHA256 == h {
			idx = i
			break
		}
	}
	if idx < 0 { // index stale (shouldn't happen) — heal it
		delete(m.byTokenHash, h)
		return User{}, ErrBadCredentials
	}
	if !u.Active(time.Now()) {
		return User{}, ErrInactive
	}
	if now := time.Now().UTC().Truncate(time.Second); now.Sub(u.Tokens[idx].LastUsedAt) > lastUsedGranularity {
		u.Tokens[idx].LastUsedAt = now
		_ = m.write(u) // best-effort bookkeeping
	}
	return u, nil
}

// MintToken creates a device token for the user and returns the raw value —
// the only time it exists outside the caller.
func (m *Manager) MintToken(name, label string) (string, error) {
	raw := "hd_u_" + randomHex(32)
	tok := Token{ID: randomHex(4), SHA256: TokenHash(raw), Label: label,
		CreatedAt: time.Now().UTC().Truncate(time.Second)}
	m.mu.Lock()
	defer m.mu.Unlock()
	u, err := m.read(name)
	if err != nil {
		return "", err
	}
	u.Tokens = append(u.Tokens, tok)
	if err := m.write(u); err != nil {
		return "", err
	}
	m.byTokenHash[tok.SHA256] = name
	return raw, nil
}

// MintTokenIfPasswordIs is MintToken guarded against the login race: the
// handler's Authenticate and its mint are two separate critical sections, so
// a password change slotting between them minted a still-valid token for a
// caller who authenticated with the OLD password - the very credential the
// change exists to lock out. passwordHash is what Authenticate observed; the
// mint happens only if it is still the user's password.
//
// The SECOND FACTOR is checked here too, and that is the same argument one
// step further: the check and its spend (a bumped LastStep, or a consumed
// recovery code) must land in the same critical section as the mint, or two
// concurrent logins both pass before either writes and one recovery code is
// spent twice. code is "" for an account without 2FA, and earns
// ErrTOTPRequired for an account with one.
func (m *Manager) MintTokenIfPasswordIs(name, label, passwordHash, code string, now time.Time) (string, error) {
	raw := "hd_u_" + randomHex(32)
	tok := Token{ID: randomHex(4), SHA256: TokenHash(raw), Label: label,
		CreatedAt: now.UTC().Truncate(time.Second)}
	m.mu.Lock()
	defer m.mu.Unlock()
	u, err := m.read(name)
	if err != nil {
		return "", err
	}
	if u.PasswordHash != passwordHash {
		return "", ErrBadCredentials
	}
	if err := checkSecondFactorLocked(&u, code, now); err != nil {
		return "", err
	}
	u.Tokens = append(u.Tokens, tok)
	if err := m.write(u); err != nil {
		return "", err
	}
	m.byTokenHash[tok.SHA256] = name
	return raw, nil
}

// RevokeToken drops one device token by its ID.
func (m *Manager) RevokeToken(name, tokenID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	u, err := m.read(name)
	if err != nil {
		return err
	}
	kept := u.Tokens[:0]
	for _, tok := range u.Tokens {
		if tok.ID == tokenID {
			delete(m.byTokenHash, tok.SHA256)
			continue
		}
		kept = append(kept, tok)
	}
	u.Tokens = kept
	return m.write(u)
}

const passwordAlphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

// GeneratePassword returns a 16-char random password over the base58
// alphabet (no 0/O/I/l lookalikes — these get read out loud).
func GeneratePassword() string { return randomBase58(16) }

// randomBase58 draws n characters UNIFORMLY from passwordAlphabet.
//
// Rejection sampling, not `% 58`: a random byte is 0..255 and 256 % 58 = 24, so
// a plain modulo made 24 of the symbols 1.25x likelier than the other 34. The
// entropy cost was small (0.0089 bits a character, 0.14 bits over a 16-char
// password) but a non-uniform generator has no business in credential code, and
// the correction is three lines.
func randomBase58(n int) string {
	// The largest multiple of the alphabet that fits in a byte: 232. Anything
	// at or above it would favour the low symbols, so it is redrawn.
	const limit = 256 - 256%len(passwordAlphabet)
	out := make([]byte, 0, n)
	buf := make([]byte, n)
	for len(out) < n {
		if _, err := rand.Read(buf); err != nil {
			panic(err) // crypto/rand failure is unrecoverable
		}
		for _, v := range buf {
			if int(v) >= limit {
				continue
			}
			out = append(out, passwordAlphabet[int(v)%len(passwordAlphabet)])
			if len(out) == n {
				break
			}
		}
	}
	return string(out)
}

func randomHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err) // crypto/rand failure is unrecoverable
	}
	return fmt.Sprintf("%x", b)
}

func (m *Manager) path(name string) string { return filepath.Join(m.dir, name+".json") }

// read loads one user file. Callers hold m.mu (or are constructing the
// Manager).
func (m *Manager) read(name string) (User, error) {
	if !ValidUsername(name) {
		return User{}, ErrUserNotFound
	}
	if u, ok := m.cache[name]; ok {
		return u.clone(), nil
	}
	data, err := os.ReadFile(m.path(name))
	if errors.Is(err, fs.ErrNotExist) {
		return User{}, ErrUserNotFound
	}
	if err != nil {
		return User{}, err
	}
	var u User
	if err := json.Unmarshal(data, &u); err != nil {
		return User{}, fmt.Errorf("corrupt user file for %s: %w", name, err)
	}
	if m.cache != nil {
		m.cache[name] = u.clone()
	}
	return u, nil
}

// write atomically replaces the user's file (tmp + fsync + rename), 0600 —
// it holds password and token hashes.
func (m *Manager) write(u User) error {
	data, err := json.MarshalIndent(u, "", "  ")
	if err != nil {
		return err
	}
	if err := fsatomic.Write(m.path(u.Username), data, 0o600); err != nil {
		// Leave no cached copy of a user whose file may be half-written: the
		// next read goes to disk and finds out.
		delete(m.cache, u.Username)
		return err
	}
	if m.cache != nil {
		m.cache[u.Username] = u.clone()
	}
	return nil
}
